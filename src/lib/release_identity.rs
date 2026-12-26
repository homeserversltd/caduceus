use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;

const ESTATE_KEY_ID: &str = "1141623189b165d8";
const ESTATE_PUBLIC_KEY: &str = "zxFAzOGVHpkrV2k5hRWyrnBoTX--OXbvpnK5buOZZc8";
const BINARIES: [(&str, &str); 6] = [
    ("caduceus", "/usr/local/bin/caduceus"),
    ("harmonia", "/usr/local/bin/harmonia"),
    ("keyman", "/vault/keyman/keyman"),
    ("coronatio", "/usr/local/bin/coronatio"),
    ("noesis", "/usr/local/bin/noesis"),
    ("rebis", "/usr/local/bin/rebis"),
];

// The cooker preserves the signed MGLA line as `line`, not a parsed grant.
// Parse only the signed bytes and never trust an independent components map.
fn verified_grants(seal: &Value) -> Option<BTreeMap<String, String>> {
    let line = seal.get("line")?.as_str()?;
    if !line.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return None;
    }
    let (signed, encoded_signature) = line.rsplit_once("|sig=")?;
    let mut fields = signed.split('|');
    if fields.next()? != "MGLA1" {
        return None;
    }
    let mut grant = None;
    for name in ["product", "band", "licensee", "grant", "issued", "expiry", "key"] {
        let (actual, value) = fields.next()?.split_once('=')?;
        if actual != name || value.is_empty() {
            return None;
        }
        if name == "key" && value != ESTATE_KEY_ID {
            return None;
        }
        if name == "grant" {
            grant = Some(value);
        }
    }
    if fields.next().is_some() {
        return None;
    }
    let key_bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(ESTATE_PUBLIC_KEY).ok()?.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&key_bytes).ok()?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(encoded_signature).ok()?).ok()?;
    key.verify_strict(signed.as_bytes(), &signature).ok()?;

    let mut grants = BTreeMap::new();
    for term in grant?.split(',') {
        let (name, value) = term.split_once(':')?;
        if name.is_empty() || value.is_empty() || grants.insert(name.to_owned(), value.to_owned()).is_some() {
            return None;
        }
    }
    Some(grants)
}

fn marker_sha(bytes: &[u8], component: &str) -> Option<String> {
    let marker = format!("{component}.liveness.v1");
    let length = marker.len() + 40;
    bytes.windows(length).find_map(|window| {
        let sha = &window[marker.len()..];
        if window.starts_with(marker.as_bytes()) && sha.iter().all(u8::is_ascii_hexdigit) {
            Some(String::from_utf8_lossy(sha).to_ascii_lowercase())
        } else {
            None
        }
    })
}

// Do not follow links from an installed-binary path into another part of the
// filesystem, especially into the vault's credential stores.
fn read_binary(path: &str) -> io::Result<Vec<u8>> {
    let mut parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(crate::shared::config::root())?;
    let mut parts = path.trim_start_matches('/').split('/').peekable();
    while let Some(part) = parts.next() {
        let name = CString::new(part).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        if parts.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        parent = unsafe { File::from_raw_fd(fd) };
    }
    if !parent.metadata()?.is_file() {
        return Err(io::Error::new(ErrorKind::InvalidData, "binary is not a regular file"));
    }
    let mut bytes = Vec::new();
    parent.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn seal_names_component(seal: &Value, component: &str) -> bool {
    seal.get("line").and_then(Value::as_str).is_some_and(|line| {
        line.split('|').find_map(|field| field.strip_prefix("grant="))
            .is_some_and(|grant| grant.split(',').any(|term| {
                term.split_once(':').is_some_and(|(name, _)| name == component)
            }))
    })
}

pub fn read_release_identity() -> Value {
    let fire_seal = crate::shared::config::compiled_fire_seal();
    let grants = verified_grants(&fire_seal);
    let verified = grants.is_some();
    let mut all_aligned = verified;
    let mut binaries = Vec::new();

    for (component, path) in BINARIES {
        let fs_path = crate::shared::config::path(path);
        let seal_sha = grants.as_ref().and_then(|values| values.get(component)).map(|sha| sha.to_ascii_lowercase());
        if matches!(component, "coronatio" | "noesis" | "rebis")
            && !seal_names_component(&fire_seal, component) && !fs_path.exists()
        {
            continue;
        }
        let (installed_sha, missing) = match read_binary(path) {
            Ok(bytes) => (marker_sha(&bytes, component), false),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let fallback = if component == "caduceus" && std::env::var_os("CADUCEUS_ROOT").is_some() {
                    option_env!("CADUCEUS_BUILD_SHA").map(str::to_owned)
                } else {
                    None
                };
                let missing = fallback.is_none();
                (fallback, missing)
            }
            Err(_) => (None, false),
        };
        let status = if !verified {
            "unsealed"
        } else if missing {
            "missing"
        } else if installed_sha.is_none() {
            "unmarked"
        } else if installed_sha == seal_sha {
            "aligned"
        } else {
            "drifted"
        };
        let aligned = status == "aligned";
        if seal_sha.is_some() && !aligned {
            all_aligned = false;
        }
        binaries.push(json!({
            "component": component,
            "path": path,
            "installed_sha": installed_sha,
            "fire_seal_sha": seal_sha,
            "aligned": aligned,
            "status": status,
        }));
    }

    json!({
        "ok": true,
        "profile": crate::routes::profile_routes::ACTIVE_PROFILE,
        "fire_seal_verified": verified,
        "fire_seal": fire_seal,
        "all_aligned": all_aligned,
        "binaries": binaries,
    })
}
