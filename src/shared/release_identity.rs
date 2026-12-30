use crate::shared::paths;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;

const ESTATE_VERIFYING_KEYS: &[(&str, &str)] = &[(
    "1141623189b165d8",
    "zxFAzOGVHpkrV2k5hRWyrnBoTX--OXbvpnK5buOZZc8",
)];
const BINARIES: [(&str, &str); 6] = [
    ("caduceus", paths::CADUCEUS_BIN),
    ("harmonia", paths::HARMONIA_BIN),
    ("keyman", "/vault/keyman/keyman"),
    ("coronatio", paths::CORONATIO_BIN),
    ("noesis", paths::NOESIS_BIN),
    ("rebis", paths::REBIS_BIN),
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
    let mut public_key = None;
    for name in ["product", "band", "licensee", "grant", "issued", "expiry", "key"] {
        let (actual, value) = fields.next()?.split_once('=')?;
        if actual != name || value.is_empty() {
            return None;
        }
        if name == "key" {
            public_key = ESTATE_VERIFYING_KEYS
                .iter()
                .find_map(|&(id, key)| (id == value).then_some(key));
        }
        if name == "grant" {
            grant = Some(value);
        }
    }
    if fields.next().is_some() {
        return None;
    }
    let key_bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(public_key?).ok()?.try_into().ok()?;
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

fn marker_sha(mut reader: impl Read, component: &str) -> io::Result<Option<String>> {
    let marker = format!("{component}.liveness.v1");
    let length = marker.len() + 40;
    let mut buffer = [0u8; 64 * 1024];
    let mut tail = 0;
    loop {
        let read = match reader.read(&mut buffer[tail..]) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let end = tail + read;
        for window in buffer[..end].windows(length) {
            let sha = &window[marker.len()..];
            if window.starts_with(marker.as_bytes()) && sha.iter().all(u8::is_ascii_hexdigit) {
                return Ok(Some(String::from_utf8_lossy(sha).to_ascii_lowercase()));
            }
        }
        // Only candidate starts without enough bytes to inspect can remain.
        tail = end.min(length - 1);
        buffer.copy_within(end - tail..end, 0);
    }
}

// Do not follow links from an installed-binary path into another part of the
// filesystem, especially into the vault's credential stores.
fn read_binary(path: &str, component: &str) -> io::Result<Option<String>> {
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
    marker_sha(parent, component)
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
        let (installed_sha, missing, unreadable) = match read_binary(path, component) {
            Ok(sha) => (sha, false, false),
            Err(error) if error.kind() == ErrorKind::NotFound => (None, true, false),
            Err(_) => (None, false, true),
        };
        if matches!(component, "coronatio" | "noesis" | "rebis")
            && !seal_names_component(&fire_seal, component)
            && missing
            && fs_path.symlink_metadata().is_err()
        {
            continue;
        }
        let status = if !verified {
            "unsealed"
        } else if missing {
            "missing"
        } else if unreadable {
            "unreadable"
        } else if seal_sha.is_none() {
            "unsealed"
        } else if installed_sha.is_none() {
            "unmarked"
        } else if installed_sha == seal_sha {
            "aligned"
        } else {
            "drifted"
        };
        let aligned = status == "aligned";
        if !aligned {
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
        "profile": crate::protocol::profile_routes::ACTIVE_PROFILE,
        "fire_seal_verified": verified,
        "fire_seal": fire_seal,
        "all_aligned": all_aligned,
        "binaries": binaries,
    })
}
