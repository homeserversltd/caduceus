use crate::shared::config;
use serde_json::Value;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::OnceLock;

struct Loaded {
    raw: String,
    value: Value,
    observed_profile: String,
}

static LOADED: OnceLock<Result<Loaded, String>> = OnceLock::new();

fn invalid(reason: &str, expected: &str, observed: &str) -> String {
    format!(
        "caduceus-crossings-declaration-invalid: reason={reason}; expected={expected}; observed={observed}"
    )
}

fn load_once() -> Result<Loaded, String> {
    let identity_path = config::path("etc/appliance/profile.json");
    let identity_raw = std::fs::read_to_string(&identity_path).map_err(|error| {
        invalid(
            "identity-unreadable",
            "readable /etc/appliance/profile.json with a non-empty profile string",
            &format!("{}: {error}", identity_path.display()),
        )
    })?;
    let identity: Value = serde_json::from_str(&identity_raw).map_err(|error| {
        invalid(
            "identity-json-invalid",
            "JSON object containing a non-empty profile string",
            &error.to_string(),
        )
    })?;
    let profile_value = identity.get("profile");
    let profile = profile_value.and_then(Value::as_str).ok_or_else(|| {
        invalid(
            "identity-profile-invalid",
            "non-empty string in /etc/appliance/profile.json profile",
            &profile_value
                .map(Value::to_string)
                .unwrap_or_else(|| "<missing>".to_owned()),
        )
    })?;
    if profile.is_empty() {
        return Err(invalid(
            "identity-profile-empty",
            "non-empty string in /etc/appliance/profile.json profile",
            "\"\"",
        ));
    }

    let profile = crate::profile_id::canonical_profile_id(profile);
    let mut expected_profile = if ["homeserver", "homeconsole", "hometv", "homesi", "specula"]
        .contains(&profile)
    {
        profile
    } else {
        "specula"
    };
    let declaration_path = |id: &str| {
        config::path(&format!(
            "usr/local/sbin/agathodaimon/crossings/{id}.json"
        ))
    };
    let mut path = declaration_path(expected_profile);
    let mut metadata = std::fs::symlink_metadata(&path);
    if expected_profile != "specula"
        && matches!(&metadata, Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        let fallback = declaration_path("specula");
        if let Ok(fallback_metadata) = std::fs::symlink_metadata(&fallback) {
            expected_profile = "specula";
            path = fallback;
            metadata = Ok(fallback_metadata);
        }
    }
    let metadata = metadata.map_err(|error| {
        invalid(
            "declaration-unreadable",
            "readable regular declaration file",
            &format!("{}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(invalid(
            "declaration-not-regular",
            "regular declaration file, not a symlink",
            &path.display().to_string(),
        ));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| {
            invalid(
                "declaration-unreadable",
                "readable regular declaration file",
                &format!("{}: {error}", path.display()),
            )
        })?;
    if !file
        .metadata()
        .map_err(|error| {
            invalid(
                "declaration-unreadable",
                "readable regular declaration file",
                &error.to_string(),
            )
        })?
        .is_file()
    {
        return Err(invalid(
            "declaration-not-regular",
            "regular declaration file",
            &path.display().to_string(),
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(|error| {
        invalid(
            "declaration-unreadable",
            "readable UTF-8 declaration",
            &format!("{}: {error}", path.display()),
        )
    })?;

    let value: Value = serde_json::from_str(&raw).map_err(|error| {
        invalid(
            "declaration-json-invalid",
            "valid JSON declaration bytes",
            &error.to_string(),
        )
    })?;
    let observed_schema = value
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or("<missing-or-not-string>");
    if observed_schema != "appliance.crossings.v1" {
        return Err(invalid(
            "schema-mismatch",
            "appliance.crossings.v1",
            observed_schema,
        ));
    }
    let observed_profile = value
        .get("profile")
        .and_then(Value::as_str)
        .unwrap_or("<missing-or-not-string>");
    if observed_profile != expected_profile {
        return Err(invalid(
            "profile-mismatch",
            expected_profile,
            observed_profile,
        ));
    }

    Ok(Loaded {
        raw,
        value,
        observed_profile: profile.to_owned(),
    })
}

fn loaded() -> Result<&'static Loaded, String> {
    match LOADED.get_or_init(load_once) {
        Ok(value) => Ok(value),
        Err(error) => Err(error.clone()),
    }
}

pub fn initialize() -> Result<(), String> {
    loaded().map(|_| ())
}

pub fn declaration() -> Result<Value, String> {
    Ok(loaded()?.value.clone())
}

pub fn observed_profile() -> Result<&'static str, String> {
    Ok(loaded()?.observed_profile.as_str())
}

pub fn raw() -> Result<&'static str, String> {
    Ok(loaded()?.raw.as_str())
}
