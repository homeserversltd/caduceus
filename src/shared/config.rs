use crate::shared::paths;
use crate::error::CaduceusError;
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
#[cfg(leaf_portals)]
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;


fn config_io_error(signal: &'static str, error: impl std::error::Error + Send + Sync + 'static) -> CaduceusError {
    CaduceusError::unavailable(signal).with_wire_message(error.to_string()).caused_by(error)
}

fn config_error(message: impl Into<String>) -> CaduceusError {
    let message = message.into();
    let signal = message.split_once(": ").map_or(message.as_str(), |(signal, _)| signal);
    let status = match signal {
        "caduceus-household-config-key-missing" => axum::http::StatusCode::NOT_FOUND,
        "caduceus-household-config-path-invalid"
        | "caduceus-household-config-block-invalid"
        | "caduceus-household-config-patch-object-required"
        | "caduceus-household-config-array-invalid"
        | "caduceus-household-config-array-index-invalid"
        | "caduceus-birth-certificate-profile-invalid"
        | "caduceus-public-profile-invalid" => axum::http::StatusCode::BAD_REQUEST,
        _ => axum::http::StatusCode::SERVICE_UNAVAILABLE,
    };
    CaduceusError::refusal(status, signal.to_owned()).with_wire_message(message)
}

pub fn root() -> PathBuf {
    std::env::var_os("CADUCEUS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn path(relative: &str) -> PathBuf {
    root().join(relative.trim_start_matches('/'))
}

pub fn read_public_file(relative: &str) -> Result<String, CaduceusError> {
    let path = path(relative);
    fs::read_to_string(&path).map_err(|err| CaduceusError::unavailable("caduceus-public-file-read-failed")
        .with_wire_message(format!("{}: {err}", path.display())).caused_by(err))
}

fn compiled_carapace() -> Result<&'static Value, CaduceusError> {
    static CARAPACE: std::sync::OnceLock<Result<Value, CaduceusError>> = std::sync::OnceLock::new();
    CARAPACE.get_or_init(|| {
        let value: Value = serde_json::from_str(crate::protocol::profile_routes::CARAPACE_JSON)
            .map_err(|error| CaduceusError::internal("caduceus-carapace-desync").caused_by(error))?;
        if value["schema"].as_str() != Some("caduceus.carapace.v1")
            || value["profile"].as_str() != Some(crate::protocol::profile_routes::ACTIVE_PROFILE)
        {
            return Err(CaduceusError::internal("caduceus-carapace-desync"));
        }
        Ok(value)
    }).as_ref().map_err(Clone::clone)
}

pub(crate) fn carapace() -> &'static Value {
    // Optional readers already treat a non-object as unavailable.
    compiled_carapace().unwrap_or(&Value::Null)
}

pub(crate) fn compiled_fire_seal() -> Value {
    crate::protocol::profile_routes::WUKONG_FIRE_SEAL_JSON
        // Invalid or absent evidence never grants a verified release identity.
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or(Value::Null)
}

pub(crate) fn configured_safe_modules() -> BTreeSet<String> {
    read_public_file(paths::APPLIANCE_CONFIG).ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| value.pointer("/harmonia/safe_modules").and_then(Value::as_array).cloned())
        .unwrap_or_default().into_iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

pub(crate) fn carapace_with_build_identity() -> Result<Value, CaduceusError> {
    let mut value = compiled_carapace()?.clone();
    let object = value.as_object_mut()
        .ok_or_else(|| CaduceusError::internal("caduceus-carapace-desync"))?;
    object.insert("source_sha".into(), json!(option_env!("CADUCEUS_BUILD_SHA")));
    object.insert("build_env_sha".into(), json!(option_env!("CADUCEUS_BUILD_ENV_SHA")));
    object.insert("fire_seal".into(), compiled_fire_seal());
    Ok(value)
}

pub(crate) fn harmonia_profile_index_path() -> Result<String, CaduceusError> {
    let text = read_public_file(paths::APPLIANCE_PROFILE)
        .map_err(|err| config_error(format!("caduceus-birth-certificate-missing: {}", err.wire_message())).caused_by(err))?;
    let birth: Value = serde_json::from_str(&text)
        .map_err(|err| config_error(format!("caduceus-birth-certificate-invalid: {err}")).caused_by(err))?;
    let profile = birth
        .get("kernel")
        .and_then(|kernel| kernel.get("profile"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            birth
                .get("profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| config_error("caduceus-birth-certificate-profile-missing".to_string()))?;
    let profile = crate::protocol::profile_id::canonical_profile_id(profile);
    let mut components = Path::new(profile).components();
    if profile.contains('/')
        || profile.contains('\0')
        || !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(config_error("caduceus-birth-certificate-profile-invalid".to_string()));
    }
    Ok(format!("{}/{profile}/index.json", paths::HARMONIA_PROFILES_DIR))
}

pub fn overlay_birth_profile_fields(value: &mut serde_json::Value) -> Result<(), CaduceusError> {
    let text = read_public_file(paths::APPLIANCE_PROFILE)
        .map_err(|err| config_error(format!("caduceus-birth-certificate-missing: {}", err.wire_message())).caused_by(err))?;
    let birth: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| config_error(format!("caduceus-birth-certificate-invalid: {err}")).caused_by(err))?;
    let profile = birth
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| config_error("caduceus-birth-certificate-profile-missing".to_string()))?;
    let profile = crate::protocol::profile_id::canonical_profile_id(profile).to_string();
    let object = value
        .as_object_mut()
        .ok_or_else(|| config_error("caduceus-public-profile-invalid".to_string()))?;
    for field in ["device", "profile", "mode"] {
        object.insert(
            field.to_string(),
            serde_json::Value::String(profile.clone()),
        );
    }
    Ok(())
}


pub fn read_file_at(absolute: &str) -> Result<String, CaduceusError> {
    fs::read_to_string(absolute).map_err(|err| CaduceusError::unavailable("caduceus-file-read-failed")
        .with_wire_message(format!("{absolute}: {err}")).caused_by(err))
}

/// Only the Caduceus service account may read or write the household PIN seat.
pub(crate) const OWNED_FILE_MODE: u32 = 0o600;
const CONFIG_TARGET_SYMLINK: &str = "caduceus-config-target-symlink";

#[derive(Debug, Clone)]
struct Resolved {
    /// Receipt-only metadata; it never selects a config path.
    profile: String,
    /// Device-logical path published on receipts; never includes CADUCEUS_ROOT.
    device_path: String,
    /// Root-joined path actually read and written.
    fs_path: PathBuf,
}

fn normalize(value: &str) -> Option<String> {
    let lowercase = value.to_ascii_lowercase();
    match crate::protocol::profile_id::canonical_profile_id(&lowercase) {
        "homeserver" => Some("homeserver".to_string()),
        "homeconsole" => Some("homeconsole".to_string()),
        "hometv" => Some("hometv".to_string()),
        "homesi" => Some("homesi".to_string()),
        _ => Some("specula".to_string()),
    }
}

mod hardware_table {
    include!(concat!(env!("OUT_DIR"), "/hardware_table.rs"));
}

/// Resolve only the explicitly planted hardware Rev; absence is not a boot error.
pub(crate) fn hardware_for_profile() -> Option<Value> {
    static TABLE: std::sync::OnceLock<Option<Value>> = std::sync::OnceLock::new();
    static MAKERS: std::sync::OnceLock<Option<Value>> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| serde_json::from_str(hardware_table::HARDWARE_TABLE_JSON).ok()).as_ref()?;
    let paper: Value = serde_json::from_str(
        &fs::read_to_string(path(paths::APPLIANCE_PROFILE)).ok()?,
    )
    .ok()?;
    let rev = paper.pointer("/hardware/rev")?.as_str()?;
    if let Some(machine) = table.get(rev) {
        return Some(machine.clone());
    }

    let makers = MAKERS.get_or_init(|| serde_json::from_str(hardware_table::HARDWARE_MAKERS_JSON).ok()).as_ref()?;
    let (cpu, cards) = rev
        .split_once('.')
        .map_or((rev, None), |(cpu, cards)| (cpu, Some(cards)));
    let cpu = makers["cpu_makers"].get(cpu)?;
    let mut gpus = Vec::new();
    if let Some(cards) = cards {
        for card in cards.split('-') {
            gpus.push(makers["card_makers"].get(card)?);
        }
    } else {
        gpus.push(&cpu["chip_graphics"]);
    }

    let appliances = &makers["appliances"];
    let appliance = paper["profile"]
        .as_str()
        .and_then(normalize)
        .and_then(|profile| appliances.get(profile))
        .unwrap_or(&appliances["default"]);
    if appliance["gpu"] == "none" {
        gpus.clear();
    }
    Some(json!({"rev": rev, "cpu_temperature": cpu["cpu_temperature"], "gpus": gpus}))
}

fn resolve() -> Result<Resolved, CaduceusError> {
    let profile_file: Option<Value> =
        fs::read_to_string(path(paths::APPLIANCE_PROFILE))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok());
    let profile = profile_file
        .as_ref()
        .and_then(|value| value.get("profile"))
        .and_then(Value::as_str)
        .and_then(normalize)
        .ok_or_else(|| {
            CaduceusError::unavailable("caduceus-household-config-profile-unknown")
                .with_wire_message(format!("caduceus-household-config-profile-unknown: {}", paths::APPLIANCE_PROFILE))
        })?;
    let device_path = paths::APPLIANCE_CONFIG.to_string();
    Ok(Resolved {
        profile,
        fs_path: path(&device_path),
        device_path,
    })
}

pub fn resolved_profile() -> Result<String, CaduceusError> {
    resolve().map(|resolved| resolved.profile)
}

fn read_document(resolved: &Resolved) -> Result<Value, CaduceusError> {
    let text = fs::read_to_string(&resolved.fs_path)
        .map_err(|error| CaduceusError::unavailable("caduceus-household-config-missing").caused_by(error))?;
    serde_json::from_str(&text).map_err(|error| CaduceusError::unavailable("caduceus-household-config-invalid").caused_by(error))
}

fn validate_dotted(path: &str) -> Result<(), CaduceusError> {
    let invalid = path.trim().is_empty()
        || path.contains('/')
        || path.contains('\\')
        || path.contains("..")
        || path.split('.').any(|segment| segment.is_empty());
    if invalid {
        return Err(CaduceusError::bad_request("caduceus-household-config-path-invalid"));
    }
    Ok(())
}

pub fn path_json() -> Result<Value, CaduceusError> {
    let resolved = resolve()?;
    Ok(json!({
        "schema": "caduceus.household-config.path.v1",
        "ok": true,
        "profile": resolved.profile,
        "path": resolved.device_path,
        "firstMissingSignal": "none",
    }))
}

pub fn show_json() -> Result<Value, CaduceusError> {
    let resolved = resolve()?;
    let document = read_document(&resolved)?;
    Ok(json!({
        "schema": "caduceus.household-config.show.v1",
        "ok": true,
        "profile": resolved.profile,
        "path": resolved.device_path,
        "document": document,
    }))
}

pub fn public_document(document: &Value) -> Value {
    let mut projected = document.clone();
    if let Some(pin) = projected
        .get_mut("global")
        .and_then(|global| global.get_mut("admin"))
        .and_then(|admin| admin.get_mut("pin"))
    {
        *pin = Value::String("[REDACTED]".to_string());
    }
    projected
}

pub fn show_public_json() -> Result<Value, CaduceusError> {
    let mut shown = show_json()?;
    shown["document"] = public_document(&shown["document"]);
    Ok(shown)
}

pub fn get_public_json(path: &str) -> Result<Value, CaduceusError> {
    validate_dotted(path)?;
    let shown = show_public_json()?;
    let value = path
        .split('.')
        .try_fold(&shown["document"], |value, key| value.get(key))
        .cloned()
        .ok_or_else(|| CaduceusError::refusal(axum::http::StatusCode::NOT_FOUND, "caduceus-household-config-key-missing"))?;
    Ok(json!({
        "schema": "caduceus.household-config.get.v1",
        "ok": true,
        "profile": shown["profile"],
        "path": path,
        "value": value,
    }))
}

pub fn declared_bind() -> Result<SocketAddr, CaduceusError> {
    let value =
        get_json("caduceus.bind").map_err(|error| CaduceusError::unavailable("caduceus-bind-undeclared")
            .with_wire_message(format!("caduceus-bind-undeclared: {error}")).caused_by(error))?;
    value["value"]
        .as_str()
        .and_then(|bind| bind.parse::<SocketAddr>().ok())
        .ok_or_else(|| {
            CaduceusError::unavailable("caduceus-bind-undeclared")
                .with_wire_message("caduceus-bind-undeclared: caduceus.bind must be a socket address string")
        })
}

pub fn get_json(path: &str) -> Result<Value, CaduceusError> {
    validate_dotted(path)?;
    let resolved = resolve()?;
    let document = read_document(&resolved)?;
    let value = path
        .split('.')
        .try_fold(&document, |value, key| value.get(key))
        .cloned()
        .ok_or_else(|| CaduceusError::refusal(axum::http::StatusCode::NOT_FOUND, "caduceus-household-config-key-missing"))?;
    Ok(json!({
        "schema": "caduceus.household-config.get.v1",
        "ok": true,
        "profile": resolved.profile,
        "path": path,
        "value": value,
    }))
}

fn deep_merge(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                deep_merge(target.entry(key).or_insert(Value::Null), value);
            }
        }
        (target, patch) => *target = patch,
    }
}

fn set_dotted(document: &mut Value, path: &str, value: Value) -> Result<(), CaduceusError> {
    validate_dotted(path)?;
    let mut parts = path.split('.');
    let last = parts.next_back().ok_or_else(|| CaduceusError::bad_request("caduceus-household-config-path-invalid"))?;
    let mut current = document;
    for key in parts {
        if !current.is_object() {
            *current = Value::Object(Map::new());
        }
        current = current
            .as_object_mut()
            .ok_or_else(|| CaduceusError::internal("caduceus-household-config-invalid"))?
            .entry(key)
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if !current.is_object() {
        *current = Value::Object(Map::new());
    }
    current
        .as_object_mut()
        .ok_or_else(|| CaduceusError::internal("caduceus-household-config-invalid"))?
        .insert(last.to_owned(), value);
    Ok(())
}

fn remove_dotted(document: &mut Value, path: &str) -> Result<(), CaduceusError> {
    validate_dotted(path)?;
    let mut parts = path.split('.');
    let last = parts.next_back().ok_or_else(|| CaduceusError::bad_request("caduceus-household-config-path-invalid"))?;
    let mut current = document;
    for key in parts {
        let Some(next) = current
            .as_object_mut()
            .and_then(|object| object.get_mut(key))
        else {
            return Ok(());
        };
        current = next;
    }
    if let Some(object) = current.as_object_mut() {
        object.remove(last);
    }
    Ok(())
}

fn get_dotted<'a>(document: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(document, |value, key| value.get(key))
}

fn is_household_config_receipt_file(name: &str) -> bool {
    let Some(stamp) = name
        .strip_prefix("household-config-")
        .and_then(|name| name.strip_suffix(".json"))
    else {
        return false;
    };
    let bytes = stamp.as_bytes();
    bytes.len() == 25
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'T'
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && bytes[15..24].iter().all(u8::is_ascii_digit)
        && bytes[24] == b'Z'
}

fn remove_legacy_household_config_receipts() -> Result<(), CaduceusError> {
    let root = path(paths::CADUCEUS_RECEIPTS);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(config_error("caduceus-household-config-receipt-failed".to_string())),
    };
    for entry in entries {
        let entry = entry.map_err(|_| config_error("caduceus-household-config-receipt-failed"))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_household_config_receipt_file(&name) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| config_error("caduceus-household-config-receipt-failed"))?;
        if metadata.file_type().is_file() {
            fs::remove_file(path)
                .map_err(|_| config_error("caduceus-household-config-receipt-failed"))?;
        }
    }
    Ok(())
}

fn sensitive_config_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    ["pin", "password", "passwd", "token", "secret", "key", "credential", "auth"]
        .iter()
        .any(|word| path.contains(word))
}

fn config_value_summary(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => Some("null".into()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) if value.chars().count() <= 32 => Some(value.clone()),
        Value::String(_) => Some("<string>".into()),
        Value::Object(_) => Some("<object>".into()),
        Value::Array(_) => Some("<array>".into()),
    }
}

fn household_config_details(
    op: &str,
    duration_ms: u64,
    target: &str,
    keys_touched: &[String],
    before: &Value,
    after: &Value,
) -> Value {
    let path = if op == "patch" {
        (keys_touched.len() == 1).then(|| keys_touched[0].as_str())
    } else {
        Some(target)
    };
    let receipt_target = path.unwrap_or("household-config");
    let mut details = json!({
        "who": "caduceus", "verb": op, "target": receipt_target,
        "outcome": "success", "duration_ms": duration_ms, "signal": "none"
    });
    if op == "patch" {
        let keys = keys_touched.iter().take(4).map(String::as_str).collect::<Vec<_>>().join(",");
        details["keys"] = json!(keys.chars().take(64).collect::<String>());
    }
    if let Some(path) = path {
        details["path"] = json!(path.chars().take(96).collect::<String>());
        let sensitive = sensitive_config_path(path)
            || keys_touched.iter().any(|key| sensitive_config_path(key));
        if sensitive {
            details["from"] = json!("redacted");
            details["to"] = json!("redacted");
        } else {
            let old = if op == "patch" { before.get(path) } else { get_dotted(before, path) };
            let new = if op == "patch" { after.get(path) } else { get_dotted(after, path) };
            if let Some(value) = config_value_summary(old) {
                details["from"] = json!(value);
            }
            if let Some(value) = config_value_summary(new) {
                details["to"] = json!(value);
            }
        }
    }
    details
}

fn write_household_config_receipt(op: &str, run_id: &str, details: Value) {
    let _ = remove_legacy_household_config_receipts();
    if let Err(error) = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
        "organ": "caduceus",
        "kind": "household-config",
        "correlation_id": run_id,
        "ok": true,
        "level": "info",
        "message": "household configuration changed",
        "attributes_redacted": details
    })) {
        let signal = error.signal();
        let _ = writeln!(
            std::io::stderr().lock(),
            "hyalos-deed-failed household-config/{op}: {signal}"
        );
    }
}

/// A narrow rollback token for one dotted JSON set. It records only the old
/// leaf and ancestors absent when that set ran; rollback never replaces a
/// later whole-document snapshot.
pub(crate) struct JsonSetRollback {
    path: String,
    previous: Option<Value>,
    expected: Value,
    introduced_ancestors: Vec<String>,
}

fn json_set_rollback(
    document: &Value,
    path: &str,
    expected: &Value,
) -> Result<JsonSetRollback, CaduceusError> {
    validate_dotted(path)?;
    if !document.is_object() {
        return Err(config_error("caduceus-household-config-path-invalid".to_string()));
    }
    let parts: Vec<&str> = path.split('.').collect();
    let mut current = Some(document);
    let mut introduced_ancestors = Vec::new();
    for (index, key) in parts[..parts.len() - 1].iter().enumerate() {
        let prefix = parts[..=index].join(".");
        match current.and_then(|value| value.get(*key)) {
            Some(value) if value.is_object() => current = Some(value),
            Some(_) => return Err(config_error("caduceus-household-config-path-invalid".to_string())),
            None => {
                introduced_ancestors.push(prefix);
                current = None;
            }
        }
    }
    Ok(JsonSetRollback {
        path: path.to_string(),
        previous: get_dotted(document, path).cloned(),
        expected: expected.clone(),
        introduced_ancestors,
    })
}

fn prune_empty_ancestors(document: &mut Value, ancestors: &[String]) -> Result<(), CaduceusError> {
    for path in ancestors.iter().rev() {
        let is_empty_object = get_dotted(document, path)
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty);
        if is_empty_object {
            remove_dotted(document, path)?;
        }
    }
    Ok(())
}

/// Atomically replace a Caduceus-owned file with a fully synced, owner-created
/// sibling. Callers validate and render before this boundary so a refusal never
/// changes the prior durable bytes.
pub fn atomic_write_owned(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CaduceusError> {
    ensure_not_symlink_target(path)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "state.json".to_string());
    let temporary = path.with_file_name(format!("{file_name}.tmp.{}", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|error| config_io_error("caduceus-household-config-write-failed", error))?;
    let config_path = self::path(paths::APPLIANCE_CONFIG);
    let is_household_config = path == config_path.as_path();
    let effective_mode = if is_household_config {
        OWNED_FILE_MODE
    } else {
        mode
    };
    let result = (|| -> Result<(), CaduceusError> {
        if is_household_config && unsafe { libc::geteuid() } == 0 {
            let (uid, _) = super::os::passwd_ids_by_name(c"caduceus")
                .map_err(|error| match error {
                    super::os::NssError::Lookup(error) => config_error(format!("caduceus-config-user-lookup-failed: {error}")),
                    _ => config_error("caduceus-config-user-lookup-failed"),
                })?
                .ok_or_else(|| config_error("caduceus-config-user-missing".to_owned()))?;
            let gid = caduceus_group_id()?;
            if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
                return Err(config_io_error("caduceus-household-config-write-failed", std::io::Error::last_os_error()));
            }
        }
        file.set_permissions(fs::Permissions::from_mode(effective_mode))
            .map_err(|error| config_io_error("caduceus-household-config-write-failed", error))?;
        file.write_all(bytes).map_err(|error| config_io_error("caduceus-household-config-write-failed", error))?;
        file.sync_all().map_err(|error| config_io_error("caduceus-household-config-write-failed", error))?;
        ensure_not_symlink_target(path)?;
        fs::rename(&temporary, path).map_err(|error| config_io_error("caduceus-household-config-write-failed", error))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn ensure_not_symlink_target(path: &Path) -> Result<(), CaduceusError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(config_error(CONFIG_TARGET_SYMLINK)),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(config_io_error("caduceus-household-config-target-inspection-failed", error)),
    }
}

fn caduceus_group_id() -> Result<libc::gid_t, CaduceusError> {
    // This lookup historically grows until the NSS record fits.
    match super::os::group_id_by_name(c"caduceus", usize::MAX) {
        Ok(Some(gid)) => Ok(gid),
        Ok(None) => Err(config_error("caduceus-config-group-missing".to_string())),
        Err(super::os::NssError::Lookup(error)) => {
            Err(config_error(format!("caduceus-config-group-lookup-failed: {error}")))
        }
        Err(_) => Err(config_error("caduceus-config-group-lookup-failed".to_string())),
    }
}

/// The directory fd drops before the in-process mutex, releasing the flock first.
pub struct TransactionGuard {
    _directory: fs::File,
    _mutex: std::sync::MutexGuard<'static, ()>,
}

/// Shared with paired Xenia transactions. Acquire before reading either document;
/// callers must release it before network I/O and must not call mutate while held.
pub fn transaction_lock() -> Result<TransactionGuard, CaduceusError> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let mutex = LOCK.lock().map_err(|_| config_error("caduceus-household-config-lock-unavailable"))?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path(paths::APPLIANCE_DIR))
        .map_err(|_| config_error("caduceus-household-config-lock-unavailable"))?;
    loop {
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Err(config_error("caduceus-household-config-lock-unavailable".to_owned()));
        }
    }
    Ok(TransactionGuard { _directory: directory, _mutex: mutex })
}

fn mutate(op: &str, target: &str, update: Value) -> Result<Value, CaduceusError> {
    mutate_with_rollback(op, target, update, None, None)
}

fn mutate_with_rollback(
    op: &str,
    target: &str,
    update: Value,
    capture_rollback: Option<&mut Option<JsonSetRollback>>,
    restore: Option<JsonSetRollback>,
) -> Result<Value, CaduceusError> {
    let started = Instant::now();
    let _guard = transaction_lock()?;
    let resolved = resolve()?;
    ensure_not_symlink_target(&resolved.fs_path)?;
    if !resolved.fs_path.is_file() {
        return Err(config_error("caduceus-household-config-installed-path-missing".to_string()));
    }
    let mut document = read_document(&resolved)?;
    let before = document.clone();
    #[cfg(leaf_portals)]
    let restoring = restore.is_some();
    if let Some(rollback) = restore.as_ref() {
        if get_dotted(&document, &rollback.path) != Some(&rollback.expected) {
            return Err(config_error("caduceus-household-config-rollback-conflict".to_string()));
        }
    }
    if let Some(capture) = capture_rollback {
        if op != "set" {
            return Err(config_error("caduceus-household-config-rollback-set-required".to_string()));
        }
        *capture = Some(json_set_rollback(&before, target, &update)?);
    }
    let keys_touched: Vec<String> = if let Some(rollback) = restore {
        if let Some(previous) = rollback.previous {
            set_dotted(&mut document, &rollback.path, previous)?;
        } else {
            remove_dotted(&mut document, &rollback.path)?;
            prune_empty_ancestors(&mut document, &rollback.introduced_ancestors)?;
        }
        vec![rollback.path]
    } else if op == "set" {
        set_dotted(&mut document, target, update)?;
        vec![target.to_string()]
    } else {
        let Value::Object(ref merge) = update else {
            return Err(config_error("caduceus-household-config-patch-object-required".to_string()));
        };
        let keys = merge.keys().cloned().collect();
        deep_merge(&mut document, update);
        keys
    };
    #[cfg(leaf_portals)]
    if !restoring {
        super::portals_registry::guard_native_portals(&before, &document)?;
    }
    if document == before {
        return Ok(json!({
            "schema": "caduceus.household-config.mutation.v1",
            "ok": true,
            "profile": resolved.profile,
            "op": op,
            "path": resolved.device_path,
            "changed": false,
            "keysTouched": keys_touched,
            "firstMissingSignal": "none",
        }));
    }
    let stamp = Utc::now().format("%Y%m%dT%H%M%S%9fZ").to_string();
    let mut rendered = serde_json::to_vec_pretty(&document)
        .map_err(|_| config_error("caduceus-household-config-render-failed"))?;
    rendered.push(b'\n');
    atomic_write_owned(&resolved.fs_path, &rendered, OWNED_FILE_MODE).map_err(|error| {
        if error.signal() == CONFIG_TARGET_SYMLINK {
            error
        } else {
            config_error("caduceus-household-config-write-failed")
        }
    })?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let details = household_config_details(op, duration_ms, target, &keys_touched, &before, &document);
    write_household_config_receipt(op, &stamp, details);
    let receipt = json!({
        "schema": "caduceus.household-config.mutation.v1",
        "ok": true,
        "profile": resolved.profile,
        "op": op,
        "path": resolved.device_path,
        "changed": true,
        "keysTouched": keys_touched,
        "firstMissingSignal": "none",
    });
    Ok(receipt)
}

/// Update one declaration block under the same lock and owner-write boundary
/// as the other household writers. The caller owns the metadata-only log line.
pub(crate) fn update_block_json<F>(key: &str, update: F) -> Result<(Option<Value>, bool), CaduceusError>
where
    F: FnOnce(Option<&Value>) -> Result<Option<Value>, CaduceusError>,
{
    validate_dotted(key)?;
    if key.contains('.') {
        return Err(config_error("caduceus-household-config-block-invalid"));
    }
    let _guard = transaction_lock()?;
    let resolved = resolve()?;
    ensure_not_symlink_target(&resolved.fs_path)?;
    if !resolved.fs_path.is_file() {
        return Err(config_error("caduceus-household-config-installed-path-missing"));
    }
    let mut document = read_document(&resolved)?;
    let object = document.as_object_mut()
        .ok_or_else(|| config_error("caduceus-household-config-invalid".to_string()))?;
    let next = update(object.get(key))?;
    if object.get(key) == next.as_ref() {
        return Ok((next, false));
    }
    match &next {
        Some(value) => { object.insert(key.to_owned(), value.clone()); }
        None => { object.remove(key); }
    }
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|_| config_error("caduceus-household-config-render-failed"))?;
    bytes.push(b'\n');
    atomic_write_owned(&resolved.fs_path, &bytes, OWNED_FILE_MODE)
        .map_err(|_| config_error("caduceus-household-config-write-failed"))?;
    Ok((next, true))
}

#[cfg(leaf_portals)]
fn skip_json_space(bytes: &[u8], mut offset: usize) -> usize {
    while matches!(bytes.get(offset), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        offset += 1;
    }
    offset
}

#[cfg(leaf_portals)]
fn spanned_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    offset: usize,
) -> Result<(T, Range<usize>), CaduceusError> {
    let start = skip_json_space(bytes, offset);
    let mut stream = serde_json::Deserializer::from_slice(&bytes[start..]).into_iter::<T>();
    let value = stream
        .next()
        .and_then(Result::ok)
        .ok_or_else(|| config_error("caduceus-household-config-invalid"))?;
    Ok((value, start..start + stream.byte_offset()))
}

/// Find the effective member and the insertion point after the last member.
/// The last occurrence wins, just as in the parsed household document.
#[cfg(leaf_portals)]
fn json_member(
    bytes: &[u8],
    object: usize,
    wanted: &str,
) -> Result<(Option<Range<usize>>, usize), CaduceusError> {
    let invalid = "caduceus-household-config-invalid";
    if bytes.get(object) != Some(&b'{') {
        return Err(config_error(invalid));
    }
    let mut offset = object + 1;
    let mut member = None;
    if bytes.get(skip_json_space(bytes, offset)) == Some(&b'}') {
        return Ok((None, offset));
    }
    loop {
        let (key, key_span) = spanned_json::<String>(bytes, offset)?;
        let colon = skip_json_space(bytes, key_span.end);
        if bytes.get(colon) != Some(&b':') {
            return Err(config_error(invalid));
        }
        let (_, span) = spanned_json::<serde::de::IgnoredAny>(bytes, colon + 1)?;
        let end = span.end;
        if key == wanted {
            member = Some(span);
        }
        let delimiter = skip_json_space(bytes, end);
        match bytes.get(delimiter) {
            Some(b'}') => return Ok((member, end)),
            Some(b',') => offset = delimiter + 1,
            _ => return Err(config_error(invalid)),
        }
    }
}

/// Replace or append one array entry under the household writer lock. Preserve
/// the source bytes of every sibling, including entries outside the edited row.
/// Only the final member may be absent; never reshape its parent objects.
#[cfg(leaf_portals)]
pub(crate) fn update_array_entry_json(
    path: &str,
    edit: impl FnOnce(&[Value]) -> Result<(usize, Value), CaduceusError>,
) -> Result<(Vec<Value>, bool), CaduceusError> {
    validate_dotted(path)?;
    let parent_invalid = "caduceus-household-config-array-parent-invalid";
    let (parent_path, key) = path.rsplit_once('.').ok_or_else(|| config_error(parent_invalid))?;
    let _guard = transaction_lock()?;
    let resolved = resolve()?;
    ensure_not_symlink_target(&resolved.fs_path)?;
    if !resolved.fs_path.is_file() {
        return Err(config_error("caduceus-household-config-installed-path-missing"));
    }
    let mut bytes = fs::read(&resolved.fs_path)
        .map_err(|_| config_error("caduceus-household-config-missing"))?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|_| config_error("caduceus-household-config-invalid"))?;
    let parent = get_dotted(&document, parent_path)
        .and_then(Value::as_object)
        .ok_or_else(|| config_error(parent_invalid))?;
    let mut entries = match parent.get(key) {
        Some(Value::Array(entries)) => entries.clone(),
        None => Vec::new(),
        Some(_) => return Err(config_error("caduceus-household-config-array-invalid")),
    };
    let (index, entry) = edit(&entries)?;
    if index > entries.len() {
        return Err(config_error("caduceus-household-config-array-index-invalid"));
    }
    if entries.get(index) == Some(&entry) {
        return Ok((entries, false));
    }

    let mut object = skip_json_space(&bytes, 0);
    for key in parent_path.split('.') {
        object = json_member(&bytes, object, key)?.0.ok_or_else(|| config_error(parent_invalid))?.start;
    }
    let (array, insert_member_at) = json_member(&bytes, object, key)?;
    let mut replacement = Vec::new();
    let render_failed = "caduceus-household-config-render-failed";
    let span = if let Some(array) = &array {
        let mut end = array.start + 1;
        let mut offset = end;
        for _ in 0..index {
            end = spanned_json::<serde::de::IgnoredAny>(&bytes, offset)?.1.end;
            offset = skip_json_space(&bytes, end) + 1;
        }
        if index < entries.len() {
            spanned_json::<serde::de::IgnoredAny>(&bytes, offset)?.1
        } else {
            if index != 0 {
                replacement.push(b',');
            }
            end..end
        }
    } else {
        if !parent.is_empty() {
            replacement.push(b',');
        }
        serde_json::to_writer(&mut replacement, key).map_err(|_| config_error(render_failed))?;
        replacement.extend_from_slice(b":[");
        insert_member_at..insert_member_at
    };
    serde_json::to_writer(&mut replacement, &entry).map_err(|_| config_error(render_failed))?;
    if array.is_none() {
        replacement.push(b']');
    }
    bytes.splice(span, replacement);
    atomic_write_owned(&resolved.fs_path, &bytes, OWNED_FILE_MODE)
        .map_err(|_| config_error("caduceus-household-config-write-failed"))?;
    if index == entries.len() {
        entries.push(entry);
    } else {
        entries[index] = entry;
    }
    Ok((entries, true))
}

/// Remove one array entry under the household writer lock without rewriting
/// the array or even discarding whitespace around the entry and its comma.
#[cfg(leaf_portals)]
pub(crate) fn remove_array_entry_json(
    path: &str,
    select: impl FnOnce(&[Value]) -> Result<Option<usize>, CaduceusError>,
) -> Result<(Vec<Value>, bool), CaduceusError> {
    validate_dotted(path)?;
    let _guard = transaction_lock()?;
    let resolved = resolve()?;
    ensure_not_symlink_target(&resolved.fs_path)?;
    if !resolved.fs_path.is_file() {
        return Err(config_error("caduceus-household-config-installed-path-missing"));
    }
    let mut bytes = fs::read(&resolved.fs_path)
        .map_err(|_| config_error("caduceus-household-config-missing"))?;
    let invalid = "caduceus-household-config-invalid";
    let document: Value = serde_json::from_slice(&bytes).map_err(|_| config_error(invalid))?;
    let Some(array) = get_dotted(&document, path) else {
        return Ok((Vec::new(), false));
    };
    let mut entries = array
        .as_array()
        .ok_or_else(|| config_error("caduceus-household-config-array-invalid"))?
        .clone();
    let Some(index) = select(&entries)? else {
        return Ok((entries, false));
    };
    if index >= entries.len() {
        return Err(config_error("caduceus-household-config-array-index-invalid"));
    }

    let mut offset = skip_json_space(&bytes, 0);
    for key in path.split('.') {
        offset = json_member(&bytes, offset, key)?.0.ok_or_else(|| config_error(invalid))?.start;
    }
    if bytes.get(offset) != Some(&b'[') {
        return Err(config_error(invalid));
    }
    offset += 1;
    let mut preceding_comma = None;
    for _ in 0..index {
        let (_, span) = spanned_json::<serde::de::IgnoredAny>(&bytes, offset)?;
        let comma = skip_json_space(&bytes, span.end);
        if bytes.get(comma) != Some(&b',') {
            return Err(config_error(invalid));
        }
        preceding_comma = Some(comma);
        offset = comma + 1;
    }
    let (_, span) = spanned_json::<serde::de::IgnoredAny>(&bytes, offset)?;
    let following = skip_json_space(&bytes, span.end);
    // Remove the later span first so the earlier offsets stay valid.
    match bytes.get(following) {
        Some(b',') if index + 1 < entries.len() => {
            bytes.remove(following);
            drop(bytes.drain(span));
        }
        Some(b']') if index + 1 == entries.len() => {
            drop(bytes.drain(span));
            if let Some(comma) = preceding_comma {
                bytes.remove(comma);
            }
        }
        _ => return Err(config_error(invalid)),
    }
    atomic_write_owned(&resolved.fs_path, &bytes, OWNED_FILE_MODE)
        .map_err(|_| config_error("caduceus-household-config-write-failed"))?;
    entries.remove(index);
    Ok((entries, true))
}

pub fn set_json(path: &str, value: Value) -> Result<Value, CaduceusError> {
    mutate("set", path, value)
}

pub(crate) fn set_json_with_rollback(
    path: &str,
    value: Value,
    rollback: &mut Option<JsonSetRollback>,
) -> Result<Value, CaduceusError> {
    *rollback = None;
    mutate_with_rollback("set", path, value, Some(rollback), None)
}

pub(crate) fn restore_json_set(rollback: JsonSetRollback) -> Result<Value, CaduceusError> {
    let path = rollback.path.clone();
    mutate_with_rollback("restore", &path, Value::Null, None, Some(rollback))
}

pub fn patch_json(merge: Value) -> Result<Value, CaduceusError> {
    mutate("patch", "household-config", merge)
}
