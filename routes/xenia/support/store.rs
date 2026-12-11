use super::{observation, seat, Refusal, Result, XENIA};
use crate::shared::config;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;

pub const CONFIG: &str = "/etc/appliance/config.json";
pub const REGISTER: &str = "/etc/appliance/xenia.json";

const MAX_NSS_BUFFER_SIZE: usize = 1_048_576;

fn nss_buffer(size_hint: libc::c_int) -> Vec<u8> {
    let suggested = unsafe { libc::sysconf(size_hint) };
    let size = if suggested > 0 {
        usize::try_from(suggested).unwrap_or(16_384)
    } else {
        16_384
    };
    vec![0; size.min(MAX_NSS_BUFFER_SIZE)]
}

fn grow_nss_buffer(buffer: &mut Vec<u8>, component: &str, key: &str) -> Result<()> {
    let next = buffer
        .len()
        .checked_mul(2)
        .filter(|size| *size <= MAX_NSS_BUFFER_SIZE)
        .ok_or_else(|| observation(component, key, "nss-lookup-buffer-exhausted"))?;
    buffer.resize(next, 0);
    Ok(())
}

fn passwd_ids_by_name(name: &CString, key: &str) -> Result<Option<(libc::uid_t, libc::gid_t)>> {
    let mut buffer = nss_buffer(libc::_SC_GETPW_R_SIZE_MAX);
    loop {
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, "G", key)?;
            continue;
        }
        if status != 0 {
            return Err(observation(
                "G",
                key,
                format!(
                    "passwd-lookup-failed: {}",
                    std::io::Error::from_raw_os_error(status)
                ),
            ));
        }
        if found.is_null() {
            return Ok(None);
        }
        let record = unsafe { record.assume_init() };
        return Ok(Some((record.pw_uid, record.pw_gid)));
    }
}

fn group_id_by_name(name: &CString, key: &str) -> Result<Option<libc::gid_t>> {
    let mut buffer = nss_buffer(libc::_SC_GETGR_R_SIZE_MAX);
    loop {
        let mut record = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, "G", key)?;
            continue;
        }
        if status != 0 {
            return Err(observation(
                "G",
                key,
                format!(
                    "group-lookup-failed: {}",
                    std::io::Error::from_raw_os_error(status)
                ),
            ));
        }
        if found.is_null() {
            return Ok(None);
        }
        let record = unsafe { record.assume_init() };
        return Ok(Some(record.gr_gid));
    }
}

fn passwd_name_by_uid(uid: libc::uid_t, key: &str) -> Result<String> {
    let mut buffer = nss_buffer(libc::_SC_GETPW_R_SIZE_MAX);
    loop {
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, "transaction", key)?;
            continue;
        }
        if status != 0 {
            return Err(observation(
                "transaction",
                key,
                format!(
                    "passwd-uid-lookup-failed: {}",
                    std::io::Error::from_raw_os_error(status)
                ),
            ));
        }
        if found.is_null() {
            return Err(observation(
                "transaction",
                key,
                format!("passwd-uid-lookup-absent: {uid}"),
            ));
        }
        let record = unsafe { record.assume_init() };
        if record.pw_name.is_null() {
            return Err(observation("transaction", key, "passwd-uid-name-absent"));
        }
        return Ok(unsafe { CStr::from_ptr(record.pw_name) }
            .to_string_lossy()
            .into_owned());
    }
}

fn group_name_by_gid(gid: libc::gid_t, key: &str) -> Result<String> {
    let mut buffer = nss_buffer(libc::_SC_GETGR_R_SIZE_MAX);
    loop {
        let mut record = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getgrgid_r(
                gid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE {
            grow_nss_buffer(&mut buffer, "transaction", key)?;
            continue;
        }
        if status != 0 {
            return Err(observation(
                "transaction",
                key,
                format!(
                    "group-gid-lookup-failed: {}",
                    std::io::Error::from_raw_os_error(status)
                ),
            ));
        }
        if found.is_null() {
            return Err(observation(
                "transaction",
                key,
                format!("group-gid-lookup-absent: {gid}"),
            ));
        }
        let record = unsafe { record.assume_init() };
        if record.gr_name.is_null() {
            return Err(observation("transaction", key, "group-gid-name-absent"));
        }
        return Ok(unsafe { CStr::from_ptr(record.gr_name) }
            .to_string_lossy()
            .into_owned());
    }
}

fn owner_refusal(message: &str, suggestion: String) -> Refusal {
    Refusal::new("G", "manifest.install.owner", message, &suggestion)
}

pub fn owner_ids(owner: &str) -> Result<(libc::uid_t, libc::gid_t)> {
    if owner == "root" {
        return Err(owner_refusal(
            "owner-root-forbidden",
            "Choose an existing non-root passwd account for manifest.install.owner.".into(),
        ));
    }
    let name = CString::new(owner).map_err(|_| {
        owner_refusal(
            "owner-absent",
            format!("Create the passwd account '{owner}' before admission."),
        )
    })?;
    let Some((uid, primary_gid)) = passwd_ids_by_name(&name, "manifest.install.owner")? else {
        return Err(owner_refusal(
            "owner-absent",
            format!("Create the passwd account '{owner}' before admission."),
        ));
    };
    if uid == 0 {
        return Err(owner_refusal(
            "owner-root-forbidden",
            format!("Choose a non-root passwd account instead of '{owner}'."),
        ));
    }
    let group = CString::new("xenia").unwrap();
    let gid = group_id_by_name(&group, "manifest.install.owner")?.unwrap_or(primary_gid);
    Ok((uid, gid))
}

struct Seat {
    value: Value,
    observed: Value,
    changed: bool,
    attempt: &'static str,
}

fn ensure_process_seat(proposed: &Value, id: &str) -> Result<Option<Seat>> {
    if proposed["kind"].as_str() != Some("cartridge-process")
        || proposed.pointer("/source/kind").and_then(Value::as_str) == Some("own-service") {
        return Ok(None);
    }
    let owner = proposed["install"]["owner"].as_str().ok_or_else(|| {
        owner_refusal(
            "owner-absent",
            "Declare an existing non-root passwd account in manifest.install.owner.".into(),
        )
    })?;
    let (uid, gid) = owner_ids(owner)?;
    let root = config::path("/var/lib/xenia");
    match fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => {
            return Err(Refusal::new(
                "transaction",
                "/var/lib/xenia",
                "seat-root-absent",
                "Create the real directory /var/lib/xenia before admitting process guests.",
            ))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(Refusal::new(
                "transaction",
                "/var/lib/xenia",
                "seat-root-absent",
                "Create the real directory /var/lib/xenia before admitting process guests.",
            ))
        }
        Err(error) => {
            return Err(observation(
                "transaction",
                "/var/lib/xenia",
                error.to_string(),
            ))
        }
    };

    let device_path = format!("/var/lib/xenia/{id}");
    let path = config::path(&device_path);
    let existed_before = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Refusal::new(
                "transaction",
                &device_path,
                "seat-not-a-directory",
                "Replace the named seat with a real directory before admission.",
            ))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(observation("transaction", &device_path, error.to_string())),
    };
    let argv = vec![
        crate::gate::snake::XENOS_LAUNCHER_PATH.to_string(),
        "seat".to_string(),
        id.to_string(),
    ];
    let envelope =
        crate::gate::snake::route_envelope("xenia/admit", &json!({"id": id, "owner": owner}));
    let walked =
        crate::gate::snake::run_launcher(&argv, &envelope, std::time::Duration::from_secs(30))
            .map_err(|error| {
                let signal = if matches!(error.as_str(), "xenos-launcher-absent" | "xenos-launcher-unavailable") {
                    "seat-launcher-unavailable"
                } else {
                    "seat-launcher-refused"
                };
                observation("transaction", &device_path, signal)
            })?;
    if walked.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(observation(
            "transaction",
            &device_path,
            "seat-launcher-refused",
        ));
    }
    let raw_stdout = walked
        .get("rawChildStdout")
        .and_then(Value::as_str)
        .ok_or_else(|| observation("transaction", &device_path, "seat-receipt-invalid"))?;
    serde_json::from_str::<Value>(raw_stdout.trim())
        .map_err(|_| observation("transaction", &device_path, "seat-receipt-invalid"))?;
    let receipt = walked
        .get("receiptPayload")
        .ok_or_else(|| observation("transaction", &device_path, "seat-receipt-invalid"))?;
    if receipt.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("id").and_then(Value::as_str) != Some(id)
        || receipt.get("path").and_then(Value::as_str) != Some(device_path.as_str())
        || receipt.get("owner").and_then(Value::as_str) != Some(owner)
    {
        return Err(observation(
            "transaction",
            &device_path,
            "seat-receipt-mismatch",
        ));
    }
    let changed = receipt
        .get("changed")
        .and_then(Value::as_bool)
        .ok_or_else(|| observation("transaction", &device_path, "seat-receipt-invalid"))?;
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| observation("transaction", &device_path, error.to_string()))?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != uid
        || metadata.gid() != gid
        || metadata.mode() & 0o7777 != 0o750
    {
        return Err(observation(
            "transaction",
            &device_path,
            "seat-act-did-not-converge",
        ));
    }
    let observed_owner = passwd_name_by_uid(metadata.uid(), &device_path)?;
    let observed_group = group_name_by_gid(metadata.gid(), &device_path)?;
    let observed_mode = format!("{:04o}", metadata.mode() & 0o7777);
    let created = !existed_before && changed;
    let attempt = if changed {
        if created {
            "created"
        } else {
            "corrected"
        }
    } else {
        "unchanged"
    };
    Ok(Some(Seat {
        value: json!({"path": device_path, "created": created}),
        observed: json!({
            "owner": observed_owner,
            "group": observed_group,
            "mode": observed_mode
        }),
        changed,
        attempt,
    }))
}

#[derive(Clone)]
pub struct House {
    pub config: Value,
    pub register: Value,
}

/// Caller owns config::transaction_lock for the entire pair's observation.
pub fn read() -> Result<House> {
    let bytes =
        fs::read(config::path(CONFIG)).map_err(|e| observation("A", CONFIG, e.to_string()))?;
    let config: Value =
        serde_json::from_slice(&bytes).map_err(|e| observation("A", CONFIG, e.to_string()))?;
    if !config.get("tabs").is_some_and(Value::is_object) {
        return Err(Refusal::new(
            "A",
            "config.tabs",
            "house-unsound: tabs is not an object",
            "Restore a JSON config with a tabs object.",
        ));
    }
    Ok(House {
        config,
        register: read_register()?,
    })
}

// Atomic register replacement permits a non-perturbing PID 2 lookup without
// the paired config transaction or a launcher/runtime observation.
fn read_register() -> Result<Value> {
    // PID 2 can read the register before the Xenia router starts up.
    seat::startup().map_err(|error| observation("schema", "startup", error))?;
    let register = match fs::read(config::path(REGISTER)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| observation("A", REGISTER, format!("register-json-invalid: {e}")))?,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            json!({"schema": XENIA, "xenoi": {}, "written_at": 0})
        }
        Err(error) => return Err(observation("A", REGISTER, error.to_string())),
    };
    seat::form(XENIA, Some("register"), &register, "A", "register")?;
    let xenoi = register["xenoi"]
        .as_object()
        .ok_or_else(|| observation("A", "register.xenoi", "register-map-invalid"))?;
    for (id, entry) in xenoi {
        seat::field(
            XENIA,
            "id",
            &json!(id),
            "A",
            &format!("register.xenoi.{id}"),
        )?;
        if entry["id"].as_str() != Some(id) {
            return Err(observation(
                "A",
                &format!("register.xenoi.{id}.id"),
                "register-identity-mismatch",
            ));
        }
    }
    Ok(register)
}

#[cfg(leaf_pid2)]
fn blob_guest_id(entry: &Value) -> Option<&str> {
    let source = entry.get("source")?;
    let release = source.get("kind").is_none_or(|kind| kind.as_str() == Some("release"))
        && source.get("release_repo").and_then(Value::as_str).is_some_and(|repo| !repo.is_empty());
    if release && entry["kind"].as_str() == Some("cartridge-process") {
        entry["id"].as_str()
    } else {
        None
    }
}

#[cfg(leaf_pid2)]
pub(crate) fn blob_guest_unit(entry: &Value) -> Option<String> {
    blob_guest_id(entry).map(|id| format!("{id}.service"))
}

#[cfg(leaf_pid2)]
pub(crate) fn has_blob_guest(id: &str) -> bool {
    read_register().is_ok_and(|register| {
        register["xenoi"].get(id).and_then(blob_guest_id) == Some(id)
    })
}

#[cfg(leaf_pid2)]
pub(crate) fn blob_guest_units() -> Result<(i64, Vec<String>)> {
    // Wait for any in-flight install/rollback before taking a durable slot
    // snapshot. Release this lock before PID 2 takes its own action locks.
    let _xenia = xenia_lock()?;
    let register = read_register()?;
    let written_at = register["written_at"].as_i64()
        .ok_or_else(|| observation("A", "register.written_at", "register-timestamp-invalid"))?;
    let mut units: Vec<_> = register["xenoi"].as_object().into_iter()
        .flat_map(|entries| entries.values().filter_map(blob_guest_unit))
        .collect();
    units.sort_unstable();
    Ok((written_at, units))
}

pub fn snapshot() -> Result<House> {
    let _lock = config::transaction_lock().map_err(|e| observation("A", "config.lock", e))?;
    read()
}

pub fn same_declaration(existing: &Value, proposed: &Value) -> bool {
    let mut existing = existing.clone();
    let mut proposed = proposed.clone();
    for value in [&mut existing, &mut proposed] {
        if let Some(object) = value.as_object_mut() {
            object.remove("installed");
            object.remove("discovered");
        }
    }
    existing == proposed
}

fn write(path: &str, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| observation("transaction", path, e.to_string()))?;
    bytes.push(b'\n');
    config::atomic_write_owned(&config::path(path), &bytes, 0o660)
        .map_err(|e| observation("transaction", path, e))
}

fn launcher(verb: &str, id: &str) -> Result<Value> {
    let argv = vec![crate::gate::snake::XENOS_LAUNCHER_PATH.to_owned(), verb.to_owned(), id.to_owned()];
    let envelope = crate::gate::snake::route_envelope(&format!("xenia/{verb}"), &json!({"id": id}));
    let walked = crate::gate::snake::run_launcher(&argv, &envelope, std::time::Duration::from_secs(300))
        .map_err(|error| observation("transaction", "launcher", error))?;
    let failure_exit = matches!(walked.pointer("/refusal/exitCode").and_then(Value::as_i64), Some(1 | 2));
    let receipt = walked.get("receiptPayload").cloned().ok_or_else(|| {
        let mut error = observation("transaction", "launcher", "install-receipt-absent");
        error.confirmed_launcher_failure = failure_exit; error
    })?;
    if !receipt.is_object() {
        let suggestion = if walked["ok"] == true {
            "Launcher exited 0; restore its single-object answer before repeating this door."
        } else {
            "Launcher did not exit 0; restore its single-object answer before repeating this door."
        };
        let mut error = Refusal::new("transaction", "launcher", "launcher-answer-not-an-object", suggestion);
        error.confirmed_launcher_failure = failure_exit;
        return Err(error);
    }
    if let Err(mut error) = seat::form("appliance.xenia.install.v1", None, &receipt, "transaction", "receipt") {
        if let Some(signal) = receipt["signal"].as_str().filter(|signal| *signal != "none") {
            error.message = format!("{}; launcher-signal: {signal}", error.message);
        }
        error.confirmed_launcher_failure = failure_exit;
        error.receipt = Some(receipt); return Err(error);
    }
    if receipt["id"].as_str() != Some(id) || receipt["verb"].as_str() != Some(verb) {
        let mut error = observation("transaction", "receipt", "install-receipt-identity-mismatch");
        error.confirmed_launcher_failure = failure_exit;
        error.receipt = Some(receipt); return Err(error);
    }
    let ok = receipt["ok"].as_bool().unwrap_or(false);
    let exit_matches = if ok { walked["ok"].as_bool() == Some(true) } else {
        walked["ok"].as_bool() == Some(false) && failure_exit
    };
    if !exit_matches {
        let mut error = observation("transaction", "receipt", "install-receipt-exit-mismatch");
        error.confirmed_launcher_failure = failure_exit;
        error.receipt = Some(receipt);
        return Err(error);
    }
    if !ok {
        let signal = receipt["signal"].as_str().filter(|signal| *signal != "none")
            .unwrap_or("install-receipt-signal-absent");
        let mut error = Refusal::new("transaction", "launcher", signal, "Correct the launcher signal and repeat this door.");
        error.confirmed_launcher_failure = true;
        error.receipt = Some(receipt);
        return Err(error);
    }
    if receipt["signal"] != "none" {
        let mut error = observation("transaction", "receipt.signal", "install-receipt-success-signal-mismatch");
        error.receipt = Some(receipt); return Err(error);
    }
    if verb == "install" && receipt["source_sha"].as_str().is_none() {
        let mut error = observation("transaction", "receipt.source_sha", "install-source-sha-absent");
        error.receipt = Some(receipt); return Err(error);
    }
    Ok(receipt)
}

fn xenia_lock() -> Result<std::sync::MutexGuard<'static, ()>> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().map_err(|_| observation("transaction", "xenia.lock", "xenia-lock-poisoned"))
}

fn rollback_admit(previous: &House, current: &mut House, id: &str, register_was_present: bool, entry_changed: bool, row_changed: bool) -> Result<()> {
    let row_result = (|| -> Result<()> {
        if row_changed {
            let tabs = current.config["tabs"].as_object_mut().ok_or_else(|| observation("transaction", "tabs", "tabs-map-invalid"))?;
            match previous.config["tabs"].get(id) { Some(row) => { tabs.insert(id.into(), row.clone()); }, None => { tabs.remove(id); } }
            write(CONFIG, &current.config)?;
        }
        Ok(())
    })();
    let entry_result = (|| -> Result<()> {
        if entry_changed {
            current.register["xenoi"].as_object_mut().ok_or_else(|| observation("transaction", "xenoi", "register-map-invalid"))?.remove(id);
            let mut comparison = current.register.clone();
            comparison["written_at"] = previous.register["written_at"].clone();
            if !register_was_present && comparison == previous.register {
                match fs::remove_file(config::path(REGISTER)) {
                    Ok(()) => {},
                    Err(error) if error.kind() == ErrorKind::NotFound => {},
                    Err(error) => return Err(observation("transaction", REGISTER, format!("register-rollback-failed: {error}"))),
                }
            } else {
                current.register["written_at"] = json!(chrono::Utc::now().timestamp());
                write(REGISTER, &current.register)?;
            }
        }
        Ok(())
    })();
    match (row_result, entry_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(mut row), Err(entry)) => { row.message = format!("{}; entry-rollback-failed: {}", row.message, entry.message); Err(row) }
    }
}

/// Called after network validation, under the same process-wide config lock.
/// A changed snapshot is refused rather than validating new bytes using stale
/// remote evidence. Repeating the call observes and validates the new world.
pub fn admit(before: &House, proposed: &Value, row: &Value) -> Result<Value> {
    let _xenia = xenia_lock()?;
    let _lock =
        config::transaction_lock().map_err(|e| observation("transaction", "config.lock", e))?;
    let register_path = config::path(REGISTER);
    let register_was_present = match fs::symlink_metadata(&register_path) {
        Ok(_) => true,
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(observation("transaction", REGISTER, error.to_string())),
    };
    let mut current = read()?;
    if current.config != before.config || current.register != before.register {
        return Err(observation(
            "transaction",
            "house",
            "house-changed-during-validation: repeat against current bytes",
        ));
    }
    let id = proposed["id"]
        .as_str()
        .ok_or_else(|| observation("transaction", "entry.id", "entry-id-absent"))?;
    let prior = current.register["xenoi"].get(id);
    let entry = match prior {
        Some(existing) if same_declaration(existing, proposed) => existing.clone(),
        Some(_) => {
            return Err(Refusal::new(
                "D",
                "entry.id",
                "owned-entry-differs",
                "Remove the existing guest before replacing its declaration.",
            ))
        }
        None => proposed.clone(),
    };
    let entry_changed = prior.is_none();
    let row_changed = current.config["tabs"].get(id) != Some(row);
    let previous_register = current.register.clone();
    if entry_changed {
        current.register["xenoi"]
            .as_object_mut()
            .unwrap()
            .insert(id.into(), entry.clone());
        current.register["written_at"] = json!(chrono::Utc::now().timestamp());
        write(REGISTER, &current.register)?;
    }
    let seat = match ensure_process_seat(proposed, id) {
        Ok(seat) => seat,
        Err(seat_error) => {
            if entry_changed {
                let rollback = if register_was_present {
                    write(REGISTER, &previous_register)
                } else {
                    match fs::remove_file(&register_path) {
                        Ok(()) => Ok(()),
                        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(observation("transaction", REGISTER, error.to_string())),
                    }
                };
                if let Err(rollback_error) = rollback {
                    return Err(observation(
                        "transaction",
                        REGISTER,
                        format!("seat-register-rollback-failed: {}", rollback_error.message),
                    ));
                }
            }
            return Err(seat_error);
        }
    };
    // The launcher reads the paired declaration itself; both writes precede it.
    if row_changed {
        current.config["tabs"].as_object_mut().unwrap().insert(id.into(), row.clone());
        if let Err(error) = write(CONFIG, &current.config) {
            if let Err(rollback) = rollback_admit(before, &mut current, id, register_was_present, entry_changed, true) {
                return Err(observation("transaction", "house", format!("admit-rollback-failed: {}; original: {}", rollback.message, error.message)));
            }
            return Err(error);
        }
    }
    let own_service = proposed.pointer("/source/kind").and_then(Value::as_str) == Some("own-service");
    let mut config_guard = Some(_lock);
    let receipt = if own_service { None } else {
        let expected_entry = current.register["xenoi"][id].clone();
        let expected_row = current.config["tabs"][id].clone();
        drop(config_guard.take());
        let launched = launcher("install", id);
        config_guard = Some(config::transaction_lock().map_err(|e| observation("transaction", "config.lock", e))?);
        current = read().map_err(|mut error| {
            error.message = format!("install-returned-house-read-failed: {}", error.message);
            error.receipt = match &launched { Ok(value) => Some(value.clone()), Err(failure) => failure.receipt.clone() };
            error
        })?;
        let entry_matches = current.register["xenoi"].get(id) == Some(&expected_entry);
        let row_matches = current.config["tabs"].get(id) == Some(&expected_row);
        match launched {
            Ok(receipt) if entry_matches && row_matches => Some(receipt),
            Ok(receipt) => {
                let mut error = observation("transaction", "house", "house-changed-during-install: install succeeded; concurrent changes preserved");
                error.receipt = Some(receipt);
                return Err(error);
            }
            Err(mut error) => {
                if error.confirmed_launcher_failure {
                    if let Err(rollback) = rollback_admit(before, &mut current, id, register_was_present,
                        entry_changed && entry_matches, row_changed && row_matches) {
                        error.message = format!("{}; admit-rollback-failed: {}", error.message, rollback.message);
                    }
                } else {
                    error.message = format!("{}; install-outcome-unknown: declaration preserved", error.message);
                }
                if !entry_matches || !row_matches {
                    error.message = format!("{}; house-changed-during-install: concurrent changes preserved", error.message);
                }
                return Err(error);
            }
        }
    };
    let mut entry = entry;
    let mut stamp_changed = false;
    if let Some(receipt) = &receipt {
        let installed = json!({"version": proposed["version"], "source_sha": receipt["source_sha"],
            "kit_band": null, "proved_at": chrono::Utc::now().timestamp(),
            "health": if receipt.pointer("/health/ok").and_then(Value::as_bool) == Some(true) { "healthy" } else { "unknown" }});
        seat::field(XENIA, "installed", &installed, "transaction", "installed").map_err(|mut error| {
            error.message = format!("install-succeeded-stamp-invalid: {}", error.message);
            error.receipt = Some(receipt.clone()); error
        })?;
        if receipt["changed"] == true || entry.pointer("/installed/source_sha") != Some(&receipt["source_sha"]) {
            entry["installed"] = installed;
            current.register["xenoi"][id] = entry.clone();
            current.register["written_at"] = json!(chrono::Utc::now().timestamp());
            write(REGISTER, &current.register).map_err(|mut error| {
                error.message = format!("install-succeeded-stamp-write-failed: {}", error.message);
                error.receipt = Some(receipt.clone()); error
            })?;
            stamp_changed = true;
        }
    }
    let mut result = json!({"entry": entry, "tabs": row, "changed": entry_changed || row_changed || stamp_changed || seat.as_ref().is_some_and(|seat| seat.changed) || receipt.as_ref().is_some_and(|value| value["changed"] == true),
        "attempt": {"entry": if entry_changed {"renamed"} else {"unchanged"}, "row": if row_changed {"renamed"} else {"unchanged"}},
        "final": {"entry_present": true, "row_present": true, "converged": true}});
    if let Some(receipt) = receipt { result["receipt"] = receipt; }
    if let Some(seat) = seat {
        result["seat"] = seat.value;
        result["observed"] = json!({"seat": seat.observed});
        result["attempt"]["seat"] = json!(seat.attempt);
    }
    drop(config_guard);
    Ok(result)
}

pub fn observe(id: &str, field: &str, snapshot: &Value) -> Result<Value> {
    let _xenia = xenia_lock()?;
    let _lock =
        config::transaction_lock().map_err(|e| observation("transaction", "config.lock", e))?;
    let mut current = read()?;
    if current.register["xenoi"].get(id).is_none() {
        return Err(Refusal::new(
            "C",
            "id",
            "entry-absent",
            "Admit the guest before writing an observation.",
        ));
    }
    let row = current.config["tabs"].get(id).cloned().ok_or_else(|| {
        observation(
            "transaction",
            &format!("config.tabs.{id}"),
            "tabs-row-absent",
        )
    })?;
    let entry = current.register["xenoi"]
        .as_object_mut()
        .and_then(|xenoi| xenoi.get_mut(id))
        .ok_or_else(|| observation("transaction", "register.xenoi", "register-map-invalid"))?;
    let previous = entry.get(field).cloned();
    entry
        .as_object_mut()
        .ok_or_else(|| observation("transaction", "entry", "entry-object-invalid"))?
        .insert(field.into(), snapshot.clone());
    seat::form(XENIA, Some("entry"), entry, "observe", "entry")?;
    let entry = entry.clone();
    let written_at = chrono::Utc::now().timestamp();
    current.register["written_at"] = json!(written_at);
    write(REGISTER, &current.register)?;
    Ok(json!({
        "entry": entry,
        "tabs": row,
        "changed": previous.as_ref() != Some(snapshot),
        "attempt": {"snapshot": "replaced", "written_at": "moved"},
        "final": {"entry_present": true, "snapshot": field, "written_at": written_at, "converged": true}
    }))
}

pub fn remove(id: &str) -> Result<Value> {
    seat::field(XENIA, "id", &json!(id), "C", "id")?;
    let _xenia = xenia_lock()?;
    let _lock =
        config::transaction_lock().map_err(|e| observation("transaction", "config.lock", e))?;
    let mut current = read()?;
    let Some(entry) = current.register["xenoi"].get(id).cloned() else {
        // A native row is never removed on the strength of its id alone.
        return Ok(
            json!({"changed": false, "seat_retained": true, "final": {"entry_present": false, "native_row_preserved": true, "converged": true}}),
        );
    };
    let mut config_guard = Some(_lock);
    // Legacy clone registrations remain removable; the retired launcher refuses them.
    let receipt = if matches!(entry.pointer("/source/kind").and_then(Value::as_str), Some("own-service" | "clone")) {
        None
    } else {
        let expected_row = current.config["tabs"].get(id).cloned();
        drop(config_guard.take());
        let receipt = launcher("uninstall", id)?;
        config_guard = Some(config::transaction_lock().map_err(|e| observation("transaction", "config.lock", e))?);
        current = read().map_err(|mut error| {
            error.message = format!("uninstall-succeeded-house-read-failed: {}", error.message);
            error.receipt = Some(receipt.clone()); error
        })?;
        if current.register["xenoi"].get(id) != Some(&entry)
            || current.config["tabs"].get(id) != expected_row.as_ref() {
            let mut error = observation("transaction", "house", "house-changed-during-uninstall: uninstall succeeded; concurrent changes preserved");
            error.receipt = Some(receipt);
            return Err(error);
        }
        Some(receipt)
    };
    let previous_row = current.config["tabs"].get(id).cloned();
    let row_changed = current.config["tabs"]
        .as_object_mut()
        .unwrap()
        .remove(id)
        .is_some();
    if row_changed {
        write(CONFIG, &current.config).map_err(|mut error| {
            if let Some(receipt) = &receipt { error.message = format!("uninstall-succeeded-row-write-failed: {}", error.message); error.receipt = Some(receipt.clone()); }
            error
        })?;
    }
    // The config row is durably absent before removing ownership from register.
    current.register["xenoi"]
        .as_object_mut()
        .unwrap()
        .remove(id);
    current.register["written_at"] = json!(chrono::Utc::now().timestamp());
    if let Err(mut error) = write(REGISTER, &current.register) {
        if let Some(row) = previous_row {
            current.config["tabs"].as_object_mut().unwrap().insert(id.into(), row);
            if let Err(rollback) = write(CONFIG, &current.config) {
                error.message = format!("{}; remove-row-rollback-failed: {}", error.message, rollback.message);
            }
        }
        if let Some(receipt) = &receipt { error.message = format!("uninstall-succeeded-register-write-failed: {}", error.message); error.receipt = Some(receipt.clone()); }
        return Err(error);
    }
    let mut result = json!({"entry": entry, "changed": true, "seat_retained": true,
        "attempt": {"row": if row_changed {"removed"} else {"already-absent"}, "entry": "removed"},
        "final": {"entry_present": false, "row_present": false, "converged": true}});
    if let Some(receipt) = receipt { result["receipt"] = receipt; }
    drop(config_guard);
    Ok(result)
}
