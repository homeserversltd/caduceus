use crate::protocol::receipt_fields::ReceiptFields;
// HomeServer backup-box pairing. The request carries only the digest.
use crate::shared::secret_fields::wipe_string;
#[cfg(leaf_ruyi)]
use crate::shared::secret_fields::wipe_bytes;
use axum::extract::OriginalUri;
use axum::{extract::ConnectInfo, http::StatusCode, response::{IntoResponse, Response}, Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// A report and its generation are serialized under this mutex. Waiters read
// the store only after a changed generation, never on a timer.
type WakeMap = std::collections::HashMap<String, (u64, Instant)>;
static REPORT_WAKE: std::sync::OnceLock<(std::sync::Mutex<WakeMap>, std::sync::Condvar)> = std::sync::OnceLock::new();
fn report_wake() -> &'static (std::sync::Mutex<WakeMap>, std::sync::Condvar) {
    REPORT_WAKE.get_or_init(|| (std::sync::Mutex::new(WakeMap::new()), std::sync::Condvar::new()))
}

#[cfg(all(leaf_pid2, leaf_ruyi))]
use crate::pid2::schedule::ConductorPair;
pub(crate) struct ConductorReport { pub outcome: String, pub signal: String }

// Read the same compiled bytes the schema endpoint serves. Fail closed for
// a missing, oversized, or unusable seat.
fn pull_signal_seat() -> Option<&'static Value> {
    static SEAT: std::sync::OnceLock<Option<Value>> = std::sync::OnceLock::new();
    SEAT.get_or_init(|| {
        let bytes = crate::protocol::schema::intent_bytes("storage/backup/mirror/pull").ok()??;
        if bytes.len() > 65536 {
            return None;
        }
        serde_json::from_str(bytes).ok()
    }).as_ref()
}

// The seat uses JSON Schema regular expressions. Translate noncapturing
// groups to POSIX ERE; unsupported extensions fail closed rather than being
// interpreted as a broader expression.
fn declared_pattern(pattern: &str, value: &str) -> bool {
    let translated = pattern.replace("(?:", "(");
    if translated.contains("(?") || translated.contains('\\') { return false; }
    let (Ok(pattern), Ok(value)) = (std::ffi::CString::new(translated), std::ffi::CString::new(value)) else { return false; };
    unsafe {
        let mut compiled: libc::regex_t = std::mem::zeroed();
        if libc::regcomp(&mut compiled, pattern.as_ptr(), libc::REG_EXTENDED | libc::REG_NOSUB) != 0 { return false; }
        let matched = libc::regexec(&compiled, value.as_ptr(), 0, std::ptr::null_mut(), 0) == 0;
        libc::regfree(&mut compiled);
        matched
    }
}

fn report_signal(value: &str) -> &str {
    if matches!(value, "none" | "pull-failed" | "kernel-error-on-backup-drive") { return value; }
    let allowed = pull_signal_seat().and_then(|seat| seat.pointer("/returns/first_missing_signal/anyOf"))
        .and_then(Value::as_array).is_some_and(|rules| rules.iter().any(|rule| {
            rule.get("enum").and_then(Value::as_array).is_some_and(|items| items.iter().any(|item| item.as_str() == Some(value)))
                || rule.get("pattern").and_then(Value::as_str).is_some_and(|pattern| declared_pattern(pattern,value))
        }));
    if allowed { value } else { "box-signal-undeclared" }
}

#[cfg(all(leaf_pid2, leaf_ruyi))]
pub(crate) fn conductor_pairs() -> Result<Vec<ConductorPair>, String> {
    with_db(|db| {
        let mut q = db.prepare("SELECT mac,hostname,inlet_name,COALESCE(has_backup_drive,1) != 0 FROM backup_pairs WHERE state='accepted' ORDER BY accepted_at,mac").map_err(|_| UNAVAILABLE)?;
        let rows = q.query_map([], |r| Ok(ConductorPair {
            mac: r.get(0)?,
            hostname: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            inlet_name: r.get(2)?,
            has_backup_drive: r.get(3)?,
        })).map_err(|_| UNAVAILABLE)?;
        rows.collect::<Result<Vec<_>,_>>().map_err(|_| UNAVAILABLE)
    }).map_err(|_| "backup-pair-unavailable".into())
}

pub(crate) fn report_counter(mac: &str) -> Result<u64, String> {
    let guard = report_wake().0.lock().map_err(|_| "backup-pair-unavailable")?;
    Ok(guard.get(mac).map_or(0, |row| row.0))
}

pub(crate) fn wait_report(mac: &str, mut seen: u64, started: i64, act_started: Instant, deadline: Instant) -> Result<Option<ConductorReport>, String> {
    let (mutex, wake) = report_wake();
    let mut guard = mutex.lock().map_err(|_| "backup-pair-unavailable")?;
    loop {
        if let Some(&(generation, committed)) = guard.get(mac) {
            if generation != seen {
                seen = generation;
                if committed >= act_started {
                    let report = with_db(|db| {
                        db.query_row("SELECT report_outcome,report_signal,report_received_at FROM backup_pairs WHERE mac=?1 AND state='accepted'", [mac], |r| Ok((r.get::<_,Option<String>>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<i64>>(2)?))).optional().map_err(|_| UNAVAILABLE)
                    }).map_err(|_| "backup-pair-unavailable")?;
                    if let Some((Some(outcome),Some(signal),Some(received))) = report {
                        if received >= started { return Ok(Some(ConductorReport { outcome, signal })); }
                    }
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Ok(None); }
        let (next, _) = wake.wait_timeout(guard, remaining).map_err(|_| "backup-pair-unavailable")?;
        guard = next;
    }
}

#[cfg(all(leaf_pid2, leaf_ruyi))]
pub(crate) async fn conduct_pull(mac: String, inlet: Option<String>, deadline: Instant) -> Result<(), String> {
    let (seen, start, act_started) = queue_pull(&mac, inlet.as_deref(), deadline).await?;
    let report = tokio::task::spawn_blocking(move || wait_report(&mac, seen, start, act_started, deadline))
        .await.map_err(|_| "backup-pair-unavailable".to_owned())??;
    match report
    {
        Some(report) if report.outcome == "ok" => Ok(()),
        Some(report) => Err(report.signal),
        None => Err("no-report".into()),
    }
}

type Failure = (StatusCode, &'static str);
const UNAVAILABLE: Failure = (StatusCode::SERVICE_UNAVAILABLE, "backup-pair-unavailable");
const INVALID: Failure = (StatusCode::BAD_REQUEST, "backup-pair-invalid");
const UNKNOWN: Failure = (StatusCode::UNAUTHORIZED, "backup-pair-unknown");

fn initialize(db: &Connection) -> Result<(), Failure> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS backup_pairs (mac TEXT PRIMARY KEY, hostname TEXT, ipv4 TEXT, credential_sha256 TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','accepted')), requested_at INTEGER NOT NULL, accepted_at INTEGER);").map_err(|_| UNAVAILABLE)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS backup_pair_asks (mac TEXT PRIMARY KEY, hostname TEXT, ipv4 TEXT, inlet_name TEXT NOT NULL, main_size_bytes INTEGER NOT NULL, asked_at INTEGER NOT NULL)").map_err(|_| UNAVAILABLE)?;
    let mut stmt = db.prepare("PRAGMA table_info(backup_pairs)").map_err(|_| UNAVAILABLE)?;
    let columns = stmt.query_map([], |r| r.get::<_, String>(1)).map_err(|_| UNAVAILABLE)?
        .collect::<Result<Vec<_>, _>>().map_err(|_| UNAVAILABLE)?;
    for (name, ty) in [("inlet_name", "TEXT"), ("report_outcome", "TEXT"), ("report_signal", "TEXT"), ("report_at", "TEXT"), ("report_duration_ms", "INTEGER"), ("report_received_at", "INTEGER"), ("has_backup_drive", "INTEGER NOT NULL DEFAULT 1")] {
        if !columns.iter().any(|c| c == name) {
            db.execute_batch(&format!("ALTER TABLE backup_pairs ADD COLUMN {name} {ty}")).map_err(|_| UNAVAILABLE)?;
        }
    }
    Ok(())
}

fn with_db<T>(action: impl FnOnce(&mut Connection) -> Result<T, Failure>) -> Result<T, Failure> {
    match crate::stats::open_db() {
        Ok(shared) => {
            let mut db = shared.lock().map_err(|_| UNAVAILABLE)?;
            initialize(&db)?;
            action(&mut db)
        }
        Err(_) => {
            // The shared stats opener caches an initial failure. Retry this
            // store independently so a repaired directory needs no restart.
            static FALLBACK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _guard = FALLBACK.lock().map_err(|_| UNAVAILABLE)?;
            let path = crate::stats::db_path();
            std::fs::create_dir_all(path.parent().ok_or(UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
            let mut db = Connection::open(path).map_err(|_| UNAVAILABLE)?;
            initialize(&db)?;
            action(&mut db)
        }
    }
}

fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().min(i64::MAX as u64) as i64 }
fn valid_mac(mac: &str) -> bool {
    let b = mac.as_bytes();
    b.len() == 17 && b.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(c) })
}
fn valid_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn valid_credential(value: &str) -> bool {
    (32..=128).contains(&value.len()) && value.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

fn digest(credential: &str) -> String {
    format!("{:x}", Sha256::digest(credential.as_bytes()))
}

// Both values are fixed-size lowercase hex. Do not exit early on a mismatch.
fn equal_digest(left: &str, right: &str) -> bool {
    if !valid_digest(left) || !valid_digest(right) { return false; }
    let mut different = 0u8;
    for (a, b) in left.bytes().zip(right.bytes()) { different |= std::hint::black_box(a ^ b); }
    std::hint::black_box(different) == 0
}

fn matching_state(mac: &str, credential: &str) -> Result<Option<String>, Failure> {
    if !valid_mac(mac) || !valid_credential(credential) { return Ok(None); }
    let supplied = digest(credential);
    with_db(|db| {
        let row: Option<(String, String)> = db.query_row("SELECT credential_sha256,state FROM backup_pairs WHERE mac=?1", [mac], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_| UNAVAILABLE)?;
        Ok(row.and_then(|(stored,state)| if equal_digest(&stored,&supplied) { Some(state) } else { None }))
    })
}

/// Check an accepted pair with its presented credential, regardless of drive role.
pub fn admitted(mac: &str, credential: &str) -> bool {
    matches!(matching_state(mac, credential), Ok(Some(state)) if state == "accepted")
}

/// Only accepted pairs with a backup drive may read the NAS mirror.
pub(crate) fn verify_drive_peer(mac: &str, credential: &str) -> Result<bool, Failure> {
    if !valid_mac(mac) || !valid_credential(credential) { return Ok(false); }
    let supplied = digest(credential);
    with_db(|db| {
        let stored: Option<String> = db.query_row(
            "SELECT credential_sha256 FROM backup_pairs WHERE mac=?1 AND state='accepted' AND has_backup_drive != 0",
            [mac],
            |r| r.get(0),
        ).optional().map_err(|_| UNAVAILABLE)?;
        Ok(stored.is_some_and(|stored| equal_digest(&stored, &supplied)))
    })
}

// The bounded export-and-act step is shared by the conductor and copy-now.
#[cfg(leaf_ruyi)]
fn remaining(deadline: Instant) -> std::time::Duration { deadline.saturating_duration_since(Instant::now()) }

#[cfg(leaf_ruyi)]
fn signal(value: Option<&str>, secret: &str) -> String {
    value.filter(|s| (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && *s != "none" && !(!secret.is_empty() && s.contains(secret)))
        .unwrap_or("road-act-failed").to_owned()
}

#[cfg(leaf_ruyi)]
struct PullPin(Vec<u8>);

#[cfg(leaf_ruyi)]
impl Drop for PullPin {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

#[cfg(leaf_ruyi)]
fn export_pull_pin(mac: &str, name: &str, deadline: Instant) -> Result<PullPin, String> {
    if remaining(deadline).is_zero() { return Err("no-report".into()); }
    let mut crossing = crate::gate::snake::crossing_path_with_timeout("storage/backup/pin-inlet/export", &json!({"name":name}), remaining(deadline).min(std::time::Duration::from_secs(30)))
        .map_err(|_| "pin-inlet-missing".to_owned())?;
    if crossing["ok"] != true { return Err("pin-inlet-missing".into()); }
    let mut result = crossing.as_object_mut().and_then(|v|v.remove("receiptPayload")).ok_or("pin-inlet-missing")?;
    drop(crossing);
    if result["ok"] != true || result["username"].as_str() != Some(mac) { return Err("pin-inlet-missing".into()); }
    let pin = result.as_object_mut().and_then(|o| o.remove("password")).and_then(|v| match v { Value::String(s) => Some(s), _ => None })
        .filter(|s| !s.is_empty()).ok_or("pin-inlet-missing")?;
    drop(result);
    Ok(PullPin(pin.into_bytes()))
}

#[cfg(leaf_ruyi)]
async fn queue_pull(mac: &str, inlet: Option<&str>, deadline: Instant) -> Result<(u64, i64, Instant), String> {
    if remaining(deadline).is_zero() { return Err("no-report".into()); }
    let name = inlet.filter(|s| !s.is_empty()).ok_or("pin-inlet-missing")?.to_owned();
    let key = mac.to_owned();
    let pin = crate::gate::blocking_task("backup-pair", move || export_pull_pin(&key, &name, deadline))
        .await.map_err(|_| "backup-pair-unavailable".to_owned())??;
    let text = std::str::from_utf8(&pin.0).map_err(|_| "pin-inlet-missing".to_owned())?;
    let seen = report_counter(mac).map_err(|_| "backup-pair-unavailable".to_owned())?;
    let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().min(i64::MAX as u64) as i64;
    if remaining(deadline).is_zero() { return Err("no-report".into()); }
    let request = json!({"schema":crate::protocol::schema::row_schema(),"target":mac,"thing":"backup-pull","flags":{"exousia":{"pin":text}}});
    let bytes = serde_json::to_vec(&request).map_err(|_| "road-act-failed".to_owned())?;
    drop(request);
    let act_started = Instant::now();
    let answer = tokio::time::timeout_at(deadline.into(), crate::routes::leaf_ruyi::road::post(bytes.into())).await;
    let queued = match answer {
        Ok(Ok((_, axum::Json(value)))) => {
            let entry = &value["answers"][0];
            if entry["signal"].is_null() && entry.pointer("/answer/answers/0/answer/state").and_then(Value::as_str) == Some("Queued") { Ok(()) }
            else { Err(signal(entry.get("signal").and_then(Value::as_str), text)) }
        },
        _ => Err("road-act-failed".into()),
    };
    drop(pin);
    queued?;
    Ok((seen, start, act_started))
}

fn request(mac: &str, hostname: &str, supplied: &str, ipv4: &str) -> Result<(Value, bool), Failure> {
    if !valid_mac(mac) || !valid_digest(supplied) || hostname.is_empty() || hostname.len() > 253 { return Err(INVALID); }
    with_db(|db| {
    let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
    let old: Option<(String,String)> = tx.query_row("SELECT credential_sha256,state FROM backup_pairs WHERE mac=?1", [mac], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_| UNAVAILABLE)?;
    if let Some((digest, _)) = old.as_ref().filter(|(_, state)| state == "accepted") {
        if equal_digest(digest, supplied) {
            return Ok((json!({"ok":true,"state":"accepted"}), false));
        }
        return Err((StatusCode::CONFLICT, "backup-pair-already-accepted"));
    }
    tx.execute("INSERT INTO backup_pairs(mac,hostname,ipv4,credential_sha256,state,requested_at,accepted_at) VALUES(?1,?2,?3,?4,'pending',?5,NULL) ON CONFLICT(mac) DO UPDATE SET hostname=excluded.hostname,ipv4=excluded.ipv4,credential_sha256=excluded.credential_sha256,state='pending',requested_at=excluded.requested_at,accepted_at=NULL", params![mac,hostname,ipv4,supplied,now()]).map_err(|_| UNAVAILABLE)?;
    tx.commit().map_err(|_| UNAVAILABLE)?;
    Ok((json!({"ok":true,"state":"pending"}), true))
    })
}

fn request_drive(body: &Value) -> Result<(Option<String>, Option<i64>), Failure> {
    match (body.get("part_uuid"), body.get("size_bytes")) {
        (None, None) => Ok((None, None)),
        (Some(part), Some(size)) => {
            let part = part.as_str().filter(|s| !s.is_empty()).ok_or(INVALID)?.to_owned();
            let size = size.as_i64().filter(|n| *n >= 1).ok_or(INVALID)?;
            Ok((Some(part), Some(size)))
        }
        _ => Err(INVALID),
    }
}

fn accepted_drive(db: &Connection, mac: &str) -> Result<bool, Failure> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pairs WHERE mac=?1 AND state='accepted' AND has_backup_drive != 0)", [mac], |r| r.get(0)).map_err(|_| UNAVAILABLE)
}

// Complete an owner's standing ask only from the box's proven IPv4 address.
async fn request_or_complete(body: Value, peer: Option<ConnectInfo<crate::gate::ConnectionInfo>>) -> Result<(Value, bool), Failure> {
    let mac = body.get("mac").and_then(Value::as_str).ok_or(INVALID)?.to_owned();
    let hostname = body.get("hostname").and_then(Value::as_str).ok_or(INVALID)?.to_owned();
    let supplied = body.get("credential_sha256").and_then(Value::as_str).ok_or(INVALID)?.to_owned();
    let ipv4 = match peer { Some(ConnectInfo(crate::gate::ConnectionInfo::Tcp(address))) => match address.ip() { std::net::IpAddr::V4(ip) => ip.to_string(), _ => return Err(INVALID) }, _ => return Err(INVALID) };
    if !valid_mac(&mac) || !valid_digest(&supplied) || hostname.is_empty() || hostname.len() > 253 { return Err(INVALID); }
    let (part, size) = request_drive(&body)?;
    let key = mac.clone();
    let ask = blocking(move || with_db(|db| {
        if accepted_drive(db, &key)? { return Ok(None); }
        let ask: Option<(Option<String>, String)> = db.query_row("SELECT ipv4,inlet_name FROM backup_pair_asks WHERE mac=?1", [&key], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_| UNAVAILABLE)?;
        let Some((asked_ip, inlet)) = ask else { return Ok(None); };
        let has_ruyi: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ruyi')", [], |r| r.get(0)).map_err(|_| UNAVAILABLE)?;
        let roster = if has_ruyi { db.query_row("SELECT json_extract(row,'$.ipv4') FROM ruyi WHERE mac=?1", [&key], |r| r.get::<_, Option<String>>(0)).optional().map_err(|_| UNAVAILABLE)? } else { None };
        Ok(Some((roster.unwrap_or(asked_ip), inlet)))
    })).await?;
    let Some((_, inlet)) = ask.filter(|(address, _)| address.as_deref() == Some(ipv4.as_str())) else {
        return blocking(move || request(&mac, &hostname, &supplied, &ipv4)).await;
    };
    const ENROLL_FAILED: Failure = (StatusCode::BAD_GATEWAY, "backup-pair-enroll-failed");
    // Move the exported string into the sole long-lived secret buffer immediately.
    struct Secret(String);
    impl Drop for Secret { fn drop(&mut self) { wipe_string(&mut self.0); } }
    let name = inlet.clone(); let owner = mac.clone();
    let pin = blocking(move || {
        let mut crossing = crate::gate::snake::crossing_path_with_timeout("storage/backup/pin-inlet/export", &json!({"name":name}), std::time::Duration::from_secs(30)).map_err(|_| ENROLL_FAILED)?;
        let mut receipt = crossing.as_object_mut().and_then(|o| o.remove("receiptPayload")).ok_or(ENROLL_FAILED)?;
        let secret = receipt.as_object_mut().and_then(|o| o.remove("password")).and_then(|v| match v { Value::String(s) => Some(Secret(s)), _ => None }).ok_or(ENROLL_FAILED)?;
        if crossing["ok"] != true || receipt["ok"] != true || receipt["username"].as_str() != Some(owner.as_str()) || secret.0.is_empty() { return Err(ENROLL_FAILED); }
        Ok(secret)
    }).await.map_err(|_| ENROLL_FAILED)?;
    let home = blocking(|| Ok(crate::ruyi::current_identity().mac)).await.map_err(|_| ENROLL_FAILED)?
        .filter(|m| valid_mac(m)).ok_or(ENROLL_FAILED)?;
    let enrolled = act(&mac, &pin.0, "backup-enroll", Some(json!({"home":{"mac":home}}))).await.map_err(|_| ENROLL_FAILED)?;
    if enrolled.pointer("/answers/0/signal") != Some(&Value::Null) || enrolled.pointer("/answers/0/answer/answers/0/answer/enrolled").and_then(Value::as_bool) != Some(true) { return Err(ENROLL_FAILED); }
    drop(pin);
    let key = mac.clone(); let name = inlet.clone();
    blocking(move || with_db(|db| {
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        let timestamp = now();
        tx.execute("INSERT INTO backup_pairs(mac,hostname,ipv4,credential_sha256,state,inlet_name,requested_at,accepted_at,has_backup_drive) VALUES(?1,?2,?3,?4,'accepted',?5,?6,?6,1) ON CONFLICT(mac) DO UPDATE SET hostname=excluded.hostname,ipv4=excluded.ipv4,credential_sha256=excluded.credential_sha256,state='accepted',inlet_name=excluded.inlet_name,requested_at=excluded.requested_at,accepted_at=excluded.accepted_at,has_backup_drive=1", params![key,hostname,ipv4,supplied,name,timestamp]).map_err(|_| UNAVAILABLE)?;
        if tx.execute("DELETE FROM backup_pair_asks WHERE mac=?1", [&key]).map_err(|_| UNAVAILABLE)? != 1 { return Err(UNAVAILABLE); }
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(())
    })).await?;
    let key = mac.clone();
    let lock_failed = blocking(move || {
        #[cfg(leaf_storage_nas_locked_in_list)]
        if let (Some(part_uuid), Some(size_bytes)) = (part, size) {
            let drive = crate::routes::leaf_storage_nas_locked_in_list::LockedInDrive { part_uuid, role:"backup".into(), holder:key, size_bytes, locked_in_at:chrono::Utc::now().to_rfc3339() };
            return Ok(!matches!(crate::routes::leaf_storage_nas_locked_in_list::insert_row(&drive), Ok(true)));
        }
        #[cfg(not(leaf_storage_nas_locked_in_list))]
        { let _ = (part, size, key); }
        Ok(false)
    }).await.unwrap_or(true);
    let alert = mac.clone();
    let cleared = blocking(move || {
        #[cfg(leaf_notifications)]
        { Ok(crate::gate::notifications::clear_update_check(json!({"clear":true,"notification":{"id":format!("backup-pair-ask:{alert}"),"kind":"backup-pair-ask"}}))) }
        #[cfg(not(leaf_notifications))]
        { let _ = alert; Ok(false) }
    }).await.unwrap_or(false);
    if !cleared { let _ = blocking(|| { record("request", "backup-pair", true, "backup-pair-alert-clear-failed", Instant::now()); Ok(()) }).await; }
    let mut answer = json!({"ok":true,"state":"accepted"});
    if lock_failed { answer["first_missing_signal"] = json!("nas-lock-in-unavailable"); }
    Ok((answer, true))
}

fn list() -> Result<Value, Failure> {
    with_db(|db| {
    let has_ruyi: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ruyi')", [], |r| r.get(0)).map_err(|_| UNAVAILABLE)?;
    let sql = if has_ruyi { "SELECT p.mac,COALESCE(json_extract(r.row,'$.hostname'),p.hostname),p.ipv4,p.state,p.requested_at,p.accepted_at,p.report_outcome,p.report_signal,p.report_at,p.report_duration_ms,p.has_backup_drive FROM backup_pairs p LEFT JOIN ruyi r ON r.mac=p.mac ORDER BY CASE p.state WHEN 'accepted' THEN 0 ELSE 1 END, CASE WHEN p.state='accepted' THEN p.accepted_at ELSE p.requested_at END, p.mac" } else { "SELECT mac,hostname,ipv4,state,requested_at,accepted_at,report_outcome,report_signal,report_at,report_duration_ms,has_backup_drive FROM backup_pairs ORDER BY CASE state WHEN 'accepted' THEN 0 ELSE 1 END, CASE WHEN state='accepted' THEN accepted_at ELSE requested_at END, mac" };
    let mut query = db.prepare(sql).map_err(|_| UNAVAILABLE)?;
    let rows = query.query_map([], |r| Ok(json!({"mac":r.get::<_,String>(0)?,"hostname":r.get::<_,Option<String>>(1)?,"ipv4":r.get::<_,Option<String>>(2)?,"state":r.get::<_,String>(3)?,"requested_at":r.get::<_,i64>(4)?,"accepted_at":r.get::<_,Option<i64>>(5)?,"report_outcome":r.get::<_,Option<String>>(6)?,"report_signal":r.get::<_,Option<String>>(7)?,"report_at":r.get::<_,Option<String>>(8)?,"report_duration_ms":r.get::<_,Option<i64>>(9)?,"has_backup_drive":r.get::<_,i64>(10)? != 0,"asked_at":null}))).map_err(|_| UNAVAILABLE)?;
    let mut rows = rows.collect::<Result<Vec<_>,_>>().map_err(|_| UNAVAILABLE)?;
    let sql = if has_ruyi { "SELECT a.mac,COALESCE(json_extract(r.row,'$.hostname'),a.hostname),a.ipv4,a.asked_at FROM backup_pair_asks a LEFT JOIN ruyi r ON r.mac=a.mac WHERE NOT EXISTS(SELECT 1 FROM backup_pairs p WHERE p.mac=a.mac) ORDER BY a.asked_at,a.mac" } else { "SELECT a.mac,a.hostname,a.ipv4,a.asked_at FROM backup_pair_asks a WHERE NOT EXISTS(SELECT 1 FROM backup_pairs p WHERE p.mac=a.mac) ORDER BY a.asked_at,a.mac" };
    let mut query = db.prepare(sql).map_err(|_| UNAVAILABLE)?;
    let asks = query.query_map([], |r| Ok(json!({"mac":r.get::<_,String>(0)?,"hostname":r.get::<_,Option<String>>(1)?,"ipv4":r.get::<_,Option<String>>(2)?,"state":"asked","has_backup_drive":true,"asked_at":r.get::<_,i64>(3)?,"requested_at":null,"accepted_at":null,"report_outcome":null,"report_signal":null,"report_at":null,"report_duration_ms":null}))).map_err(|_| UNAVAILABLE)?;
    rows.extend(asks.collect::<Result<Vec<_>,_>>().map_err(|_| UNAVAILABLE)?);
    Ok(json!({"ok":true,"pairs":rows}))
    })
}

fn change(mac: &str, accept: bool) -> Result<(Value, bool), Failure> {
    if !valid_mac(mac) { return Err(INVALID); }
    with_db(|db| {
    if accept {
        let count = db.execute("UPDATE backup_pairs SET state='accepted',accepted_at=?2,has_backup_drive=1 WHERE mac=?1 AND state='pending'", params![mac,now()]).map_err(|_| UNAVAILABLE)?;
        if count == 0 { return Err((StatusCode::NOT_FOUND,"backup-pair-not-pending")); }
        Ok((json!({"ok":true,"state":"accepted"}), true))
    } else {
        let count = db.execute("DELETE FROM backup_pairs WHERE mac=?1", [mac]).map_err(|_| UNAVAILABLE)?;
        if count == 0 { return Err((StatusCode::NOT_FOUND,"backup-pair-unknown")); }
        Ok((json!({"ok":true}), true))
    }
    })
}

fn record(verb: &str, target: &str, success: bool, signal: &str, started: Instant) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
        "organ":"backup-pair", "kind":"deed", "ok":success, "message":"backup pair deed",
        "attributes_redacted":{"who":if verb == "request" {"lan"} else if verb == "report" {"box"} else {"owner"},"verb":verb,"target":target,"outcome":if success {"complete"} else {"refused"},"signal":signal,"duration_ms":started.elapsed().as_millis().min(u64::MAX as u128) as u64}
    }));
}

static PAIR_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, Failure> + Send + 'static) -> Result<T, Failure> {
    crate::gate::blocking_task("backup-pair", f).await.map_err(|_| UNAVAILABLE)?
}

fn pair_row(mac: &str) -> Result<(String, Option<String>, String), Failure> {
    if !valid_mac(mac) { return Err(INVALID); }
    with_db(|db| {
        let has_ruyi: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ruyi')", [], |r| r.get(0)).map_err(|_| UNAVAILABLE)?;
        let sql = if has_ruyi { "SELECT COALESCE(json_extract(r.row,'$.hostname'),p.hostname),p.inlet_name,p.state FROM backup_pairs p LEFT JOIN ruyi r ON r.mac=p.mac WHERE p.mac=?1" } else { "SELECT hostname,inlet_name,state FROM backup_pairs WHERE mac=?1" };
        db.query_row(sql, [mac], |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get(1)?, r.get(2)?)))
            .optional().map_err(|_| UNAVAILABLE)?.ok_or((StatusCode::NOT_FOUND, "backup-pair-unknown"))
    })
}

fn inlet_name(hostname: &str) -> Result<String, Failure> {
    let stem: String = hostname.to_lowercase().chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' }).collect();
    if stem.is_empty() || stem.len() > 54 || !stem.as_bytes()[0].is_ascii_lowercase() {
        return Err((StatusCode::BAD_REQUEST, "backup-pair-inlet-name-invalid"));
    }
    Ok(format!("{stem}_pin_inlet"))
}

const INLET_TAKEN: Failure = (StatusCode::CONFLICT, "backup-pair-inlet-name-taken");
const INLET_STORE_FAILED: Failure = (StatusCode::BAD_GATEWAY, "backup-pair-inlet-store-failed");

fn inlet_taken(mac: &str, name: &str) -> Result<bool, Failure> {
    with_db(|db| db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pairs WHERE mac<>?1 AND inlet_name=?2) OR EXISTS(SELECT 1 FROM backup_pair_asks WHERE mac<>?1 AND inlet_name=?2)", params![mac,name], |r| r.get(0)).map_err(|_| UNAVAILABLE))
}

fn put_inlet(mac: &str, name: &str, pin: &str) -> Result<(), Failure> {
    match crate::gate::snake::crossing_path("storage/backup/pin-inlet/put", &json!({"name":name,"username":mac,"password":pin})) {
        Err(signal) if signal.signal() == "pin-inlet-name-taken" => Err(INLET_TAKEN),
        Ok(value) if value.get("ok").and_then(Value::as_bool) == Some(true) => Ok(()),
        _ => Err(INLET_STORE_FAILED),
    }
}

async fn verify_owner_pin(pin: String, peer: Option<crate::gate::ConnectionInfo>) -> Result<(), Failure> {
    let peer = peer.map(crate::gate::ConnectionInfo::pin_peer_key);
    blocking(move || crate::shared::attendance::verify_administrative_pin(&pin, peer.as_deref()).map_err(|signal| match signal.signal() {
        crate::shared::attendance::PIN_RATE_LIMITED => (StatusCode::TOO_MANY_REQUESTS, crate::shared::attendance::PIN_RATE_LIMITED),
        "exousia-pin-required" => (StatusCode::FORBIDDEN, "exousia-pin-required"),
        "exousia-pin-wrong" => (StatusCode::FORBIDDEN, "exousia-pin-wrong"),
        _ => UNAVAILABLE,
    })).await
}

async fn link_folder_box(body: &Value, flags: Option<&Value>, peer: Option<ConnectInfo<crate::gate::ConnectionInfo>>) -> Result<(Value, bool), Failure> {
    let mac = body.get("mac").and_then(Value::as_str).filter(|mac| valid_mac(mac)).ok_or(INVALID)?.to_owned();
    let hostname = body.get("hostname").and_then(Value::as_str).filter(|host| !host.is_empty() && host.len() <= 253).ok_or(INVALID)?.to_owned();
    let digest = body.get("credential_sha256").and_then(Value::as_str).filter(|digest| valid_digest(digest)).ok_or(INVALID)?.to_owned();
    let ipv4 = match peer {
        Some(ConnectInfo(crate::gate::ConnectionInfo::Tcp(addr))) => match addr.ip() {
            std::net::IpAddr::V4(ip) => Some(ip.to_string()),
            std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().map(|ip| ip.to_string()),
        },
        _ => None,
    };
    let pin = flags.and_then(|flags| flags.pointer("/exousia/pin")).and_then(Value::as_str).unwrap_or("").to_owned();
    let box_pin = match flags.and_then(|flags| flags.pointer("/inlet/pin")) {
        None => None,
        Some(pin) => match pin.as_str().ok_or(INVALID)? {
            "" => None,
            pin if pin.len() <= 511 && !pin.bytes().any(|c| matches!(c, 0 | b'\r' | b'\n' | b'"')) => Some(pin.to_owned()),
            _ => return Err(INVALID),
        },
    };
    verify_owner_pin(pin, peer.map(|ConnectInfo(peer)| peer)).await?;
    let _guard = PAIR_LOCK.lock().await;
    blocking(move || {
        let inlet = if let Some(pin) = box_pin {
            let previous = with_db(|db| db.query_row(
                "SELECT COALESCE((SELECT inlet_name FROM backup_pairs WHERE mac=?1),(SELECT inlet_name FROM backup_pair_asks WHERE mac=?1))",
                [&mac], |r| r.get::<_, Option<String>>(0),
            ).map_err(|_| UNAVAILABLE))?;
            // A folder link permits hostnames that do not fit the Keyman name pattern.
            let name = previous.unwrap_or_else(|| inlet_name(&hostname)
                .unwrap_or_else(|_| format!("box_{}_pin_inlet", mac.replace(':', ""))));
            if inlet_taken(&mac, &name)? { return Err(INLET_STORE_FAILED); }
            put_inlet(&mac, &name, &pin).map_err(|_| INLET_STORE_FAILED)?;
            Some(name)
        } else { None };
        let has_backup_drive = with_db(|db| db.query_row(
            "INSERT INTO backup_pairs(mac,hostname,ipv4,credential_sha256,state,inlet_name,requested_at,accepted_at,has_backup_drive)
             VALUES(?1,?2,?3,?4,'accepted',?5,?6,?6,0)
             ON CONFLICT(mac) DO UPDATE SET hostname=excluded.hostname,ipv4=excluded.ipv4,
                credential_sha256=excluded.credential_sha256,state='accepted',
                inlet_name=COALESCE(excluded.inlet_name,backup_pairs.inlet_name),
                accepted_at=COALESCE(backup_pairs.accepted_at,excluded.accepted_at)
             RETURNING has_backup_drive",
            params![mac,hostname,ipv4,digest,inlet,now()], |r| Ok(r.get::<_, i64>(0)? != 0),
        ).map_err(|_| UNAVAILABLE))?;
        Ok((json!({"ok":true,"state":"accepted","has_backup_drive":has_backup_drive}), true))
    }).await
}

async fn act(mac: &str, pin: &str, thing: &str, payload: Option<Value>) -> Result<Value, Failure> {
    let mut request = json!({"schema":crate::protocol::schema::row_schema(),"target":mac,"thing":thing,"flags":{"exousia":{"pin":pin}}});
    if let Some(payload) = payload { request["payload"] = payload; }
    let bytes = serde_json::to_vec(&request).map_err(|_| UNAVAILABLE)?;
    let (_, Json(answer)) = crate::routes::leaf_ruyi::road::post(bytes.into()).await.map_err(|_| UNAVAILABLE)?;
    Ok(answer)
}

fn undo_ask(mac: &str, inlet: &str) -> Result<(), Failure> {
    let paired = with_db(|db| {
        db.execute("DELETE FROM backup_pair_asks WHERE mac=?1", [mac]).map_err(|_| UNAVAILABLE)?;
        db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pairs WHERE mac=?1 AND inlet_name=?2)", params![mac,inlet], |r| r.get::<_, bool>(0)).map_err(|_| UNAVAILABLE)
    })?;
    // A failed or cancelled USB ask must not delete the folder link's inlet.
    if paired { return Ok(()); }
    let deleted = crate::gate::snake::crossing_path("storage/backup/pin-inlet/delete", &json!({"name":inlet,"username":mac}));
    if !deleted.is_ok_and(|value| value.get("ok").and_then(Value::as_bool) == Some(true)) {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

async fn ask(mac: String, box_pin: String) -> Result<(Value, bool), Failure> {
    if !valid_mac(&mac) { return Err(INVALID); }
    let home = blocking(|| Ok(crate::ruyi::current_identity().mac)).await?;
    if home.as_deref().is_some_and(|m| valid_mac(m) && m == mac) { return Err(INVALID); }
    if box_pin.is_empty() { return Err((StatusCode::BAD_REQUEST, "backup-pair-box-pin-required")); }
    if box_pin.len() > 511 || box_pin.bytes().any(|c| matches!(c, 0 | b'\r' | b'\n' | b'"')) { return Err(INVALID); }
    let key = mac.clone();
    let (accepted, asked) = blocking(move || with_db(|db| {
        let accepted = accepted_drive(db, &key)?;
        let asked = db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pair_asks WHERE mac=?1)", [&key], |r| r.get::<_, bool>(0)).map_err(|_| UNAVAILABLE)?;
        Ok((accepted, asked))
    })).await?;
    if accepted { return Err((StatusCode::CONFLICT, "backup-pair-already-accepted")); }
    if asked { return Ok((json!({"ok":true,"state":"asked","mac":mac}), false)); }
    let size = blocking(|| {
        #[cfg(leaf_storage_nas_locked_in_list)]
        let size = crate::routes::leaf_storage_nas_locked_in_list::primary_row().ok().flatten().map(|row| row.size_bytes);
        #[cfg(not(leaf_storage_nas_locked_in_list))]
        let size: Option<i64> = None;
        size.filter(|size| *size > 0).ok_or((StatusCode::CONFLICT, "nas-main-size-unknown"))
    }).await?;
    let home = home.filter(|m| valid_mac(m)).ok_or(UNAVAILABLE)?;
    let key = mac.clone();
    let roster = blocking(move || with_db(|db| {
        let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ruyi')", [], |r| r.get(0)).map_err(|_| UNAVAILABLE)?;
        if !exists { return Ok(None); }
        db.query_row("SELECT json_extract(row,'$.hostname'),json_extract(row,'$.ipv4') FROM ruyi WHERE mac=?1", [&key], |r| Ok((r.get::<_,Option<String>>(0)?,r.get::<_,Option<String>>(1)?))).optional().map_err(|_| UNAVAILABLE)
    })).await?;
    let (hostname, ipv4) = roster.and_then(|(host, ip)| host.filter(|s| !s.is_empty()).map(|host| (host, ip)))
        .ok_or((StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable"))?;
    let key = mac.clone();
    let linked_inlet = blocking(move || with_db(|db| {
        db.query_row("SELECT inlet_name FROM backup_pairs WHERE mac=?1 AND state='accepted'", [&key], |r| r.get::<_, Option<String>>(0)).optional().map(Option::flatten).map_err(|_| UNAVAILABLE)
    })).await?;
    let inlet = match linked_inlet { Some(name) => name, None => inlet_name(&hostname)? };
    let key = mac.clone(); let name = inlet.clone();
    if blocking(move || inlet_taken(&key, &name)).await? { return Err(INLET_TAKEN); }
    let checked = act(&mac, &box_pin, "pin-check", None).await.map_err(|_| (StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable"))?;
    if checked.pointer("/answers/0/signal").and_then(Value::as_str) == Some("exousia-pin-wrong") { return Err((StatusCode::FORBIDDEN, "backup-pair-box-pin-wrong")); }
    if checked.pointer("/answers/0/signal") != Some(&Value::Null) || checked.pointer("/answers/0/answer/answers/0/answer/verified").and_then(Value::as_bool) != Some(true) { return Err((StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable")); }
    let key = mac.clone(); let name = inlet.clone();
    blocking(move || put_inlet(&key, &name, &box_pin)).await?;
    let key = mac.clone(); let name = inlet.clone(); let host = hostname.clone();
    let inserted = blocking(move || with_db(|db| {
        db.execute("INSERT INTO backup_pair_asks(mac,hostname,ipv4,inlet_name,main_size_bytes,asked_at) VALUES(?1,?2,?3,?4,?5,?6)", params![key,host,ipv4,name,size,now()]).map_err(|_| UNAVAILABLE)?;
        Ok(())
    })).await;
    if let Err(error) = inserted {
        let key = mac.clone(); let name = inlet.clone();
        blocking(move || undo_ask(&key, &name)).await?;
        return Err(error);
    }
    // Limit escaped bytes as well as characters: JSON can expand quotes and Unicode.
    fn alert_name(input: &str) -> String {
        let mut out = String::new();
        for c in input.chars().filter(|c| !c.is_control()).take(40) {
            let mut next = out.clone(); next.push(c);
            if serde_json::to_string(&next).map_or(true, |s| s.len() > 42) { break; }
            out = next;
        }
        out
    }
    let name = alert_name(&hostname);
    let local = crate::shared::seat_identity::local_hostname();
    let local = alert_name(&local);
    let sender = if local.is_empty() || local == "unknown" { "Your HomeServer" } else { &local };
    let envelope = json!({"repost":true,"notification":{"id":format!("backup-pair-ask:{mac}"),"kind":"backup-pair-ask","color":"blue",
        "title":format!("{name} is asked to hold a backup drive"),
        "body":format!("{sender} asks {name} to hold a backup drive for the house. Press Yes on {name} to say yes."),
        "actions":[],"act":{"verb":"pair-yes","label":"Yes","fields":{"homeserver_mac":home,"main_size_bytes":size},"target":{"mac":mac,"hostname":name}}}});
    #[cfg(leaf_notifications)]
    let posted = blocking(move || Ok(crate::gate::notifications::post_update_check(envelope))).await.unwrap_or(false);
    #[cfg(not(leaf_notifications))]
    let posted = { let _ = envelope; false };
    if !posted {
        let key = mac.clone(); let name = inlet.clone();
        blocking(move || undo_ask(&key, &name)).await?;
        return Err((StatusCode::BAD_GATEWAY, "backup-pair-alert-failed"));
    }
    Ok((json!({"ok":true,"state":"asked","mac":mac}), true))
}

async fn accept(mac: String, pin: String) -> Result<(Value, bool), Failure> {
    let key = mac.clone();
    let (hostname, previous, state) = blocking(move || pair_row(&key)).await?;
    if state != "pending" { return Err((StatusCode::NOT_FOUND, "backup-pair-not-pending")); }
    if pin.is_empty() { return Err((StatusCode::BAD_REQUEST, "backup-pair-box-pin-required")); }
    if pin.len() > 511 || pin.bytes().any(|c| matches!(c, 0 | b'\r' | b'\n' | b'"')) { return Err(INVALID); }
    let name = inlet_name(&hostname)?;
    if previous.as_deref().is_some_and(|old| old != name) { return Err((StatusCode::CONFLICT, "backup-pair-inlet-name-invalid")); }
    let key = mac.clone(); let proposed = name.clone();
    let taken = blocking(move || with_db(|db| db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pairs WHERE mac<>?1 AND inlet_name=?2)", params![key, proposed], |r| r.get::<_, bool>(0)).map_err(|_| UNAVAILABLE))).await?;
    if taken { return Err((StatusCode::CONFLICT, "backup-pair-inlet-name-taken")); }
    let checked = act(&mac, &pin, "pin-check", None).await.map_err(|_| (StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable"))?;
    let signal = checked.pointer("/answers/0/signal").and_then(Value::as_str);
    if signal == Some("exousia-pin-wrong") { return Err((StatusCode::FORBIDDEN, "backup-pair-box-pin-wrong")); }
    if checked.pointer("/answers/0/signal") != Some(&Value::Null) || checked.pointer("/answers/0/answer/answers/0/answer/verified").and_then(Value::as_bool) != Some(true) {
        return Err((StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable"));
    }
    let key = mac.clone(); let inlet = name.clone(); let secret = pin.clone();
    blocking(move || {
        with_db(|db| {
            let n = db.execute("UPDATE backup_pairs SET inlet_name=?2 WHERE mac=?1 AND state='pending'", params![key,inlet]).map_err(|_| UNAVAILABLE)?;
            if n != 1 { return Err(UNAVAILABLE); } Ok(())
        })?;
        let stored = put_inlet(&key, &inlet, &secret);
        if stored == Err(INLET_TAKEN) {
            with_db(|db| {
                db.execute("UPDATE backup_pairs SET inlet_name=NULL WHERE mac=?1 AND state='pending' AND inlet_name=?2", params![key,inlet]).map_err(|_| UNAVAILABLE)?;
                Ok(())
            })?;
        }
        stored
    }).await?;
    let home = blocking(|| Ok(crate::ruyi::current_identity().mac)).await?
        .filter(|m| valid_mac(m)).ok_or((StatusCode::BAD_GATEWAY, "backup-pair-enroll-failed"))?;
    let enrolled = act(&mac, &pin, "backup-enroll", Some(json!({"home":{"mac":home}}))).await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "backup-pair-enroll-failed"))?;
    if enrolled.pointer("/answers/0/signal") != Some(&Value::Null) || enrolled.pointer("/answers/0/answer/answers/0/answer/enrolled").and_then(Value::as_bool) != Some(true) {
        return Err((StatusCode::BAD_GATEWAY, "backup-pair-enroll-failed"));
    }
    blocking(move || change(&mac, true)).await
}

async fn revoke(mac: String) -> Result<(Value, bool), Failure> {
    if !valid_mac(&mac) { return Err(INVALID); }
    let key = mac.clone();
    let ask_inlet: Option<String> = blocking(move || with_db(|db| {
        db.query_row("SELECT inlet_name FROM backup_pair_asks WHERE mac=?1", [&key], |r| r.get(0)).optional().map_err(|_| UNAVAILABLE)
    })).await?;
    if let Some(inlet) = ask_inlet.as_ref() {
        let key = mac.clone();
        #[cfg(leaf_notifications)]
        let cleared = blocking(move || Ok(crate::gate::notifications::clear_update_check(json!({"clear":true,"notification":{"id":format!("backup-pair-ask:{key}"),"kind":"backup-pair-ask"}})))).await?;
        #[cfg(not(leaf_notifications))]
        let cleared = { let _ = key; false };
        if !cleared { return Err(UNAVAILABLE); }
        let key = mac.clone(); let name = inlet.clone();
        blocking(move || undo_ask(&key, &name)).await?;
    }
    let key = mac.clone();
    let paired = blocking(move || with_db(|db| db.query_row("SELECT EXISTS(SELECT 1 FROM backup_pairs WHERE mac=?1)", [&key], |r| r.get::<_,bool>(0)).map_err(|_| UNAVAILABLE))).await?;
    if !paired {
        return if ask_inlet.is_some() { Ok((json!({"ok":true}), true)) } else { Err((StatusCode::NOT_FOUND, "backup-pair-unknown")) };
    }
    let key = mac.clone();
    let (_, inlet, _) = blocking(move || {
        let row = pair_row(&key)?;
        with_db(|db| {
            let n = db.execute("UPDATE backup_pairs SET state='pending',accepted_at=NULL WHERE mac=?1", [&key]).map_err(|_| UNAVAILABLE)?;
            if n != 1 { return Err((StatusCode::NOT_FOUND, "backup-pair-unknown")); }
            Ok(())
        })?;
        Ok(row)
    }).await?;
    if let Some(inlet) = inlet {
        let owner = mac.clone();
        blocking(move || {
            let value = crate::gate::snake::crossing_path("storage/backup/pin-inlet/delete", &json!({"name":inlet,"username":owner}))
                .map_err(|_| (StatusCode::BAD_GATEWAY, "backup-pair-inlet-delete-failed"))?;
            if value.get("ok").and_then(Value::as_bool) != Some(true) { return Err((StatusCode::BAD_GATEWAY, "backup-pair-inlet-delete-failed")); }
            Ok(())
        }).await?;
    }
    blocking(move || {
        let (value, changed) = change(&mac, false)?;
        #[cfg(leaf_notifications)]
        let _ = crate::gate::notifications::clear_update_check(json!({
            "clear": true,
            "notification": {"id": format!("backup-box-missed:{mac}"), "kind": "backup-box-missed"}
        }));
        #[cfg(leaf_storage_nas_locked_in_list)]
        let value = {
            let mut value = value;
            let signal = if crate::routes::leaf_storage_nas_locked_in_list::delete_by_holder(&mac).is_err() { "nas-lock-in-unavailable" } else { "none" };
            value["first_missing_signal"] = json!((signal != "none").then_some(signal));
            value
        };
        Ok((value, changed))
    }).await
}

fn report(body: &Value) -> Result<(Value, bool), Failure> {
    let mac = body.get("mac").and_then(Value::as_str).ok_or(INVALID)?;
    let credential = body.get("credential").and_then(Value::as_str).ok_or(INVALID)?;
    let outcome = body.get("outcome").and_then(Value::as_str).filter(|s| matches!(*s, "ok" | "failed" | "refused")).ok_or(INVALID)?;
    let signal = body.get("signal").and_then(Value::as_str).filter(|s| (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')).ok_or(INVALID)?;
    let at = body.get("at").and_then(Value::as_str).filter(|s| (s.ends_with('Z') || s.ends_with("+00:00")) && chrono::DateTime::parse_from_rfc3339(s).is_ok()).ok_or(INVALID)?;
    let duration = body.get("durationMs").and_then(Value::as_i64).filter(|n| *n >= 0).ok_or(INVALID)?;
    if !valid_mac(mac) { return Err(INVALID); }
    if !matches!(matching_state(mac, credential)?, Some(state) if state == "accepted") { return Err(UNKNOWN); }
    if signal.contains(credential) { return Err(INVALID); }
    let signal = report_signal(signal);
    let (mutex, wake) = report_wake();
    let mut guard = mutex.lock().map_err(|_| UNAVAILABLE)?;
    let result = with_db(|db| {
        let count = db.execute("UPDATE backup_pairs SET report_outcome=?2,report_signal=?3,report_at=?4,report_duration_ms=?5,report_received_at=?6 WHERE mac=?1 AND state='accepted'", params![mac,outcome,signal,at,duration,now()]).map_err(|_| UNAVAILABLE)?;
        if count != 1 { return Err(UNKNOWN); }
        Ok((json!({"ok":true}), true))
    })?;
    let entry = guard.entry(mac.to_owned()).or_insert((0, Instant::now()));
    entry.0 = entry.0.wrapping_add(1);
    entry.1 = Instant::now();
    wake.notify_all();
    drop(guard);
    #[cfg(leaf_notifications)]
    if outcome == "ok" {
        let _ = crate::gate::notifications::clear_update_check(json!({"clear":true,"notification":{"id":format!("backup-box-missed:{mac}"),"kind":"backup-box-missed"}}));
    }
    Ok(result)
}

fn copy_now_inlet(mac: &str) -> Result<Option<String>, Failure> {
    #[cfg(leaf_pid2)]
    {
        let status = crate::pid2::schedule::status("nas-sync").map_err(|_| UNAVAILABLE)?;
        if matches!(status.pointer("/last_fire/state").and_then(Value::as_str), Some("Queued" | "Running")) {
            return Err((StatusCode::CONFLICT, "backup-copy-night-running"));
        }
    }
    if !valid_mac(mac) { return Err((StatusCode::NOT_FOUND, "backup-pair-unknown")); }
    let (_, inlet, state) = pair_row(mac)?;
    if state != "accepted" { return Err((StatusCode::NOT_FOUND, "backup-pair-unknown")); }
    Ok(inlet)
}

async fn copy_now(mac: String) -> Result<(Value, bool), Failure> {
    let key = mac.clone();
    let inlet = blocking(move || copy_now_inlet(&key)).await?;
    #[cfg(leaf_ruyi)]
    {
        let deadline = Instant::now() + std::time::Duration::from_secs(35);
        queue_pull(&mac, inlet.as_deref(), deadline).await.map_err(|signal| match signal.as_str() {
            "pin-inlet-missing" => (StatusCode::BAD_GATEWAY, "pin-inlet-missing"),
            "backup-pull-not-enrolled" => (StatusCode::CONFLICT, "backup-pull-not-enrolled"),
            "pid2-schedule-fire-running" => (StatusCode::CONFLICT, "pid2-schedule-fire-running"),
            "backup-pair-box-unreachable" => (StatusCode::BAD_GATEWAY, "backup-pair-box-unreachable"),
            "backup-pair-unavailable" => UNAVAILABLE,
            _ => (StatusCode::BAD_GATEWAY, "road-act-failed"),
        })?;
        Ok((json!({"ok":true,"state":"Queued","mac":mac,"first_missing_signal":null}), true))
    }
    #[cfg(not(leaf_ruyi))]
    { let _ = inlet; Err(UNAVAILABLE) }
}

#[cfg(leaf_ruyi)]
pub(crate) async fn drive_road_action(mac: &str, thing: &'static str) -> Value {
    fn reply(mac: &str, hostname: Option<&str>, thing: &str, answer: Value, signal: &str) -> Value {
        json!({"ok":signal == "none", "mac":mac, "hostname":hostname, "thing":thing,
            "answer":answer, "first_missing_signal":(signal != "none").then_some(signal)})
    }
    if !valid_mac(mac) {
        return reply(mac, None, thing, Value::Null, "backup-drive-request-invalid");
    }
    let _guard = PAIR_LOCK.lock().await;
    let key = mac.to_owned();
    let (hostname, inlet, state) = match blocking(move || pair_row(&key)).await {
        Ok(row) => row,
        Err(_) => return reply(mac, None, thing, Value::Null, "backup-pair-unknown"),
    };
    let host = (!hostname.is_empty()).then_some(hostname.as_str());
    if state != "accepted" { return reply(mac, host, thing, Value::Null, "backup-pair-unknown"); }
    let Some(inlet) = inlet.filter(|s| !s.is_empty()) else {
        return reply(mac, host, thing, Value::Null, "pin-inlet-missing");
    };
    struct Secret(String);
    impl Drop for Secret {
        fn drop(&mut self) {
            wipe_string(&mut self.0);
        }
    }
    let owner = mac.to_owned();
    let pin = match blocking(move || {
        let mut crossing = crate::gate::snake::crossing_path_with_timeout("storage/backup/pin-inlet/export", &json!({"name":inlet}), std::time::Duration::from_secs(30)).map_err(|_| UNAVAILABLE)?;
        let mut receipt = crossing.as_object_mut().and_then(|o| o.remove("receiptPayload")).ok_or(UNAVAILABLE)?;
        let secret = receipt.as_object_mut().and_then(|o| o.remove("password")).and_then(|v| match v { Value::String(s) => Some(Secret(s)), _ => None }).ok_or(UNAVAILABLE)?;
        if crossing["ok"] != true || receipt["ok"] != true || receipt["username"].as_str() != Some(owner.as_str()) || secret.0.is_empty() { return Err(UNAVAILABLE); }
        Ok(secret)
    }).await {
        Ok(pin) => pin,
        Err(_) => return reply(mac, host, thing, Value::Null, "pin-inlet-missing"),
    };
    let request = json!({"schema":crate::protocol::schema::row_schema(),"target":mac,"thing":thing,"flags":{"exousia":{"pin":pin.0}}});
    let result = tokio::time::timeout(std::time::Duration::from_secs(65), crate::routes::leaf_ruyi::road::post_value(request)).await;
    let value = match result {
        Ok(Ok((_, Json(value)))) => value,
        _ => return reply(mac, host, thing, Value::Null, "backup-pair-box-unreachable"),
    };
    let entry = &value["answers"][0];
    if entry["proven"] != true {
        return reply(mac, host, thing, Value::Null, "backup-pair-box-unreachable");
    }
    let answer = entry.pointer("/answer/answers/0/answer").cloned().unwrap_or(Value::Null);
    if !answer.is_object() { return reply(mac, host, thing, Value::Null, "road-act-failed"); }
    let requested_signal = answer.receipt_signal().unwrap_or("road-act-failed");
    let signal = if answer["ok"] == true && answer.receipt_unblocked_signal() {
        "none"
    } else if thing == "backup-drive-eject" && requested_signal == "backup-drive-eject-unavailable" {
        "backup-drive-eject-unavailable"
    } else {
        "road-act-failed"
    };
    reply(mac, host, thing, answer, signal)
}

fn basic(verb: &str, body: &Value, peer: Option<ConnectInfo<crate::gate::ConnectionInfo>>) -> Result<(Value, bool), Failure> {
    let mac = body.get("mac").and_then(Value::as_str);
    match verb {
        "request" => {
            let mac = mac.ok_or(INVALID)?;
            let hostname = body.get("hostname").and_then(Value::as_str).ok_or(INVALID)?;
            let supplied = body.get("credential_sha256").and_then(Value::as_str).ok_or(INVALID)?;
            let ipv4 = match peer { Some(ConnectInfo(crate::gate::ConnectionInfo::Tcp(address))) => match address.ip() { std::net::IpAddr::V4(ip) => ip.to_string(), _ => return Err(INVALID) }, _ => return Err(INVALID) };
            request(mac, hostname, supplied, &ipv4)
        }
        "status" => {
            let mac = mac.ok_or(UNKNOWN)?;
            let credential = body.get("credential").and_then(Value::as_str).ok_or(UNKNOWN)?;
            let state = matching_state(mac, credential)?.ok_or(UNKNOWN)?;
            Ok((json!({"ok":true,"state":state}), false))
        }
        "list" => Ok((list()?, false)),
        "report" => report(body),
        _ => Err(INVALID),
    }
}

async fn handle(OriginalUri(uri): OriginalUri, peer: Option<ConnectInfo<crate::gate::ConnectionInfo>>, Json(body): Json<Value>) -> Response {
    let verb = match uri.path().rsplit('/').next().unwrap_or("") {
        "request" => "request",
        "status" => "status",
        "list" => "list",
        "accept" => "accept",
        "revoke" => "revoke",
        "report" => "report",
        "copy-now" => "copy-now",
        _ => "",
    };
    let (status, value) = handle_named(verb, peer, body, None).await;
    (status, Json(value)).into_response()
}

pub(crate) async fn handle_named(
    verb: &'static str,
    peer: Option<ConnectInfo<crate::gate::ConnectionInfo>>,
    body: Value,
    envelope_flags: Option<Value>,
) -> (StatusCode, Value) {
    if verb == "request" && request_drive(&body).is_err() {
        return (StatusCode::BAD_REQUEST, json!({"ok":false,"signal":"backup-pair-invalid"}));
    }
    let verb = verb.to_owned();
    let started = Instant::now();
    let mutation = matches!(verb.as_str(), "request" | "ask" | "accept" | "revoke" | "report" | "copy-now" | "link-folder-box");
    let dual_refusal_signal = matches!(verb.as_str(), "accept" | "revoke" | "list" | "copy-now");
    let is_request = verb == "request";
    let work = async move {
        let flags = envelope_flags.as_ref().filter(|_| body.is_object()).or_else(|| body.get("flags"));
        let deed = if verb == "link-folder-box" { "link-folder".to_owned() } else { verb.clone() };
        let target = if verb == "copy-now" { body.get("mac").and_then(Value::as_str).filter(|mac| valid_mac(mac)).unwrap_or("backup-pair").to_owned() } else { "backup-pair".to_owned() };
        let result = if verb == "copy-now" {
            let mac = target.clone();
            let _guard = PAIR_LOCK.lock().await;
            copy_now(mac).await
        } else if verb == "ask" {
            let mac = body.get("mac").and_then(Value::as_str).unwrap_or("").to_owned();
            let box_pin = flags.and_then(|flags| flags.pointer("/inlet/pin")).and_then(Value::as_str).unwrap_or("").to_owned();
            drop(body);
            let _guard = PAIR_LOCK.lock().await;
            ask(mac, box_pin).await
        } else if verb == "link-folder-box" {
            link_folder_box(&body, flags, peer).await
        } else if verb == "revoke" {
            let mac = body.get("mac").and_then(Value::as_str).unwrap_or("").to_owned();
            let _guard = PAIR_LOCK.lock().await;
            revoke(mac).await
        } else if verb == "accept" {
            let pin = flags.and_then(|flags| flags.pointer("/exousia/pin")).and_then(Value::as_str).unwrap_or("").to_owned();
            let mac = body.get("mac").and_then(Value::as_str).unwrap_or("").to_owned();
            let box_pin = flags.and_then(|flags| flags.pointer("/inlet/pin")).and_then(Value::as_str).unwrap_or("").to_owned();
            drop(body);
            match verify_owner_pin(pin, peer.map(|ConnectInfo(peer)| peer)).await {
                Err(error) => Err(error),
                Ok(()) => {
                    let _guard = PAIR_LOCK.lock().await;
                    accept(mac, box_pin).await
                },
            }
        } else if verb == "request" {
            let _guard = PAIR_LOCK.lock().await;
            request_or_complete(body, peer).await
        } else if verb == "report" {
            let _guard = PAIR_LOCK.lock().await;
            blocking(move || basic(&verb, &body, peer)).await
        } else { blocking(move || basic(&verb, &body, peer)).await };
        if mutation {
            let deed_outcome = match &result {
                Ok((value, true)) => Some((true, if (deed == "revoke" || deed == "request") && value.receipt_signal() == Some("nas-lock-in-unavailable") { "nas-lock-in-unavailable" } else { "none" })),
                Err((_, signal)) => Some((false, *signal)),
                _ => None,
            };
            if let Some((success, signal)) = deed_outcome {
                let _ = blocking(move || { record(&deed, &target, success, signal, started); Ok(()) }).await;
            }
        }
        result
    };
    // Detached mutation owns its deed even after a client disconnects.
    let result = if mutation { tokio::spawn(work).await.unwrap_or(Err(UNAVAILABLE)) } else { work.await };
    match result {
        Ok((mut value, _)) => { if is_request { if let Some(object) = value.as_object_mut() { object.remove("first_missing_signal"); } } (StatusCode::OK, value) },
        Err((status,signal)) if dual_refusal_signal => (status, json!({"ok":false,"signal":signal,"first_missing_signal":signal})),
        Err((status,signal)) => (status, json!({"ok":false,"signal":signal})),
    }
}

pub fn register(router: Router) -> Router {
    let _ = with_db(|_| Ok(()));
    router
        .route("/api/v1/storage/backup/pair/request", axum::routing::post(handle))
        .route("/api/v1/storage/backup/pair/status", axum::routing::post(handle))
        .route("/api/v1/storage/backup/pair/report", axum::routing::post(handle))
}
