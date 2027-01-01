use super::{now, MODEL_LANE_PULSE_INTERVAL};
use super::store::open_db;
use crate::shared::config;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{
    sync::{atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering}, Mutex, OnceLock},
    thread,
};

static UPDATE_CHECK_GATE: Mutex<()> = Mutex::new(());
// Keep ownership and the pending bit in one atomic so retiring a worker
// cannot race with a caller marking that worker for a follow-up.
const CHECK_IDLE: u8 = 0;
const CHECK_IN_FLIGHT: u8 = 1;
const CHECK_RERUN_PENDING: u8 = 2;
static UPDATE_CHECK_WORKER: AtomicU8 = AtomicU8::new(CHECK_IDLE);
static UPDATE_CHECK_LAST_ATTEMPT: AtomicU64 = AtomicU64::new(0);
static UPDATE_CHECK_START_PULSE: AtomicBool = AtomicBool::new(false);
static UPDATE_CHECK: OnceLock<Result<Mutex<Option<(i64, Value)>>, String>> = OnceLock::new();
pub(super) fn update_check_state() -> Result<&'static Mutex<Option<(i64, Value)>>, String> {
    match UPDATE_CHECK.get_or_init(|| {
        let db = open_db()?.lock().map_err(|e| e.to_string())?;
        let row: Option<(i64, String)> = db.query_row(
            "SELECT checked_at,answer FROM harmonia_check WHERE id=1", [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|e| e.to_string())?;
        let row = row.map(|(checked_at, answer)| {
            serde_json::from_str(&answer).map(|answer| (checked_at, answer)).map_err(|e| e.to_string())
        }).transpose()?;
        Ok(Mutex::new(row))
    }) {
        Ok(state) => Ok(state),
        Err(error) => Err(error.clone()),
    }
}

fn update_check_due() -> bool {
    if !UPDATE_CHECK_START_PULSE.load(Ordering::Acquire) {
        return match update_check_state().and_then(|state| state.lock().map_err(|e| e.to_string()).map(|_| ())) {
            Ok(()) => true,
            Err(error) => { eprintln!("harmonia check state outcome=failed signal={error}"); false }
        };
    }
    let last_attempt = UPDATE_CHECK_LAST_ATTEMPT.load(Ordering::Acquire);
    if last_attempt != 0 && (now().max(0) as u64).saturating_sub(last_attempt) < MODEL_LANE_PULSE_INTERVAL {
        return false;
    }
    match update_check_state().and_then(|state| state.lock().map_err(|e| e.to_string()).map(|row| row.as_ref().map(|(at, _)| *at))) {
        Ok(None) => true,
        Ok(Some(at)) => now().saturating_sub(at) >= MODEL_LANE_PULSE_INTERVAL as i64,
        Err(error) => { eprintln!("harmonia check state outcome=failed signal={error}"); false }
    }
}

fn perform_update_check(daily: bool) -> Option<Value> {
    let _gate = UPDATE_CHECK_GATE.lock().unwrap_or_else(|e| e.into_inner());
    if daily && !update_check_due() { return None; }
    let state = match update_check_state() {
        Ok(state) => state,
        Err(error) => return Some(json!({"ok":false,"first_missing_signal":"caduceus-stats-store-unavailable","error":error})),
    };
    let (code, body) = crate::gate::harmonia::invoke("update_check", &[], false);
    UPDATE_CHECK_LAST_ATTEMPT.store(now().max(0) as u64, Ordering::Release);
    let answer = match serde_json::from_str::<Value>(body.trim()) {
        Ok(answer) => answer,
        _ => return Some(crate::gate::harmonia::invoke_body_to_json("update_check", code, &body)),
    };
    let checked_at = now();
    let persisted = (|| -> Result<(), String> {
        let mut db = open_db()?.lock().map_err(|e| e.to_string())?;
        let tx = db.transaction().map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO harmonia_check(id,checked_at,answer) VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET checked_at=excluded.checked_at,answer=excluded.answer", params![checked_at, answer.to_string()]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    })();
    if let Err(error) = persisted {
        eprintln!("harmonia check store outcome=failed signal={error}");
        return Some(json!({"ok":false,"first_missing_signal":"caduceus-stats-store-unavailable"}));
    }
    *state.lock().unwrap_or_else(|e| e.into_inner()) = Some((checked_at, answer.clone()));
    if answer.get("pending").and_then(Value::as_bool) == Some(true) {
        post_update_available(&answer);
    } else if answer.get("ok").and_then(Value::as_bool) == Some(true)
        && answer.get("pending").and_then(Value::as_bool) == Some(false) {
        clear_update_available();
    }
    Some(answer)
}

fn update_notification_seat(verb: &str) -> Option<(String, String, Option<std::net::Ipv4Addr>)> {
    let hostname = crate::shared::seat_identity::local_hostname();
    let dns = crate::shared::seat_identity::resolve_home_arpa_ipv4(&hostname);
    let bind = config::declared_bind().ok().and_then(|address| match address.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    });
    let seat = crate::shared::seat_identity::current(dns, bind);
    let Some(mac) = seat.mac else {
        record_update_notification_failure(verb, "notification-body-mac-unavailable");
        return None;
    };
    Some((hostname, mac, seat.ipv4))
}

fn post_update_available(answer: &Value) {
    let Some((hostname, mac, ipv4)) = update_notification_seat("post") else { return; };
    let body = answer.pointer("/modules/pending").and_then(Value::as_u64)
        .map(|count| format!("{count} {} behind", if count == 1 { "module" } else { "modules" }))
        .unwrap_or_else(|| "Updates waiting".to_owned());
    let envelope = json!({"repost": true, "notification": {
        "id": format!("update-available:{mac}"), "kind": "update-available",
        "color": "blue", "title": "Update available", "body": body,
        "from": {"body": hostname, "hostname": hostname, "mac": mac, "ipv4": ipv4.map(|ip| ip.to_string())},
        "ttl": "1d", "max_rows": 50,
        "actions": [{"label": "Dismiss", "verb": "dismiss"}],
        "act": {"verb": "update-now", "label": "Update now", "target": {"mac": mac, "hostname": hostname}}
    }});
    #[cfg(leaf_notifications)]
    crate::gate::notifications::post_update_check(envelope);
    #[cfg(not(leaf_notifications))]
    {
        let _ = envelope;
        record_update_notification_failure("post", "notification-door-unavailable");
    }
}

fn clear_update_available() {
    let Some((_, mac, _)) = update_notification_seat("clear") else { return; };
    let envelope = json!({"clear": true, "notification": {
        "id": format!("update-available:{mac}"), "kind": "update-available"
    }});
    #[cfg(leaf_notifications)]
    crate::gate::notifications::clear_update_check(envelope);
    #[cfg(not(leaf_notifications))]
    {
        let _ = envelope;
        record_update_notification_failure("clear", "notification-door-unavailable");
    }
}

fn record_update_notification_failure(verb: &str, signal: &str) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
        "organ":"notifications", "kind":"deed", "message":"notification deed", "ok":false,
        "attributes_redacted":{"who":"caduceus", "verb":verb, "target":"notification", "outcome":"failed", "signal":signal}
    }));
}

pub(crate) fn run_update_check() -> Value {
    perform_update_check(false).unwrap_or(Value::Null)
}

pub(crate) fn refresh_update_check_async() {
    if UPDATE_CHECK_WORKER.swap(CHECK_RERUN_PENDING, Ordering::AcqRel) != CHECK_IDLE {
        return;
    }
    spawn_update_check("caduceus-update-check-refresh", false, true);
}

pub(super) fn pulse_update_check() {
    if !update_check_due()
        || UPDATE_CHECK_WORKER
            .compare_exchange(CHECK_IDLE, CHECK_IN_FLIGHT, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let first = !UPDATE_CHECK_START_PULSE.swap(true, Ordering::AcqRel);
    spawn_update_check("caduceus-update-check", !first, false);
}

fn spawn_update_check(name: &str, daily: bool, refresh: bool) {
    if let Err(error) = thread::Builder::new().name(name.into()).spawn(move || {
        if refresh {
            // Requests queued before the first forced pass share that pass.
            UPDATE_CHECK_WORKER.swap(CHECK_IN_FLIGHT, Ordering::AcqRel);
        }
        let _ = perform_update_check(daily);
        while UPDATE_CHECK_WORKER
            .compare_exchange(CHECK_IN_FLIGHT, CHECK_IDLE, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            UPDATE_CHECK_WORKER.swap(CHECK_IN_FLIGHT, Ordering::AcqRel);
            let _ = perform_update_check(false);
        }
    }) {
        UPDATE_CHECK_WORKER.store(CHECK_IDLE, Ordering::Release);
        eprintln!("harmonia check spawn outcome=failed signal={error}");
    }
}
