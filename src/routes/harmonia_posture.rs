//! Typed current-state cache for Harmonia update posture.
use crate::protocol::receipt_fields::ReceiptFields;
use crate::{gate::snake, stats};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PROBE_INTERVAL: Duration = Duration::from_secs(10);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static PENDING_RECHECK: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);
static REV: AtomicU64 = AtomicU64::new(1);
static CONTROL: Mutex<Control> = Mutex::new(Control { last_probe: None, last_failure: None, last_error_at: None, signal: None });
// Keep the stored row and its in-process revision consistent for readers.
static SNAPSHOT: Mutex<()> = Mutex::new(());
struct Control {
    last_probe: Option<Instant>,
    last_failure: Option<Instant>,
    last_error_at: Option<i64>,
    signal: Option<&'static str>,
}

impl Control {
    fn finish(&mut self, signal: Option<&'static str>) {
        if self.signal != signal { REV.fetch_add(1, Ordering::AcqRel); }
        self.signal = signal;
        self.last_failure = signal.map(|_| Instant::now());
        self.last_error_at = signal.map(|_| epoch_seconds());
    }
}

fn epoch_seconds() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

#[derive(PartialEq, Serialize)]
struct Service { ok: bool, enabled: Option<bool>, timer_state: Option<String> }
#[derive(PartialEq, Serialize)]
struct ModuleMode { ok: bool, safe_modules: Vec<String> }
#[derive(PartialEq, Serialize)]
struct Schedule { ok: bool, calendar: Option<String> }
#[derive(PartialEq, Serialize)]
struct Facts { waiting_count_ok: bool, waiting_count: Option<i64>, service: Service, module_mode: ModuleMode, schedule: Schedule }
struct Row { fingerprint: String, at: i64, facts: Facts }

fn row(initialize: bool) -> Result<Option<Row>, String> {
    let connection = if initialize { stats::open_db()? } else {
        match stats::existing_db() { Some(db) => db, None => return Ok(None) }
    };
    let db = connection.lock().map_err(|_| "stats-lock".to_owned())?;
    let value = db.query_row("SELECT fingerprint,updated_at,waiting_count_ok,waiting_count,service_ok,service_enabled,timer_state,module_mode_ok,schedule_ok,schedule_calendar FROM harmonia_posture WHERE id=1", [], |r| {
        Ok(Row { fingerprint: r.get(0)?, at: r.get(1)?, facts: Facts {
            waiting_count_ok: r.get(2)?, waiting_count: r.get(3)?,
            service: Service { ok: r.get(4)?, enabled: r.get(5)?, timer_state: r.get(6)? },
            module_mode: ModuleMode { ok: r.get(7)?, safe_modules: Vec::new() },
            schedule: Schedule { ok: r.get(8)?, calendar: r.get(9)? },
        } })
    }).optional().map_err(|e| e.to_string())?;
    match value {
        None => Ok(None),
        Some(mut row) => {
            let mut statement = db.prepare("SELECT module_id FROM harmonia_posture_safe_modules ORDER BY module_id").map_err(|e| e.to_string())?;
            row.facts.module_mode.safe_modules = statement.query_map([], |r| r.get(0)).map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
            Ok(Some(row))
        }
    }
}

fn crossing(path: &str) -> Value {
    match snake::crossing_path_with_timeout(path, &json!({}), Duration::from_secs(30)) {
        Ok(result) if result.get("ok").and_then(Value::as_bool) == Some(true) =>
            result.get("receiptPayload").filter(|v| v.is_object()).cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    }
}
fn probe() -> Facts {
    let (code, body) = crate::gate::harmonia::invoke("interactable_list", &[], false);
    let list = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
    // Match the existing headline's definition of a waiting interactable.
    let waiting = if code == 0 && list.get("ok").and_then(Value::as_bool) != Some(false) {
        list.get("interactables").and_then(Value::as_array).and_then(|rows| i64::try_from(rows.iter().filter(|row| {
            row.get("id").and_then(Value::as_str).is_some_and(|v| !v.is_empty())
                && row.get("target_path").and_then(Value::as_str).is_some_and(|v| !v.is_empty())
                && row.get("silenced").and_then(Value::as_bool) != Some(true)
        }).count()).ok())
    } else { None };
    let service_value = crate::routes::update_appliance::service_status_json().unwrap_or(Value::Null);
    let service = Service {
        ok: service_value.get("ok").and_then(Value::as_bool) == Some(true)
            && crate::routes::update_appliance::service_bound(&service_value)
            && !service_value.receipt_door_blocked(),
        enabled: service_value.get("enabledBool").and_then(Value::as_bool),
        timer_state: service_value.get("timerState").and_then(Value::as_str).map(str::to_owned),
    };
    let modules = crossing("update/module-mode/read");
    let mut safe_modules = modules.get("safe_modules").and_then(Value::as_array).and_then(|values| {
        values.iter().map(|v| v.as_str().map(str::to_owned)).collect::<Option<Vec<_>>>()
    });
    if let Some(values) = &mut safe_modules { values.sort(); values.dedup(); }
    let module_mode = ModuleMode { ok: modules.get("ok").and_then(Value::as_bool) == Some(true) && safe_modules.is_some(), safe_modules: safe_modules.unwrap_or_default() };
    let schedule_value = crossing("update/schedule");
    let schedule = Schedule { ok: schedule_value.get("ok").and_then(Value::as_bool) == Some(true), calendar: schedule_value.get("calendar").and_then(Value::as_str).map(str::to_owned) };
    Facts { waiting_count_ok: waiting.is_some(), waiting_count: waiting, service, module_mode, schedule }
}

fn signal(facts: &Facts) -> Option<&'static str> {
    if !facts.waiting_count_ok { Some("harmonia-posture-interactables-unavailable") }
    else if !facts.service.ok { Some("harmonia-posture-service-unavailable") }
    else if !facts.module_mode.ok { Some("harmonia-posture-module-mode-unavailable") }
    else if !facts.schedule.ok { Some("harmonia-posture-schedule-unavailable") }
    else { None }
}

fn store(facts: Facts) -> Result<(), ()> {
    let fingerprint = format!("{:x}", md5::compute(serde_json::to_vec(&facts).map_err(|_| ())?));
    // The worker holds SNAPSHOT from this write through its freshness update.
    let old = row(true).map_err(|_| ())?;
    if old.as_ref().is_some_and(|old| old.fingerprint == fingerprint && old.facts == facts) { return Ok(()); }
    let at = epoch_seconds();
    let mut db = stats::open_db().map_err(|_| ())?.lock().map_err(|_| ())?;
    let tx = db.transaction().map_err(|_| ())?;
    tx.execute("INSERT INTO harmonia_posture (id,fingerprint,updated_at,waiting_count_ok,waiting_count,service_ok,service_enabled,timer_state,module_mode_ok,schedule_ok,schedule_calendar) VALUES (1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,updated_at=excluded.updated_at,waiting_count_ok=excluded.waiting_count_ok,waiting_count=excluded.waiting_count,service_ok=excluded.service_ok,service_enabled=excluded.service_enabled,timer_state=excluded.timer_state,module_mode_ok=excluded.module_mode_ok,schedule_ok=excluded.schedule_ok,schedule_calendar=excluded.schedule_calendar", params![fingerprint, at, facts.waiting_count_ok, facts.waiting_count, facts.service.ok, facts.service.enabled, facts.service.timer_state, facts.module_mode.ok, facts.schedule.ok, facts.schedule.calendar]).map_err(|_| ())?;
    tx.execute("DELETE FROM harmonia_posture_safe_modules", []).map_err(|_| ())?;
    for module in &facts.module_mode.safe_modules {
        tx.execute("INSERT INTO harmonia_posture_safe_modules (module_id) VALUES (?1)", [module]).map_err(|_| ())?;
    }
    tx.commit().map_err(|_| ())?;
    REV.fetch_add(1, Ordering::AcqRel);
    Ok(())
}
fn trigger(force: bool) {
    let mut state = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
    if IN_FLIGHT.load(Ordering::Acquire) {
        if force { PENDING_RECHECK.store(true, Ordering::Release); }
        return;
    }
    if !force && (state.last_failure.is_some_and(|t| t.elapsed() < FAILURE_BACKOFF) || state.last_probe.is_some_and(|t| t.elapsed() < PROBE_INTERVAL)) { return; }
    state.last_probe = Some(Instant::now());
    IN_FLIGHT.store(true, Ordering::Release);
    if thread::Builder::new().name("caduceus-harmonia-posture".into()).spawn(|| {
        loop {
            let result = std::panic::catch_unwind(probe);
            let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
            let failure = match result {
                Ok(facts) => {
                    let missing = signal(&facts);
                    if !facts.waiting_count_ok && !facts.service.ok && !facts.module_mode.ok && !facts.schedule.ok {
                        missing
                    } else if store(facts).is_err() { Some("caduceus-stats-store-unavailable") }
                    else { missing }
                }
                Err(_) => Some("harmonia-posture-refresh-failed"),
            };
            let mut state = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            state.finish(failure);
            if PENDING_RECHECK.swap(false, Ordering::AcqRel) {
                state.last_probe = Some(Instant::now());
                continue;
            }
            IN_FLIGHT.store(false, Ordering::Release);
            break;
        }
    }).is_err() {
        state.finish(Some("harmonia-posture-refresh-failed"));
        IN_FLIGHT.store(false, Ordering::Release);
    }
}
pub(crate) fn warm_once() {
    if !STARTED.swap(true, Ordering::AcqRel) { trigger(false); }
}
pub(crate) fn refresh_now() { trigger(true); }
pub(crate) fn read() -> Result<Value, Value> {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    // Never initialize the database from the HTTP read path.
    let stored = row(false).map_err(|_| json!({"ok":false,"first_missing_signal":"caduceus-stats-store-unavailable"}))?;
    trigger(false);
    let state = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
    let signal = state.signal.or_else(|| stored.as_ref().map_or(Some("harmonia-posture-unprimed"), |row| signal(&row.facts)));
    let (at, waiting, service, modules, schedule) = stored.map(|r| (Some(r.at), json!(r.facts.waiting_count), json!(r.facts.service), json!(r.facts.module_mode), json!(r.facts.schedule)))
        .unwrap_or((None, Value::Null, Value::Null, Value::Null, Value::Null));
    Ok(json!({"ok":signal.is_none(),"stale":signal.is_some(),"last_error_at":state.last_error_at,"rev":REV.load(Ordering::Acquire),"as_of":at,"refreshing":IN_FLIGHT.load(Ordering::Acquire),"waiting_count":waiting,"service":service,"module_mode":modules,"schedule":schedule,"first_missing_signal":signal}))
}
