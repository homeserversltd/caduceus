//! Typed, stale-while-revalidate Hermes assistant status.
use crate::{gate::snake, stats};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PROBE_INTERVAL: Duration = Duration::from_secs(10);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static PENDING_RECHECK: AtomicBool = AtomicBool::new(false);
static REV: AtomicU64 = AtomicU64::new(1);
static STARTED: AtomicBool = AtomicBool::new(false);
// Serializes refresh requests and the worker's handoff, preventing a lost recheck.
static CONTROL: Mutex<Control> = Mutex::new(Control { last_probe: None, last_failure: None });
// Keeps the database row and its process revision consistent to readers.
static SNAPSHOT: Mutex<()> = Mutex::new(());
struct Control { last_probe: Option<Instant>, last_failure: Option<Instant> }

#[derive(Clone, PartialEq, Serialize)]
struct Model {
    ok: bool, use_local_brain: Option<bool>, provider: Option<String>, model: Option<String>,
    base_url: Option<String>, auth_present: Option<bool>, saved_config_present: Option<bool>,
    brain_slot_model: Option<String>, signal: Option<String>,
}
#[derive(Clone, PartialEq, Serialize)]
struct Kanban {
    ok: bool, position: Option<String>, dispatch_in_gateway: Option<bool>,
    routine_enabled: Option<bool>, signal: Option<String>,
}
struct Row { fingerprint: String, at: i64, model: Model, kanban: Kanban }

fn hermes_present() -> bool {
    match std::env::var_os("CADUCEUS_HERMES_HOME") {
        Some(path) => PathBuf::from(path).is_dir(),
        None => crate::shared::config::resolved_profile().ok().as_deref()
            .and_then(crate::protocol::profile_routes::routes_for)
            .is_some_and(|routes| routes.iter().any(|route| {
                matches!(*route, "hermes/assistant/status" | "GET hermes/assistant/status")
            })),
    }
}
fn row(initialize: bool) -> Result<Option<Row>, String> {
    let connection = if initialize { stats::open_db()? } else {
        match stats::existing_db() { Some(db) => db, None => return Ok(None) }
    };
    let db = connection.lock().map_err(|_| "stats-lock".to_owned())?;
    db.query_row("SELECT fingerprint,updated_at,model_ok,use_local_brain,provider,model,base_url,auth_present,saved_config_present,brain_slot_model,model_signal,kanban_ok,kanban_position,dispatch_in_gateway,routine_enabled,kanban_signal FROM hermes_assistant WHERE id=1", [], |r| {
        Ok(Row { fingerprint:r.get(0)?, at:r.get(1)?, model:Model { ok:r.get(2)?, use_local_brain:r.get(3)?, provider:r.get(4)?, model:r.get(5)?, base_url:r.get(6)?, auth_present:r.get(7)?, saved_config_present:r.get(8)?, brain_slot_model:r.get(9)?, signal:r.get(10)? }, kanban:Kanban { ok:r.get(11)?, position:r.get(12)?, dispatch_in_gateway:r.get(13)?, routine_enabled:r.get(14)?, signal:r.get(15)? } })
    }).optional().map_err(|e| e.to_string())
}
fn string(v: &Value, name: &str) -> Option<String> { v.get(name).and_then(Value::as_str).map(str::to_owned) }
fn boolean(v: &Value, name: &str) -> Option<bool> { v.get(name).and_then(Value::as_bool) }
fn crossing(path: &str, input: &Value, timeout: Duration) -> Value {
    match snake::crossing_path_with_timeout(path, input, timeout) {
        Ok(result) => {
            let mut payload = result.get("receiptPayload").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
            if result.get("ok").and_then(Value::as_bool) != Some(true) {
                payload["ok"] = json!(false);
            }
            payload
        }
        Err(_) => json!({"ok":false,"firstMissingSignal":"hermes-assistant-status-unavailable"}),
    }
}
fn refresh() -> Result<(), ()> {
    let m = crossing("hermes/model/read-hermes-local-brain", &json!({}), Duration::from_secs(15));
    let k = crossing("hermes/kanban/manager", &json!({"position":null}), Duration::from_secs(30));
    let model = Model { ok:boolean(&m,"ok") == Some(true), use_local_brain:boolean(&m,"use_local_brain"), provider:string(&m,"provider"), model:string(&m,"model"), base_url:string(&m,"base_url"), auth_present:boolean(&m,"auth_present"), saved_config_present:boolean(&m,"saved_config_present"), brain_slot_model:string(&m,"brain_slot_model"), signal:string(&m,"firstMissingSignal") };
    let kanban = Kanban { ok:boolean(&k,"ok") == Some(true), position:string(&k,"position"), dispatch_in_gateway:boolean(&k,"dispatch_in_gateway"), routine_enabled:boolean(&k,"routine_enabled"), signal:string(&k,"firstMissingSignal") };
    if !model.ok && !kanban.ok { return Err(()); }
    let encoded = serde_json::to_vec(&(&model, &kanban)).map_err(|_| ())?;
    let fingerprint = format!("{:x}", md5::compute(encoded));
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    let old = row(true).map_err(|_| ())?;
    if old.as_ref().is_some_and(|r| r.fingerprint == fingerprint && r.model == model && r.kanban == kanban) { return Ok(()); }
    let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let mut db = stats::open_db().map_err(|_| ())?.lock().map_err(|_| ())?;
    let tx = db.transaction().map_err(|_| ())?;
    tx.execute("INSERT INTO hermes_assistant (id,fingerprint,updated_at,model_ok,use_local_brain,provider,model,base_url,auth_present,saved_config_present,brain_slot_model,model_signal,kanban_ok,kanban_position,dispatch_in_gateway,routine_enabled,kanban_signal) VALUES (1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,updated_at=excluded.updated_at,model_ok=excluded.model_ok,use_local_brain=excluded.use_local_brain,provider=excluded.provider,model=excluded.model,base_url=excluded.base_url,auth_present=excluded.auth_present,saved_config_present=excluded.saved_config_present,brain_slot_model=excluded.brain_slot_model,model_signal=excluded.model_signal,kanban_ok=excluded.kanban_ok,kanban_position=excluded.kanban_position,dispatch_in_gateway=excluded.dispatch_in_gateway,routine_enabled=excluded.routine_enabled,kanban_signal=excluded.kanban_signal", params![fingerprint,at,model.ok,model.use_local_brain,model.provider,model.model,model.base_url,model.auth_present,model.saved_config_present,model.brain_slot_model,model.signal,kanban.ok,kanban.position,kanban.dispatch_in_gateway,kanban.routine_enabled,kanban.signal]).map_err(|_| ())?;
    tx.commit().map_err(|_| ())?;
    REV.fetch_add(1, Ordering::AcqRel);
    Ok(())
}
fn trigger(force: bool) {
    if !hermes_present() { return; }
    let mut state = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
    if force { state.last_probe = None; state.last_failure = None; }
    if IN_FLIGHT.load(Ordering::Acquire) {
        if force { PENDING_RECHECK.store(true, Ordering::Release); }
        return;
    }
    if !force && (state.last_failure.is_some_and(|t| t.elapsed() < FAILURE_BACKOFF) || state.last_probe.is_some_and(|t| t.elapsed() < PROBE_INTERVAL)) { return; }
    state.last_probe = Some(Instant::now());
    IN_FLIGHT.store(true, Ordering::Release);
    if thread::Builder::new().name("caduceus-hermes-assistant".into()).spawn(|| {
        loop {
            // A nested crossing can panic (for example, on thread exhaustion).
            // Treat that as a failed pass so the handoff still clears IN_FLIGHT
            // or consumes a force request that arrived during the pass.
            let failed = std::panic::catch_unwind(refresh).unwrap_or(Err(())).is_err();
            let mut state = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            state.last_failure = failed.then(Instant::now);
            if PENDING_RECHECK.swap(false, Ordering::AcqRel) {
                state.last_failure = None;
                state.last_probe = Some(Instant::now());
                continue;
            }
            IN_FLIGHT.store(false, Ordering::Release);
            break;
        }
    }).is_err() {
        state.last_failure = Some(Instant::now());
        IN_FLIGHT.store(false, Ordering::Release);
    }
}
pub(crate) fn warm_once() {
    if hermes_present() && !STARTED.swap(true, Ordering::AcqRel) { trigger(false); }
}
pub(crate) fn refresh_now() { trigger(true); }
#[cfg(leaf_hermes_assistant_status)]
pub(crate) fn read() -> Result<Value, Value> {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    let stored = row(true).map_err(|_| json!({"ok":false,"firstMissingSignal":"caduceus-stats-store-unavailable"}))?;
    trigger(false);
    let (at, model, kanban) = stored.map(|r| (Some(r.at), json!(r.model), json!(r.kanban))).unwrap_or((None, Value::Null, Value::Null));
    Ok(json!({"ok":true,"rev":REV.load(Ordering::Acquire),"as_of":at,"refreshing":IN_FLIGHT.load(Ordering::Acquire),"model":model,"kanban":kanban,"firstMissingSignal":"none"}))
}
pub(crate) fn sample() -> Value {
    if !hermes_present() { return Value::Null; }
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    let (at, model, kanban) = row(false).ok().flatten().map(|r| (Some(r.at), json!(r.model), json!(r.kanban))).unwrap_or((None, Value::Null, Value::Null));
    json!({"rev":REV.load(Ordering::Acquire),"as_of":at,"refreshing":IN_FLIGHT.load(Ordering::Acquire),"model":model,"kanban":kanban})
}
