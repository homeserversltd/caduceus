//! The model shelf's single stored row and coalesced background refresh.
use crate::protocol::receipt_fields::ReceiptFields;
use crate::{gate::snake, shared::config, stats};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PROBE_INTERVAL: Duration = Duration::from_secs(10);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);

static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static REV: AtomicU64 = AtomicU64::new(1);
static LAST_FAILURE: Mutex<Option<Instant>> = Mutex::new(None);
static LAST_PROBE: Mutex<Option<Instant>> = Mutex::new(None);
static REFUSAL: Mutex<Option<Value>> = Mutex::new(None);
static STARTED: AtomicBool = AtomicBool::new(false);
// Hold row publication, its revision and the in-flight transition together.
static SNAPSHOT: Mutex<()> = Mutex::new(());

type Row = (String, Value, Value, i64);

fn row() -> Result<Option<Row>, String> {
    let db = stats::open_db()?.lock().map_err(|_| "stats-lock".to_owned())?;
    let stored: Option<(String, String, String, i64)> = db.query_row(
        "SELECT fingerprint,facts,answer,updated_at FROM local_ai_library WHERE id=1", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).optional().map_err(|e| e.to_string())?;
    stored.map(|(fingerprint, facts, answer, at)| Ok((fingerprint,
        serde_json::from_str(&facts).map_err(|e| format!("{e}"))?,
        serde_json::from_str(&answer).map_err(|e| format!("{e}"))?, at))).transpose()
}

fn declaration() -> Result<Option<Value>, crate::error::CaduceusError> {
    match config::get_json("local_ai") {
        Ok(v) => Ok(Some(v["value"].clone())),
        Err(e) if e.signal() == "caduceus-household-config-key-missing" => Ok(None),
        Err(e) => Err(e),
    }
}

fn refresh() -> Result<(), Value> {
    let stored = row().map_err(|_| json!({"ok":false,"error":"caduceus-stats-store-unavailable"}))?;
    let known = stored.as_ref().map(|r| r.1.clone()).unwrap_or_else(|| json!({}));
    let crossing = snake::crossing_path_with_timeout("local-ai/library", &json!({"known":known}), Duration::from_secs(30))
        .map_err(|e| json!({"ok":false,"error":e.wire_message()}))?;
    let mut answer = crossing.get("receiptPayload").cloned().ok_or_else(|| json!({"ok":false,"error":"local-ai-staff-reply-missing"}))?;
    if crossing.get("ok").and_then(Value::as_bool) != Some(true)
        || answer.get("ok").and_then(Value::as_bool) != Some(true)
        || answer.get("converged").and_then(Value::as_bool) == Some(false) { return Err(answer); }
    let object = answer.as_object_mut().ok_or_else(|| json!({"ok":false,"error":"local-ai-staff-reply-invalid"}))?;
    let facts = object.remove("facts").filter(Value::is_object).unwrap_or_else(|| json!({}));
    let fingerprint = serde_json::to_string(&json!([facts, answer.get("saves"), answer.get("unavailable_saves"), answer.get("formula"), answer.get("kv_estimate"), answer.get("shelf"), answer.get("engine_fingerprint")]))
        .map_err(|e| json!({"ok":false,"error":e.to_string()}))?;
    if stored.as_ref().is_some_and(|r| r.0 == fingerprint) { return Ok(()); }
    let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let store = || -> Result<(), String> {
        let mut db = stats::open_db()?.lock().map_err(|_| "stats-lock".to_owned())?;
        let tx = db.transaction().map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO local_ai_library(id,fingerprint,facts,answer,updated_at) VALUES(1,?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,facts=excluded.facts,answer=excluded.answer,updated_at=excluded.updated_at", params![fingerprint, facts.to_string(), answer.to_string(), at]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    };
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    store().map_err(|_| json!({"ok":false,"error":"caduceus-stats-store-unavailable"}))?;
    REV.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

fn trigger() {
    let last = LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|at| at.elapsed() < FAILURE_BACKOFF) { return; }
    let mut probe = LAST_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    if probe.is_some_and(|at| at.elapsed() < PROBE_INTERVAL) { return; }
    if IN_FLIGHT.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() { return; }
    *probe = Some(Instant::now());
    drop(probe);
    drop(last);
    *REFUSAL.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if thread::Builder::new().name("caduceus-local-ai-library".into()).spawn(|| {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
                IN_FLIGHT.store(false, Ordering::Release);
            }
        }
        let _guard = Guard;
        if let Err(refusal) = refresh() {
            *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            let signal = refusal.receipt_signal().or_else(|| refusal.get("error").and_then(Value::as_str)).unwrap_or("local-ai-library-refresh-failed");
            let signal: String = signal.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(100).collect();
            eprintln!("who=caduceus verb=local-ai-library target=refresh outcome=failed signal={signal}");
            *REFUSAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(refusal);
        }
    }).is_err() {
        *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        *REFUSAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({"ok":false,"error":"local-ai-refresh-spawn-failed"}));
        IN_FLIGHT.store(false, Ordering::Release);
        eprintln!("who=caduceus verb=local-ai-library target=refresh outcome=failed signal=local-ai-refresh-spawn-failed");
    }
}

pub(crate) fn warm_once() {
    if STARTED.swap(true, Ordering::AcqRel) { return; }
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(Some(_)) = declaration() { trigger(); }
}

#[cfg(leaf_local_ai_library)]
pub(crate) fn read() -> Result<Value, Value> {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    let stored = row().map_err(|_| json!({"ok":false,"error":"caduceus-stats-store-unavailable"}))?;
    if let Ok(Some(_)) = declaration() { trigger(); }
    let refreshing = IN_FLIGHT.load(Ordering::Acquire);
    if let Some((_, _, mut answer, at)) = stored {
        if let Some(object) = answer.as_object_mut() {
            object.remove("facts");
            object.insert("as_of".into(), json!(at));
            object.insert("refreshing".into(), json!(refreshing));
            return Ok(answer);
        }
        return Err(json!({"ok":false,"error":"local-ai-library-row-invalid"}));
    }
    if !refreshing {
        if let Some(refusal) = REFUSAL.lock().unwrap_or_else(|e| e.into_inner()).clone() { return Err(refusal); }
    }
    Ok(json!({"ok":true,"saves":[],"unavailable_saves":0,"as_of":null,"refreshing":refreshing,"mutation_performed":false}))
}

pub(crate) fn sample() -> Value {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    if !matches!(declaration(), Ok(Some(_))) { return Value::Null; }
    let as_of = row().ok().flatten().map(|r| r.3);
    json!({"rev": REV.load(Ordering::Acquire), "as_of":as_of, "refreshing":IN_FLIGHT.load(Ordering::Acquire)})
}
