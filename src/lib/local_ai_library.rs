//! The model shelf's single stored row and coalesced background refresh.
use crate::{gate::snake, shared::config, stats};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static REV: AtomicU64 = AtomicU64::new(1);
static LAST_FAILURE: Mutex<Option<Instant>> = Mutex::new(None);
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

fn declaration() -> Result<Option<Value>, String> {
    match config::get_json("local_ai") {
        Ok(v) => Ok(Some(v["value"].clone())),
        Err(e) if e == "caduceus-household-config-key-missing" => Ok(None),
        Err(e) => Err(e),
    }
}

fn fingerprint(config: &Value) -> Result<String, String> {
    let shelf = config["shelf"].as_str().ok_or("local-ai-shelf-invalid")?;
    if !Path::new(shelf).is_absolute() { return Err("local-ai-shelf-invalid".into()); }
    let mut files = Vec::new();
    for item in fs::read_dir(shelf).map_err(|_| "local-ai-shelf-unavailable")? {
        let item = item.map_err(|_| "local-ai-shelf-unavailable")?;
        let name = item.file_name().into_string().map_err(|_| "local-ai-shelf-name-invalid")?;
        if !name.ends_with(".gguf") { continue; }
        let meta = item.metadata().map_err(|_| "local-ai-shelf-stat-failed")?;
        if !meta.is_file() { continue; }
        let modified = meta.modified().map_err(|_| "local-ai-shelf-stat-failed")?
            .duration_since(UNIX_EPOCH).map_err(|_| "local-ai-shelf-stat-failed")?.as_secs();
        files.push((name, meta.len(), modified));
    }
    files.sort_by(|a,b| a.0.cmp(&b.0));
    serde_json::to_string(&json!([shelf, files, config.get("slots").unwrap_or(&Value::Null)]))
        .map_err(|e| e.to_string())
}

fn refresh() -> Result<(), Value> {
    let config = declaration().map_err(|e| json!({"ok":false,"error":e}))?
        .ok_or_else(|| json!({"ok":false,"error":"local-ai-config-unavailable"}))?;
    let fingerprint = fingerprint(&config).map_err(|e| json!({"ok":false,"error":e}))?;
    let stored = row().map_err(|_| json!({"ok":false,"error":"caduceus-stats-store-unavailable"}))?;
    // A stale request can race a just-finished refresh; check the row again
    // after winning the gate before spending a staff crossing.
    if stored.as_ref().is_some_and(|r| r.0 == fingerprint) { return Ok(()); }
    let known = stored.map(|r| r.1).unwrap_or_else(|| json!({}));
    let crossing = snake::crossing_path_with_timeout("local-ai/library", &json!({"known":known}), Duration::from_secs(30))
        .map_err(|e| json!({"ok":false,"error":e}))?;
    let mut answer = crossing.get("receiptPayload").cloned().ok_or_else(|| json!({"ok":false,"error":"local-ai-staff-reply-missing"}))?;
    if crossing.get("ok").and_then(Value::as_bool) != Some(true)
        || answer.get("ok").and_then(Value::as_bool) != Some(true)
        || answer.get("converged").and_then(Value::as_bool) == Some(false) { return Err(answer); }
    let object = answer.as_object_mut().ok_or_else(|| json!({"ok":false,"error":"local-ai-staff-reply-invalid"}))?;
    let facts = object.remove("facts").filter(Value::is_object).unwrap_or_else(|| json!({}));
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
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) { return; }
    if IN_FLIGHT.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() { return; }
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
            let signal = refusal.get("firstMissingSignal").or_else(|| refusal.get("error")).and_then(Value::as_str).unwrap_or("local-ai-library-refresh-failed");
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

fn maybe_refresh(config: &Value, stored: &Option<Row>) {
    match fingerprint(config) {
        Ok(current) if stored.as_ref().map(|r| &r.0) == Some(&current) => (),
        _ => trigger(),
    }
}

pub(crate) fn warm_once() {
    if STARTED.swap(true, Ordering::AcqRel) { return; }
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(Some(config)) = declaration() {
        if let Ok(stored) = row() { maybe_refresh(&config, &stored); }
    }
}

pub(crate) fn read() -> Result<Value, Value> {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    let stored = row().map_err(|_| json!({"ok":false,"error":"caduceus-stats-store-unavailable"}))?;
    if let Ok(Some(config)) = declaration() { maybe_refresh(&config, &stored); }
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
    Ok(json!({"ok":true,"saves":[],"unavailable_saves":0,"as_of":null,"refreshing":refreshing,"mutationPerformed":false}))
}

pub(crate) fn sample() -> Value {
    let _snapshot = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    if !matches!(declaration(), Ok(Some(_))) { return Value::Null; }
    let as_of = row().ok().flatten().map(|r| r.3);
    json!({"rev": REV.load(Ordering::Acquire), "as_of":as_of, "refreshing":IN_FLIGHT.load(Ordering::Acquire)})
}
