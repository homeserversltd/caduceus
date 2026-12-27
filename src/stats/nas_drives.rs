//! Typed current NAS metrics: only the collector crosses the staff or writes SQLite.
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Condvar, Mutex, Once};
use std::time::{Duration, Instant};

const CADENCE: Duration = Duration::from_secs(60);
const MAX_AGE: Duration = Duration::from_secs(120);
const DEADLINE: Duration = Duration::from_secs(45);
const UNAVAILABLE: &str = "caduceus-nas-drives-unavailable";

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NasDriveStat {
    role: String,
    partlabel: String,
    present: bool,
    mounted: bool,
    mountpoint: Option<String>,
    model: Option<String>,
    size_bytes: Option<u64>,
    transport: Option<String>,
    used_bytes: Option<u64>,
    free_bytes: Option<u64>,
    health: String,
    read_errors: Option<u64>,
    #[serde(skip)]
    observed_at: String,
}

// Observation time is freshness metadata, not part of the persisted drive state.
fn same_drive_state(a: &[NasDriveStat], b: &[NasDriveStat]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| {
        a.role == b.role && a.partlabel == b.partlabel && a.present == b.present
            && a.mounted == b.mounted && a.mountpoint == b.mountpoint && a.model == b.model
            && a.size_bytes == b.size_bytes && a.transport == b.transport
            && a.used_bytes == b.used_bytes && a.free_bytes == b.free_bytes
            && a.health == b.health && a.read_errors == b.read_errors
    })
}

#[derive(Clone)]
struct Snapshot {
    drives: Vec<NasDriveStat>,
    observed_at: String,
    live_at: Option<Instant>,
}
struct State {
    snapshot: Option<Snapshot>,
    generation: u64,
    completed: u64,
    attempts: u64,
    collecting: bool,
    enabled: bool,
}
static STATE: Mutex<State> = Mutex::new(State {
    snapshot: None,
    generation: 0,
    completed: 0,
    attempts: 0,
    collecting: false,
    enabled: false,
});
static WAKE: Condvar = Condvar::new();
static START: Once = Once::new();

pub(super) fn start() {
    START.call_once(|| {
        if !matches!(crate::shared::config::resolved_profile().as_deref(), Ok("homeserver" | "specula")) {
            return;
        }
        STATE.lock().unwrap_or_else(|e| e.into_inner()).enabled = true;
        if std::thread::Builder::new().name("caduceus-nas-drives".into()).spawn(collect_loop).is_err() {
            STATE.lock().unwrap_or_else(|e| e.into_inner()).enabled = false;
            WAKE.notify_all();
        }
    });
}

/// Mutation and stale-read signals preserve the last typed observation.
#[cfg(any(leaf_storage_drive_add, leaf_storage_drive_remove, leaf_storage_nas_attach, leaf_storage_nas_setup, leaf_storage_nas_detach))]
pub(crate) fn request_refresh() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if state.enabled {
        state.generation = state.generation.wrapping_add(1);
        WAKE.notify_all();
    }
}

/// A cold caller waits for the bounded worker pass, never doing I/O itself.
pub(crate) fn current_or_collect() -> Result<Value, String> {
    let mut state = STATE.lock().map_err(|_| UNAVAILABLE.to_string())?;
    if !state.enabled { return Err(UNAVAILABLE.into()); }
    if state.snapshot.is_none() {
        let attempts = state.attempts;
        if !state.collecting {
            state.generation = state.generation.wrapping_add(1);
        }
        WAKE.notify_all();
        let (next, _) = WAKE.wait_timeout_while(state, DEADLINE + Duration::from_secs(5), |s| {
            s.enabled && s.snapshot.is_none() && s.attempts == attempts
        }).map_err(|_| UNAVAILABLE.to_string())?;
        state = next;
    }
    let snapshot = state.snapshot.clone().ok_or_else(|| UNAVAILABLE.to_string())?;
    let stale = snapshot.live_at.is_none_or(|at| at.elapsed() >= MAX_AGE)
        || state.generation != state.completed;
    if stale && !state.collecting && state.generation == state.completed {
        state.generation = state.generation.wrapping_add(1);
        WAKE.notify_all();
    }
    Ok(json!({"schema": "caduceus.staff.receipt.v1", "stop": {"noun":"storage/nas", "verb":"drives"},
        "ok": true, "drives": snapshot.drives, "observedAt": snapshot.observed_at,
        "stale": stale, "firstMissingSignal": "none", "mutationPerformed": false,
        "observed": null, "could_change_to": null, "attempt": null, "final_receipt": null}))
}

fn open() -> Result<&'static Mutex<Connection>, String> {
    let db = super::open_db()?;
    db.lock().map_err(|e| e.to_string())?.execute_batch(
        "CREATE TABLE IF NOT EXISTS nas_drive_stats (
         role TEXT PRIMARY KEY, partlabel TEXT NOT NULL, present INTEGER NOT NULL,
         mounted INTEGER NOT NULL, mountpoint TEXT, model TEXT, size_bytes INTEGER,
         transport TEXT, used_bytes INTEGER, free_bytes INTEGER, health TEXT NOT NULL,
         read_errors INTEGER, observed_at TEXT NOT NULL);"
    ).map_err(|e| e.to_string())?;
    Ok(db)
}

fn hydrate(db: &Mutex<Connection>) -> Result<Option<Snapshot>, String> {
    let connection = db.lock().map_err(|e| e.to_string())?;
    let mut query = connection.prepare("SELECT role,partlabel,present,mounted,mountpoint,model,size_bytes,transport,used_bytes,free_bytes,health,read_errors,observed_at FROM nas_drive_stats WHERE role IN ('main','backup') ORDER BY CASE role WHEN 'main' THEN 0 ELSE 1 END").map_err(|e| e.to_string())?;
    let rows = query.query_map([], |r| Ok((NasDriveStat {
        role: r.get(0)?, partlabel: r.get(1)?, present: r.get(2)?, mounted: r.get(3)?,
        mountpoint: r.get(4)?, model: r.get(5)?, size_bytes: r.get(6)?, transport: r.get(7)?,
        used_bytes: r.get(8)?, free_bytes: r.get(9)?, health: r.get(10)?, read_errors: r.get(11)?, observed_at: r.get(12)?,
    }, r.get::<_, String>(12)?))).map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    if rows.len() != 2 || rows[0].0.role != "main" || rows[1].0.role != "backup" || rows[0].1 != rows[1].1 {
        return Ok(None);
    }
    let observed_at = rows[0].1.clone();
    Ok(Some(Snapshot { drives: rows.into_iter().map(|(drive, _)| drive).collect(), observed_at, live_at: None }))
}

fn collect() -> Result<Vec<NasDriveStat>, String> {
    let answer = crate::gate::snake::crossing_path_with_timeout("storage/nas/drives", &json!({}), DEADLINE)?;
    let receipt = answer.get("receiptPayload").ok_or(UNAVAILABLE)?;
    if answer.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("stale").and_then(Value::as_bool) == Some(true)
        || !crate::routes::leaf_schema::bound(receipt, "storage/nas/drives") {
        return Err(UNAVAILABLE.into());
    }
    let mut drives: Vec<NasDriveStat> = serde_json::from_value(receipt.get("drives").cloned().ok_or(UNAVAILABLE)?).map_err(|e| e.to_string())?;
    drives.sort_by_key(|d| match d.role.as_str() { "main" => 0, "backup" => 1, _ => 2 });
    if drives.len() != 2 || drives[0].role != "main" || drives[1].role != "backup" {
        return Err(UNAVAILABLE.into());
    }
    Ok(drives)
}

fn persist(db: &Mutex<Connection>, drives: &[NasDriveStat]) -> Result<(), String> {
    let mut connection = db.lock().map_err(|e| e.to_string())?;
    let tx = connection.transaction().map_err(|e| e.to_string())?;
    for d in drives {
        tx.execute("INSERT INTO nas_drive_stats(role,partlabel,present,mounted,mountpoint,model,size_bytes,transport,used_bytes,free_bytes,health,read_errors,observed_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) ON CONFLICT(role) DO UPDATE SET partlabel=excluded.partlabel,present=excluded.present,mounted=excluded.mounted,mountpoint=excluded.mountpoint,model=excluded.model,size_bytes=excluded.size_bytes,transport=excluded.transport,used_bytes=excluded.used_bytes,free_bytes=excluded.free_bytes,health=excluded.health,read_errors=excluded.read_errors,observed_at=excluded.observed_at",
            params![d.role,d.partlabel,d.present,d.mounted,d.mountpoint,d.model,d.size_bytes,d.transport,d.used_bytes,d.free_bytes,d.health,d.read_errors,d.observed_at]).map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}

fn collect_loop() {
    let mut database = None;
    let mut hydrated = false;
    let mut last_persisted: Option<Vec<NasDriveStat>> = None;
    loop {
        let generation = {
            let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
            state.collecting = true;
            state.generation
        };
        let result = (|| {
            if database.is_none() { database = Some(open()?); }
            let db = database.ok_or(UNAVAILABLE)?;
            if !hydrated {
                hydrated = true;
                if let Ok(Some(snapshot)) = hydrate(db) {
                    last_persisted = Some(snapshot.drives.clone());
                    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
                    if state.generation == generation && state.snapshot.is_none() { state.snapshot = Some(snapshot); WAKE.notify_all(); }
                }
            }
            let mut drives = collect()?;
            let observed_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            for drive in &mut drives { drive.observed_at.clone_from(&observed_at); }
            if !last_persisted.as_deref().is_some_and(|previous| same_drive_state(previous, &drives)) {
                persist(db, &drives)?;
                last_persisted = Some(drives.clone());
            }
            Ok::<_, String>(Snapshot { drives, observed_at, live_at: Some(Instant::now()) })
        })();
        let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
        state.collecting = false;
        if generation != state.generation { continue; }
        if let Ok(snapshot) = result { state.snapshot = Some(snapshot); }
        else if let Some(snapshot) = state.snapshot.as_mut() { snapshot.live_at = None; }
        state.completed = generation;
        state.attempts = state.attempts.wrapping_add(1);
        WAKE.notify_all();
        let (next, _) = WAKE.wait_timeout_while(state, CADENCE, |s| s.generation == generation)
            .unwrap_or_else(|e| e.into_inner());
        drop(next);
    }
}
