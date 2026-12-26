//! Native per-host appliance telemetry with volatile raw samples and durable rollups.
use crate::shared::config;
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    thread::{self, JoinHandle},
    time::Instant,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(leaf_storage_disk_census)]
#[path = "disk_census.rs"]
pub(crate) mod disk_census;
#[path = "nas_drives.rs"]
pub(crate) mod nas_drives;
#[path = "disk_health.rs"]
pub(crate) mod disk_health;

const RAW_RETENTION_SECONDS: i64 = 3600;
const MINUTE_RETENTION_SECONDS: i64 = 604_800;
const RAW_HISTORY_DEFAULT_LIMIT: usize = 3600;
const MINUTE_HISTORY_DEFAULT_LIMIT: usize = 10_080;
const HISTORY_LIMIT_MAX: usize = 20_000;
const UNAVAILABLE: &str = "collector unavailable";
struct StatsState {
    latest: Option<Arc<str>>,
    latest_admin: Option<Arc<str>>,
    latest_ts: i64,
    model_lanes: Vec<Value>,
    last_model_lane_pulse_unix: AtomicU64,
    model_lane_pulse_requested: AtomicBool,
    error: Option<String>,
}
static STATE: OnceLock<Arc<RwLock<StatsState>>> = OnceLock::new();
static DATABASE: OnceLock<Result<Mutex<Connection>, String>> = OnceLock::new();
static RAW_HISTORY: Mutex<BTreeMap<i64, RawSample>> = Mutex::new(BTreeMap::new());
static COLLECTOR: OnceLock<Mutex<Option<(Arc<AtomicBool>, JoinHandle<Result<(), String>>)>>> =
    OnceLock::new();
static INDICATOR_POKE_MASK: AtomicU64 = AtomicU64::new(0);
// 0 = not yet classified, 1 = gateway, 2 = satellite.
static INTERNET_ROLE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static UPDATE_CHECK_GATE: Mutex<()> = Mutex::new(());
static UPDATE_CHECK_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static UPDATE_CHECK_LAST_ATTEMPT: AtomicU64 = AtomicU64::new(0);
static UPDATE_CHECK_START_PULSE: AtomicBool = AtomicBool::new(false);
static UPDATE_CHECK: OnceLock<Result<Mutex<Option<(i64, Value)>>, String>> = OnceLock::new();
const MODEL_LANE_PULSE_INTERVAL: u64 = 86_400;
const MODEL_LANE_TIMEOUT: Duration = Duration::from_millis(400);

#[path = "stats/indicators.rs"]
pub(crate) mod indicators;
#[path = "stats/hardware.rs"]
mod hardware;

#[derive(Clone, Copy, Debug)]
pub enum IndicatorBlock {
    Power,
    Tailscale,
    Internet,
    Services,
    Vpn,
}

/// Request a block refresh; the stats collector consumes it on its next tick.
pub fn poke(block: IndicatorBlock) -> Result<(), String> {
    let name = match block {
        IndicatorBlock::Power => "power",
        IndicatorBlock::Tailscale => "tailscale",
        IndicatorBlock::Internet => "internet",
        IndicatorBlock::Services => "services",
        IndicatorBlock::Vpn => "vpn",
    };
    let mask = indicators::poke_mask(name)?;
    if STATE.get().is_none() {
        return Err(format!("{UNAVAILABLE}: not started"));
    }
    INDICATOR_POKE_MASK.fetch_or(u64::from(mask), Ordering::Release);
    Ok(())
}

#[derive(Clone, Copy)]
struct PowerWatts {
    cpu_power_watts: Option<f64>,
    gpu_power_watts: Option<f64>,
}

impl PowerWatts {
    fn total(self) -> Option<f64> {
        [self.cpu_power_watts, self.gpu_power_watts]
            .into_iter()
            .flatten()
            .reduce(|cpu, gpu| cpu + gpu)
    }

    fn calibrated(self, cpu_factor: f64, gpu_factor: f64) -> Self {
        Self {
            cpu_power_watts: self.cpu_power_watts.map(|watts| watts * cpu_factor),
            gpu_power_watts: self.gpu_power_watts.map(|watts| watts * gpu_factor),
        }
    }
}

#[derive(Clone)]
struct RawSample {
    collected_at: Instant,
    power: PowerWatts,
    json_len: usize,
    deflated: Arc<[u8]>,
}

impl RawSample {
    fn is_recent(&self, at: Instant) -> bool {
        at.saturating_duration_since(self.collected_at).as_secs() < RAW_RETENTION_SECONDS as u64
    }
}

fn record_raw(ts: i64, data: &str, collected_at: Instant, power: PowerWatts) -> std::io::Result<()> {
    // Compress each point outside the lock. A limited read can decode just the
    // points it returns, and the compact allocation retains no encoder slack.
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data.as_bytes())?;
    let sample = RawSample {
        collected_at,
        power,
        json_len: data.len(),
        deflated: Arc::from(encoder.finish()?),
    };
    let at = Instant::now();
    let cutoff = now().saturating_sub(RAW_RETENTION_SECONDS);
    let mut history = RAW_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    history.retain(|&ts, sample| ts >= cutoff && sample.is_recent(at));
    if ts >= cutoff && sample.is_recent(at) {
        // The newest reading wins when two ticks share a wall-clock second.
        history.insert(ts, sample);
        if history.len() > RAW_HISTORY_DEFAULT_LIMIT {
            // Use collection order even if the wall clock stepped backwards.
            if let Some(oldest) = history
                .iter()
                .min_by_key(|(_, sample)| sample.collected_at)
                .map(|(&ts, _)| ts)
            {
                history.remove(&oldest);
            }
        }
    }
    Ok(())
}

fn power_averages(
    ts: i64,
    at: Instant,
    current: PowerWatts,
    cpu_factor: f64,
    gpu_factor: f64,
) -> [(Option<f64>, Option<f64>); 3] {
    let history = RAW_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    [5_i64, 30, 60].map(|window| {
        let mut raw = 0.0;
        let mut calibrated = 0.0;
        let mut count = 0_u64;
        // Equal timestamps are replaced by the current sample, including null.
        let samples = history.range(ts.saturating_sub(window)..ts)
            .filter_map(|(_, sample)| sample.is_recent(at).then_some(sample.power))
            .chain(std::iter::once(current));
        for sample in samples {
            let scaled = sample.calibrated(cpu_factor, gpu_factor);
            if let (Some(watts), Some(scaled)) = (sample.total(), scaled.total()) {
                raw += watts;
                calibrated += scaled;
                count += 1;
            }
        }
        let mean = |sum| (count != 0).then(|| sum / count as f64);
        (mean(raw), mean(calibrated))
    })
}

fn project_power(value: &mut Value, hardware: Option<&Value>, ts: i64, at: Instant) -> PowerWatts {
    let (calibration, _) = crate::shared::primitives::power_calibration_snapshot();
    let gpu_calibration = crate::shared::primitives::gpu_power_calibration_snapshot(hardware);
    let cpu_power_watts = value.pointer("/power/watts").and_then(Value::as_f64)
        .filter(|watts| watts.is_finite() && *watts >= 0.0);
    let mut gpu_devices = Vec::new();
    let mut gpu_sources = Vec::new();
    let mut gpu_power_watts: Option<f64> = None;
    for row in value.pointer("/gpu/devices").and_then(Value::as_array).into_iter().flatten() {
        let (Some(id), Some(source)) = (row["id"].as_str(), row["powerSource"].as_str()) else {
            continue;
        };
        let watts = row["powerWatts"].as_f64();
        if let Some(watts) = watts {
            gpu_power_watts = Some(gpu_power_watts.map_or(watts, |sum| sum + watts));
            if let Some(path) = row["powerSourcePath"].as_str() {
                gpu_sources.push(json!({"name": format!("gpu.{id}"), "path": path}));
            }
        }
        gpu_devices.push(json!({
            "id": id,
            "source": source,
            "watts": watts,
            "calibratedWatts": watts.map(|watts| watts * gpu_calibration.factor)
        }));
    }
    let raw = PowerWatts { cpu_power_watts, gpu_power_watts };
    let calibrated = raw.calibrated(calibration.factor, gpu_calibration.factor);
    let [(raw5, calibrated5), (raw30, calibrated30), (raw60, calibrated60)] =
        power_averages(ts, at, raw, calibration.factor, gpu_calibration.factor);
    let power = &mut value["power"];
    if let Some(sources) = power["sources"].as_array_mut() {
        sources.extend(gpu_sources);
    }
    power["watts"] = json!(raw.total());
    power["cpuWatts"] = json!(raw.cpu_power_watts);
    power["gpuWatts"] = json!(raw.gpu_power_watts);
    power["calibratedWatts"] = json!(calibrated.total());
    power["calibratedCpuWatts"] = json!(calibrated.cpu_power_watts);
    power["calibratedGpuWatts"] = json!(calibrated.gpu_power_watts);
    power["calibration"] = json!(calibration);
    power["gpuCalibration"] = json!(gpu_calibration);
    power["gpuDevices"] = json!(gpu_devices);
    power["averages"] = json!({"5s": raw5, "30s": raw30, "60s": raw60});
    power["calibratedAverages"] = json!({"5s": calibrated5, "30s": calibrated30, "60s": calibrated60});
    raw
}

fn raw_rows_in_memory() -> usize {
    let at = Instant::now();
    let cutoff = now().saturating_sub(RAW_RETENTION_SECONDS);
    RAW_HISTORY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .range(cutoff..)
        .filter(|(_, sample)| sample.is_recent(at))
        .count()
}

pub(crate) fn db_path() -> PathBuf {
    config::path("var/lib/caduceus/stats.sqlite3")
}
pub(crate) fn open_db() -> Result<&'static Mutex<Connection>, String> {
    match DATABASE.get_or_init(|| open_db_once().map(Mutex::new)) {
        Ok(connection) => Ok(connection),
        Err(error) => Err(error.clone()),
    }
}

pub(crate) fn existing_db() -> Option<&'static Mutex<Connection>> {
    DATABASE.get().and_then(|result| result.as_ref().ok())
}

fn open_db_once() -> Result<Connection, String> {
    open_db_at(&db_path())
}

pub(crate) fn open_db_at(path: &std::path::Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut c = Connection::open(path).map_err(|e| e.to_string())?;
    // Setting the mode takes a write lock even if it is already incremental.
    // Only set it on a fresh store; existing stores can reuse freed pages.
    let configure_vacuum = (|| -> rusqlite::Result<()> {
        let pages: i64 = c.query_row("PRAGMA page_count", [], |row| row.get(0))?;
        if pages == 0 {
            c.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        }
        Ok(())
    })();
    if let Err(error) = configure_vacuum {
        eprintln!("stats vacuum outcome=failed signal={error}");
    }
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA journal_size_limit=8388608;
         CREATE TABLE IF NOT EXISTS minute_samples (id INTEGER PRIMARY KEY, bucket INTEGER NOT NULL, data TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS self_benchmark (id INTEGER PRIMARY KEY, bucket INTEGER NOT NULL, data TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS minute_bucket ON minute_samples(bucket);
         CREATE INDEX IF NOT EXISTS self_benchmark_bucket ON self_benchmark(bucket);
         CREATE TABLE IF NOT EXISTS ruyi (mac TEXT PRIMARY KEY, row TEXT NOT NULL, last_seen INTEGER NOT NULL);",
    ).map_err(|e| e.to_string())?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS ruyi_perspective (mac TEXT PRIMARY KEY, json TEXT NOT NULL, received_at INTEGER NOT NULL);")
        .map_err(|e| e.to_string())?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS harmonia_check (id INTEGER PRIMARY KEY CHECK(id=1), checked_at INTEGER NOT NULL, answer TEXT NOT NULL);")
        .map_err(|e| e.to_string())?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS local_ai_library (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, facts TEXT NOT NULL, answer TEXT NOT NULL, updated_at INTEGER NOT NULL);")
        .map_err(|e| e.to_string())?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS hermes_assistant (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, updated_at INTEGER NOT NULL, model_ok INTEGER NOT NULL, use_local_brain INTEGER, provider TEXT, model TEXT, base_url TEXT, auth_present INTEGER, saved_config_present INTEGER, brain_slot_model TEXT, model_signal TEXT, kanban_ok INTEGER NOT NULL, kanban_position TEXT, dispatch_in_gateway INTEGER, routine_enabled INTEGER, kanban_signal TEXT);")
        .map_err(|e| e.to_string())?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS harmonia_posture (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, updated_at INTEGER NOT NULL, waiting_count_ok INTEGER NOT NULL, waiting_count INTEGER, service_ok INTEGER NOT NULL, service_enabled INTEGER, timer_state TEXT, module_mode_ok INTEGER NOT NULL, schedule_ok INTEGER NOT NULL, schedule_calendar TEXT); CREATE TABLE IF NOT EXISTS harmonia_posture_safe_modules (module_id TEXT PRIMARY KEY);")
        .map_err(|e| e.to_string())?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS power_calibration (
             id INTEGER PRIMARY KEY CHECK(id=1),
             factor REAL NOT NULL,
             updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS gpu_power_calibration (
             id INTEGER PRIMARY KEY CHECK(id=1),
             factor REAL NOT NULL,
             updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS tab_visibility_lkg (
             tab_id TEXT PRIMARY KEY,
             elements_json TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );",
    )
    .map_err(|e| e.to_string())?;
    if let Err(error) = retire_raw_tier(&mut c) {
        // Do not cache a retirement failure as a failed store open. An intact
        // legacy table will be seen again on the next process start.
        eprintln!("stats raw retirement outcome=deferred signal={error}");
    }
    Ok(c)
}

pub(crate) fn tab_visibility_lkg_read(tab_id: &str) -> Result<Option<Vec<String>>, String> {
    // A query must not initialize the store or run its startup migrations.
    let db = existing_db().ok_or("caduceus-stats-store-unavailable")?
        .lock().map_err(|e| e.to_string())?;
    let row: Option<String> = db.query_row(
        "SELECT elements_json FROM tab_visibility_lkg WHERE tab_id = ?1",
        [tab_id], |row| row.get(0),
    ).optional().map_err(|e| e.to_string())?;
    row.map(|value| serde_json::from_str(&value).map_err(|e| e.to_string())).transpose()
}

pub(crate) fn tab_visibility_lkg_set(tab_id: &str, elements: &[String]) -> Result<(), String> {
    let elements_json = serde_json::to_string(elements).map_err(|e| e.to_string())?;
    open_db()?.lock().map_err(|e| e.to_string())?
        .execute(
            "INSERT OR REPLACE INTO tab_visibility_lkg (tab_id, elements_json, updated_at) VALUES (?1, ?2, ?3)",
            params![tab_id, elements_json, now()],
        ).map(|_| ()).map_err(|e| e.to_string())
}

pub(crate) fn tab_visibility_lkg_clear(tab_id: &str) -> Result<bool, String> {
    open_db()?.lock().map_err(|e| e.to_string())?
        .execute("DELETE FROM tab_visibility_lkg WHERE tab_id = ?1", [tab_id])
        .map(|count| count > 0).map_err(|e| e.to_string())
}

pub(crate) fn power_calibration_override_read() -> Result<Option<f64>, String> {
    read_calibration_override("SELECT factor FROM power_calibration WHERE id = 1")
}

pub(crate) fn gpu_power_calibration_override_read() -> Result<Option<f64>, String> {
    read_calibration_override("SELECT factor FROM gpu_power_calibration WHERE id = 1")
}

fn read_calibration_override(sql: &str) -> Result<Option<f64>, String> {
    use rusqlite::types::ValueRef;

    let db = open_db()?.lock().map_err(|e| e.to_string())?;
    let mut query = db
        .prepare_cached(sql)
        .map_err(|e| e.to_string())?;
    query
        .query_row([], |row| {
            Ok(match row.get_ref(0)? {
                ValueRef::Real(factor) => Some(factor),
                ValueRef::Integer(factor) => Some(factor as f64),
                _ => None,
            })
        })
        .optional()
        .map(Option::flatten)
        .map_err(|e| e.to_string())
}

pub(crate) fn power_calibration_override_set(factor: f64) -> Result<(), String> {
    write_calibration_override(
        "INSERT OR REPLACE INTO power_calibration (id, factor, updated_at) VALUES (1, ?1, ?2)",
        params![factor, now()],
    )
}

pub(crate) fn gpu_power_calibration_override_set(factor: f64) -> Result<(), String> {
    write_calibration_override(
        "INSERT OR REPLACE INTO gpu_power_calibration (id, factor, updated_at) VALUES (1, ?1, ?2)",
        params![factor, now()],
    )
}

pub(crate) fn power_calibration_override_reset() -> Result<(), String> {
    write_calibration_override("DELETE FROM power_calibration WHERE id = 1", [])
}

pub(crate) fn gpu_power_calibration_override_reset() -> Result<(), String> {
    write_calibration_override("DELETE FROM gpu_power_calibration WHERE id = 1", [])
}

fn write_calibration_override(sql: &str, params: impl rusqlite::Params) -> Result<(), String> {
    open_db()?
        .lock()
        .map_err(|e| e.to_string())?
        .execute(sql, params)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn legacy_raw_tier_exists(c: &Connection) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table' AND name='raw_samples')",
        [],
        |row| row.get(0),
    )
}

fn retire_raw_tier(c: &mut Connection) -> rusqlite::Result<()> {
    if !legacy_raw_tier_exists(c)? {
        return Ok(());
    }
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // Another opener may have already retired it while we waited to write.
    if legacy_raw_tier_exists(&tx)? {
        // The old clean stop could have saved an incomplete final minute
        // without a marker. Mark just the last legacy minute if it was saved
        // before its bucket ended, or its count proves incomplete coverage.
        // Bound the search to legacy raw timestamps: a deferred drop lets
        // this collector write newer rollups before the retirement is retried.
        // Keep the legacy row's original samples and paired benchmark.
        tx.execute(
            "UPDATE minute_samples SET data=json_set(data,'$.partial',json('true'))
             WHERE id=(SELECT id FROM minute_samples WHERE bucket<=?1
                       AND bucket<=(SELECT MAX(ts) / 60 FROM raw_samples)
                       ORDER BY bucket DESC,id DESC LIMIT 1)
             AND CASE WHEN json_valid(data) THEN
                 json_type(data,'$.partial') IS NULL
                 AND json_type(data,'$.samples')='integer'
                 AND (bucket=?1 OR json_extract(data,'$.samples')<60)
             ELSE 0 END",
            [now() / 60],
        )?;
        // Drop the table and its index without hydrating any raw points.
        // The existing incremental vacuum can reclaim free pages afterward.
        tx.execute_batch("DROP TABLE raw_samples;")?;
    }
    tx.commit()
}

fn update_check_state() -> Result<&'static Mutex<Option<(i64, Value)>>, String> {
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
        Err(error) => return Some(json!({"ok":false,"firstMissingSignal":"caduceus-stats-store-unavailable","error":error})),
    };
    let (code, body) = crate::shared::harmonia::invoke("update_check", &[], false);
    UPDATE_CHECK_LAST_ATTEMPT.store(now().max(0) as u64, Ordering::Release);
    let answer = match serde_json::from_str::<Value>(body.trim()) {
        Ok(answer) => answer,
        _ => return Some(crate::shared::harmonia::invoke_body_to_json("update_check", code, &body)),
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
        return Some(json!({"ok":false,"firstMissingSignal":"caduceus-stats-store-unavailable"}));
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

fn update_notification_seat(verb: &str) -> Option<(String, crate::shared::seat_identity::SeatIdentity)> {
    let hostname = crate::shared::seat_identity::local_hostname();
    let dns = crate::shared::seat_identity::resolve_home_arpa_ipv4(&hostname);
    let bind = config::declared_bind().ok().and_then(|address| match address.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    });
    let seat = crate::shared::seat_identity::current(dns, bind);
    if seat.mac.is_none() {
        record_update_notification_failure(verb, "notification-body-mac-unavailable");
        return None;
    }
    Some((hostname, seat))
}

fn post_update_available(answer: &Value) {
    let Some((hostname, seat)) = update_notification_seat("post") else { return; };
    let mac = seat.mac.as_ref().unwrap();
    let body = answer.pointer("/modules/pending").and_then(Value::as_u64)
        .map(|count| format!("{count} {} behind", if count == 1 { "module" } else { "modules" }))
        .unwrap_or_else(|| "Updates waiting".to_owned());
    let envelope = json!({"repost": true, "notification": {
        "id": format!("update-available:{mac}"), "kind": "update-available",
        "color": "blue", "title": "Update available", "body": body,
        "from": {"body": hostname, "hostname": hostname, "mac": mac, "ipv4": seat.ipv4.map(|ip| ip.to_string())},
        "ttl": "1d", "max_rows": 50,
        "actions": [{"label": "Dismiss", "verb": "dismiss"}],
        "act": {"verb": "update-now", "label": "Update now", "target": {"mac": mac, "hostname": hostname}}
    }});
    #[cfg(leaf_notifications)]
    crate::routes::leaf_notifications::post_update_check(envelope);
    #[cfg(not(leaf_notifications))]
    {
        let _ = envelope;
        record_update_notification_failure("post", "notification-door-unavailable");
    }
}

fn clear_update_available() {
    let Some((_, seat)) = update_notification_seat("clear") else { return; };
    let envelope = json!({"clear": true, "notification": {
        "id": format!("update-available:{}", seat.mac.as_ref().unwrap()), "kind": "update-available"
    }});
    #[cfg(leaf_notifications)]
    crate::routes::leaf_notifications::clear_update_check(envelope);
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

fn canonical_update_check(mut answer: Value) -> Value {
    if let Some(fields) = answer.as_object_mut() {
        if let Some(legacy_signal) = fields.remove("first_missing_signal") {
            fields.entry("firstMissingSignal").or_insert(legacy_signal);
        }
    }
    answer
}

pub(crate) fn run_update_check() -> Value {
    canonical_update_check(perform_update_check(false).unwrap_or(Value::Null))
}

fn pulse_update_check() {
    if !update_check_due() || UPDATE_CHECK_IN_FLIGHT.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() { return; }
    let first = !UPDATE_CHECK_START_PULSE.swap(true, Ordering::AcqRel);
    if let Err(error) = thread::Builder::new().name("caduceus-update-check".into()).spawn(move || {
        let _ = perform_update_check(!first);
        UPDATE_CHECK_IN_FLIGHT.store(false, Ordering::Release);
    }) {
        UPDATE_CHECK_IN_FLIGHT.store(false, Ordering::Release);
        eprintln!("harmonia check spawn outcome=failed signal={error}");
    }
}

fn open_db_read_only() -> Result<Connection, String> {
    open_db()?;
    Connection::open_with_flags(db_path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())
}

pub fn ruyi_upsert(mac: &str, row_json: &str, last_seen: i64) -> Result<(), String> {
    ruyi_put(mac, row_json, last_seen, None)
}

pub fn ruyi_put(
    mac: &str,
    row_json: &str,
    received_at: i64,
    perspective: Option<&str>,
) -> Result<(), String> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = c.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO ruyi(mac,row,last_seen) VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET row=excluded.row,last_seen=excluded.last_seen",
        params![mac, row_json, received_at],
    ).map_err(|e| e.to_string())?;
    match perspective {
        Some(json) => {
            tx.execute(
            "INSERT INTO ruyi_perspective(mac,json,received_at) VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET json=excluded.json,received_at=excluded.received_at",
            params![mac, json, received_at],
        ).map_err(|e| e.to_string())?;
        }
        None => {
            tx.execute("DELETE FROM ruyi_perspective WHERE mac=?1", [mac])
                .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub struct RuyiSnapshot {
    pub rows: Vec<(String, String, i64)>,
    pub perspectives: Vec<(String, String, i64)>,
}

/// Both halves of a GET observe the same SQLite snapshot, even during PUT/DELETE.
pub fn ruyi_snapshot() -> Result<RuyiSnapshot, String> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = c.transaction().map_err(|e| e.to_string())?;
    let read = |sql: &str| -> Result<Vec<(String, String, i64)>, String> {
        let mut statement = tx.prepare(sql).map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?;
        rows.map(|row| row.map_err(|e| e.to_string())).collect()
    };
    let rows = read("SELECT mac,row,last_seen FROM ruyi ORDER BY mac")?;
    let perspectives = read("SELECT mac,json,received_at FROM ruyi_perspective ORDER BY mac")?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(RuyiSnapshot { rows, perspectives })
}

pub fn ruyi_row(mac: &str) -> Result<Option<String>, String> {
    open_db()?
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?
        .query_row("SELECT row FROM ruyi WHERE mac=?1", [mac], |row| row.get(0))
        .optional()
        .map_err(|e| e.to_string())
}

/// Remove only the registered row and its author's perspective, never peer evidence.
pub fn ruyi_delete(mac: &str) -> Result<Option<String>, String> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let row: Option<String> = tx
        .query_row("SELECT row FROM ruyi WHERE mac=?1", [mac], |row| row.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&row).map_err(|e| e.to_string())?;
    let hostname = value
        .get("hostname")
        .and_then(Value::as_str)
        .ok_or("caduceus-ruyi-row-invalid")?
        .to_owned();
    tx.execute("DELETE FROM ruyi WHERE mac=?1", [mac])
        .map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM ruyi_perspective WHERE mac=?1", [mac])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(Some(hostname))
}

fn ruyi_list_result() -> Result<Vec<(String, String, i64)>, String> {
    let c = open_db()?
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let mut statement = c
        .prepare("SELECT mac,row,last_seen FROM ruyi ORDER BY mac")
        .map_err(|e| e.to_string())?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(|e| e.to_string())?;
    rows.map(|row| row.map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()
}

pub fn ruyi_list() -> Result<Vec<(String, String, i64)>, String> {
    ruyi_list_result()
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn number(s: &str) -> Option<f64> {
    s.parse().ok()
}
fn read_text(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuCounters {
    total: u64,
    idle: u64,
    iowait: u64,
}

fn parse_cpu_counters(stat: &str) -> Option<CpuCounters> {
    let line = stat.lines().find(|line| line.starts_with("cpu "))?;
    let fields = line.split_whitespace().skip(1).collect::<Vec<_>>();
    if fields.len() < 8 {
        return None;
    }
    let counters = fields
        .iter()
        .map(|field| field.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    // Linux reports guest and guest_nice inside user and nice already; sum
    // user..steal only to avoid counting either guest counter twice.
    let total = counters[..8]
        .iter()
        .try_fold(0u64, |sum, counter| sum.checked_add(*counter))?;
    Some(CpuCounters {
        total,
        idle: counters[3],
        iowait: counters[4],
    })
}

fn cpu_usage_percent(previous: Option<CpuCounters>, current: Option<CpuCounters>) -> Value {
    let (Some(previous), Some(current)) = (previous, current) else {
        return Value::Null;
    };
    let (Some(total), Some(idle), Some(iowait)) = (
        current.total.checked_sub(previous.total),
        current.idle.checked_sub(previous.idle),
        current.iowait.checked_sub(previous.iowait),
    ) else {
        // A reset or stale counter snapshot is not a meaningful interval.
        return Value::Null;
    };
    if total == 0 {
        return Value::Null;
    }
    // Linux iowait is included in idle. Treating it as idle (not busy) makes
    // the reported value CPU execution pressure, rather than blocked time.
    let idle_delta = idle.saturating_add(iowait);
    let busy = total.saturating_sub(idle_delta.min(total));
    json!((busy as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

fn parse_io_pressure(contents: &str) -> Option<(f64, f64)> {
    let mut some = None;
    let mut full = None;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields.next()?;
        let mut avg10 = None;
        for field in fields {
            if let Some(value) = field.strip_prefix("avg10=") {
                avg10 = value
                    .parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite() && (0.0..=100.0).contains(value));
                break;
            }
        }
        match (kind, avg10) {
            ("some", Some(value)) => some = Some(value),
            ("full", Some(value)) => full = Some(value),
            _ => return None,
        }
    }
    Some((some?, full?))
}

fn io_pressure() -> Value {
    let Some(contents) = read_text("/proc/pressure/io") else {
        return json!({"someAvg10":Value::Null,"fullAvg10":Value::Null});
    };
    match parse_io_pressure(&contents) {
        Some((some, full)) => json!({"someAvg10":some,"fullAvg10":full}),
        None => json!({"someAvg10":Value::Null,"fullAvg10":Value::Null}),
    }
}
fn meminfo() -> Value {
    let mut m = serde_json::Map::new();
    if let Some(t) = read_text("/proc/meminfo") {
        for line in t.lines() {
            let mut p = line.split_whitespace();
            if let (Some(k), Some(v)) = (p.next(), p.next()) {
                if ["MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"].contains(&k) {
                    if let Ok(v) = v.parse::<u64>() {
                        m.insert(k.trim_end_matches(':').to_string(), json!(v * 1024));
                    }
                }
            }
        }
    }
    if let (Some(total), Some(avail)) = (
        m.get("MemTotal").and_then(Value::as_u64),
        m.get("MemAvailable").and_then(Value::as_u64),
    ) {
        m.insert("usedBytes".into(), json!(total.saturating_sub(avail)));
    }
    if let (Some(total), Some(free)) = (
        m.get("SwapTotal").and_then(Value::as_u64),
        m.get("SwapFree").and_then(Value::as_u64),
    ) {
        m.insert("usedBytesSwap".into(), json!(total.saturating_sub(free)));
    }
    Value::Object(m)
}
fn load() -> Value {
    read_text("/proc/loadavg")
        .and_then(|s| {
            s.split_whitespace()
                .take(3)
                .map(number)
                .collect::<Option<Vec<_>>>()
        })
        .map(|v| json!({"one":v[0],"five":v[1],"fifteen":v[2]}))
        .unwrap_or(Value::Null)
}
fn thermal_label(name: &str) -> &'static str {
    let name = name.trim().to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "coretemp" | "k10temp" | "zenpower" | "x86_pkg_temp" | "tcpu" | "tcpu_pci"
    ) {
        "cpu"
    } else if name == "amdgpu" || name.starts_with("nvidia") {
        "gpu"
    } else if name == "nvme" || name.starts_with("nvme") {
        "storage"
    } else {
        "other"
    }
}

#[derive(Clone)]
struct SensorMetadata {
    source: String,
    name: Option<String>,
    sensor_label: Option<String>,
    channel: String,
    label: &'static str,
}

impl SensorMetadata {
    fn fields(&self) -> serde_json::Map<String, Value> {
        let mut fields = serde_json::Map::new();
        fields.insert("source".into(), json!(self.source));
        if let Some(name) = &self.name {
            fields.insert("name".into(), json!(name));
        }
        fields.insert(
            "sensor".into(),
            json!(self.sensor_label.as_deref().unwrap_or(&self.channel)),
        );
        fields.insert("channel".into(), json!(self.channel));
        fields.insert("label".into(), json!(self.label));
        fields
    }
}

fn input_identity(path: &PathBuf) -> String {
    // Canonicalization collapses aliases of the exact same sysfs input file;
    // it does not infer that separate thermal/hwmon attributes are duplicates.
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.clone())
        .to_string_lossy()
        .into_owned()
}

#[derive(Clone)]
struct TemperatureSource {
    path: PathBuf,
    validity_base: Option<PathBuf>,
    metadata: SensorMetadata,
    milli_celsius: bool,
}

#[derive(Clone)]
struct TemperatureReading {
    metadata: SensorMetadata,
    celsius: f64,
    sampled_at: i64,
}

#[derive(Clone)]
struct UnavailableReading {
    metadata: SensorMetadata,
    reason: &'static str,
    sampled_at: i64,
}

fn indexed_input(name: &str, prefix: &str) -> Option<String> {
    let channel = name.strip_suffix("_input")?;
    let number = channel.strip_prefix(prefix)?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| channel.to_owned())
}

fn clean_optional_text(path: &PathBuf) -> Option<String> {
    read_text(&path.to_string_lossy())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn temperature_unit_is_milli_celsius(name: Option<&str>, channel: &str) -> bool {
    let driver = name.unwrap_or_default().trim().to_ascii_lowercase();
    if driver == "vt1211" {
        // The v6.12 driver scales temp2; temp1 needs board gain/offset and
        // temp3-temp7 expose pin voltage/thermistor values, not Celsius.
        channel == "temp2"
    } else if driver == "sis5595" {
        // Its one exported temp1_input is converted to milli-Celsius in the
        // driver; voltage channels are inN_input, not tempN_input.
        channel == "temp1"
    } else {
        true
    }
}

struct ThermalZoneInfo {
    directory: Option<PathBuf>,
    path: PathBuf,
    identity: Option<String>,
    zone_type: Option<String>,
    channel: String,
}

struct ThermalHwmonInfo {
    directory: Option<PathBuf>,
    driver: Option<String>,
    device: Option<PathBuf>,
    channels: BTreeSet<usize>,
    canonical_channels: BTreeSet<usize>,
    input_identities: BTreeSet<String>,
}

fn normalized_thermal_type(name: &str) -> String {
    name.trim().replace('-', "_")
}

fn thermal_hwmon_aliases_covered(
    zones: &[ThermalZoneInfo],
    hwmon: &[ThermalHwmonInfo],
) -> BTreeSet<String> {
    // An unreadable zone/type prevents proving that the same-type group is
    // complete. In that case retain every thermal-zone observation.
    if zones.iter().any(|zone| {
        zone.directory.is_none() || zone.identity.is_none() || zone.zone_type.is_none()
    }) {
        return BTreeSet::new();
    }

    let mut groups = BTreeMap::<String, Vec<&ThermalZoneInfo>>::new();
    for zone in zones {
        let zone_type = zone.zone_type.as_deref().unwrap_or_default();
        groups
            .entry(normalized_thermal_type(zone_type))
            .or_default()
            .push(zone);
    }

    let mut covered = BTreeSet::new();
    for (normalized_type, group) in groups {
        let member_directories = group
            .iter()
            .filter_map(|zone| zone.directory.as_ref())
            .collect::<BTreeSet<_>>();
        let expected_hwmon_name = normalized_type;

        // Linux 6.12 thermal_hwmon groups zones by exact type, gives each
        // zone its own tempN_input callback, increments one contiguous group
        // count, and parents the sole hwmon shim to the first zone. Prove the
        // whole topology before dropping any aliases; never infer tempN->zoneN.
        let shims = hwmon
            .iter()
            .filter(|candidate| {
                candidate.driver.as_deref().map_or(false, |driver| {
                    normalized_thermal_type(driver) == expected_hwmon_name
                })
                    && candidate
                        .device
                        .as_ref()
                        .map_or(false, |device| member_directories.contains(device))
                    && candidate
                        .directory
                        .as_ref()
                        .and_then(|directory| directory.parent())
                        == candidate.device.as_deref()
            })
            .collect::<Vec<_>>();
        if shims.len() != 1 {
            continue;
        }
        let shim = shims[0];
        let count = group.len();
        if shim.channels.len() != count
            || !(1..=count).all(|channel| shim.channels.contains(&channel))
            || shim.canonical_channels.len() != count
            || shim.input_identities.len() != count
        {
            continue;
        }

        // One-to-one coverage is the complete group, not a guessed mapping of
        // channel numbers to zone numbers. Keep the hwmon entries and omit
        // all thermal aliases only after every member has a canonical input.
        covered.extend(group.iter().filter_map(|zone| zone.identity.clone()));
    }
    covered
}

fn discover_thermal_sources() -> Vec<TemperatureSource> {
    let mut by_input = BTreeMap::<String, TemperatureSource>::new();
    let mut hwmon_info = Vec::new();

    // Prefer hwmon metadata if the very same input attribute is also exposed
    // through a thermal-zone alias. Separate attributes remain separate.
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let directory = entry.path();
            let driver = clean_optional_text(&directory.join("name"));
            let label = thermal_label(driver.as_deref().unwrap_or_default());
            let mut channels = BTreeSet::new();
            let mut canonical_channels = BTreeSet::new();
            let mut input_identities = BTreeSet::new();
            if let Ok(files) = fs::read_dir(&directory) {
                for file in files.flatten() {
                    let filename = file.file_name().to_string_lossy().to_string();
                    let Some(channel) = indexed_input(&filename, "temp") else {
                        continue;
                    };
                    let Some(channel_number) = channel
                        .strip_prefix("temp")
                        .and_then(|number| number.parse::<usize>().ok())
                    else {
                        continue;
                    };
                    channels.insert(channel_number);
                    let path = file.path();
                    if let Ok(canonical) = fs::canonicalize(&path) {
                        canonical_channels.insert(channel_number);
                        input_identities.insert(canonical.to_string_lossy().into_owned());
                    }
                    let sensor_label = clean_optional_text(
                        &path.with_file_name(format!("{channel}_label")),
                    );
                    let metadata = SensorMetadata {
                        source: input_identity(&path),
                        name: driver.clone(),
                        sensor_label,
                        channel: channel.clone(),
                        label,
                    };
                    let source = TemperatureSource {
                        path,
                        validity_base: Some(
                            file.path().with_file_name(channel.clone()),
                        ),
                        milli_celsius: temperature_unit_is_milli_celsius(
                            metadata.name.as_deref(),
                            &channel,
                        ),
                        metadata,
                    };
                    by_input
                        .entry(source.metadata.source.clone())
                        .or_insert(source);
                }
            }
            hwmon_info.push(ThermalHwmonInfo {
                directory: fs::canonicalize(&directory).ok(),
                driver,
                device: fs::canonicalize(directory.join("device")).ok(),
                channels,
                canonical_channels,
                input_identities,
            });
        }
    }

    let mut zones = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let zone = entry.file_name().to_string_lossy().to_string();
            if zone
                .strip_prefix("thermal_zone")
                .map_or(true, |number| {
                    number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                continue;
            }
            let path = entry.path().join("temp");
            let zone_type = clean_optional_text(&entry.path().join("type"));
            let identity = fs::canonicalize(&path)
                .ok()
                .map(|path| path.to_string_lossy().into_owned());
            zones.push(ThermalZoneInfo {
                directory: fs::canonicalize(entry.path()).ok(),
                path: path.clone(),
                identity,
                zone_type,
                channel: zone,
            });
        }
    }
    let covered_aliases = thermal_hwmon_aliases_covered(&zones, &hwmon_info);
    for zone in zones {
        let zone_type = zone.zone_type.clone();
        let source = zone.identity.unwrap_or_else(|| input_identity(&zone.path));
        if covered_aliases.contains(&source) {
            continue;
        }
        let metadata = SensorMetadata {
            source: source.clone(),
            name: zone_type.clone(),
            sensor_label: None,
            channel: zone.channel,
            label: thermal_label(zone_type.as_deref().unwrap_or_default()),
        };
        let source = TemperatureSource {
            path: zone.path,
            validity_base: None,
            metadata,
            milli_celsius: true,
        };
        by_input
            .entry(source.metadata.source.clone())
            .or_insert(source);
    }

    by_input.into_values().collect()
}

fn optional_sensor_flag(base: &PathBuf, suffix: &str) -> Result<Option<i64>, &'static str> {
    let base_name = base
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let path = base.with_file_name(format!(
        "{}_{}",
        base_name, suffix
    ));
    match fs::read_to_string(&path) {
        Ok(value) => value
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|value| matches!(value, 0 | 1))
            .map(Some)
            .ok_or("malformed"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(&path) {
                Err(metadata_error)
                    if metadata_error.kind() == std::io::ErrorKind::NotFound =>
                {
                    Ok(None)
                }
                _ => Err("unreadable"),
            }
        }
        Err(_) => Err("unreadable"),
    }
}

fn sensor_status(
    validity_base: Option<&PathBuf>,
) -> Result<(), &'static str> {
    let Some(base) = validity_base else {
        return Ok(());
    };
    let enable = optional_sensor_flag(base, "enable")?;
    let fault = optional_sensor_flag(base, "fault")?;
    if enable == Some(0) {
        return Err("disabled");
    }
    if fault == Some(1) {
        return Err("faulted");
    }
    Ok(())
}

fn read_numeric(path: &PathBuf) -> Result<f64, &'static str> {
    let text = fs::read_to_string(path).map_err(|_| "unreadable")?;
    let value = text.trim().parse::<f64>().map_err(|_| "malformed")?;
    if !value.is_finite() {
        return Err("non-finite");
    }
    Ok(value)
}

fn read_temperature_sources(
    sources: &[TemperatureSource],
    storage: bool,
) -> (Vec<TemperatureReading>, Vec<UnavailableReading>) {
    let mut accepted = Vec::new();
    let mut unavailable = Vec::new();
    for source in sources
        .iter()
        .filter(|source| (source.metadata.label == "storage") == storage)
    {
        let result = (|| {
            sensor_status(source.validity_base.as_ref())?;
            if !source.milli_celsius {
                return Err("unknown-unit");
            }
            let celsius = read_numeric(&source.path)? / 1000.0;
            if !celsius.is_finite() {
                return Err("non-finite");
            }
            if !(-100.0..=250.0).contains(&celsius) {
                return Err("implausible");
            }
            Ok(celsius)
        })();
        let sampled_at = now();
        match result {
            Ok(celsius) => accepted.push(TemperatureReading {
                metadata: source.metadata.clone(),
                celsius,
                sampled_at,
            }),
            Err(reason) => unavailable.push(UnavailableReading {
                metadata: source.metadata.clone(),
                reason,
                sampled_at,
            }),
        }
    }
    (accepted, unavailable)
}

fn temperature_reading_value(reading: &TemperatureReading) -> Value {
    let mut fields = reading.metadata.fields();
    fields.insert("celsius".into(), json!(reading.celsius));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

fn unavailable_reading_value(reading: &UnavailableReading) -> Value {
    let mut fields = reading.metadata.fields();
    fields.insert("reason".into(), json!(reading.reason));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

struct ThermalCache {
    discovered_at: Option<Instant>,
    sources: Vec<TemperatureSource>,
    other_values: Vec<TemperatureReading>,
    storage_values: Vec<TemperatureReading>,
    other_unavailable: Vec<UnavailableReading>,
    storage_unavailable: Vec<UnavailableReading>,
    other_sampled_at: i64,
    storage_sampled_at: i64,
    other_refreshed_at: Option<Instant>,
    storage_refreshed_at: Option<Instant>,
}

impl Default for ThermalCache {
    fn default() -> Self {
        Self {
            discovered_at: None,
            sources: Vec::new(),
            other_values: Vec::new(),
            storage_values: Vec::new(),
            other_unavailable: Vec::new(),
            storage_unavailable: Vec::new(),
            other_sampled_at: 0,
            storage_sampled_at: 0,
            other_refreshed_at: None,
            storage_refreshed_at: None,
        }
    }
}

fn temperatures(
    cache: &mut ThermalCache,
    gpu_cache: Option<&NvidiaGpuCache>,
) -> (Value, i64, i64, Option<f64>, bool) {
    let rediscovered = cache
        .discovered_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(60));
    if rediscovered {
        cache.sources = discover_thermal_sources();
        cache.discovered_at = Some(Instant::now());
        cache.other_refreshed_at = None;
        cache.storage_refreshed_at = None;
    }
    if cache
        .other_refreshed_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(1))
    {
        (cache.other_values, cache.other_unavailable) =
            read_temperature_sources(&cache.sources, false);
        cache.other_sampled_at = now();
        cache.other_refreshed_at = Some(Instant::now());
    }
    if cache
        .storage_refreshed_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(30))
    {
        (cache.storage_values, cache.storage_unavailable) =
            read_temperature_sources(&cache.sources, true);
        cache.storage_sampled_at = now();
        cache.storage_refreshed_at = Some(Instant::now());
    }

    let mut accepted = cache
        .other_values
        .iter()
        .chain(cache.storage_values.iter())
        .cloned()
        .collect::<Vec<_>>();
    let mut unavailable = cache
        .other_unavailable
        .iter()
        .chain(cache.storage_unavailable.iter())
        .cloned()
        .collect::<Vec<_>>();
    if let Some(gpu_cache) = gpu_cache {
        accepted.extend(gpu_cache.temperatures.iter().cloned());
        unavailable.extend(gpu_cache.temperature_unavailable.iter().cloned());
    }
    accepted.sort_by(|left, right| left.metadata.source.cmp(&right.metadata.source));
    unavailable.sort_by(|left, right| left.metadata.source.cmp(&right.metadata.source));

    let gpu_temperature = accepted
        .iter()
        .filter(|reading| reading.metadata.label == "gpu")
        .map(|reading| reading.celsius)
        .reduce(f64::max);
    let gpu_temperature_observed = accepted
        .iter()
        .any(|reading| reading.metadata.label == "gpu")
        || unavailable
            .iter()
            .any(|reading| reading.metadata.label == "gpu");
    let celsius = if accepted.is_empty() {
        Value::Null
    } else {
        json!(accepted.iter().map(|reading| reading.celsius).sum::<f64>()
            / accepted.len() as f64)
    };
    let has_observations = !accepted.is_empty() || !unavailable.is_empty();
    let value = has_observations.then(|| {
        json!({
            "celsius": celsius,
            "sources": accepted.len(),
            "bySource": accepted.iter().map(temperature_reading_value).collect::<Vec<_>>(),
            "unavailableSources": unavailable.iter().map(unavailable_reading_value).collect::<Vec<_>>(),
        })
    }).unwrap_or(Value::Null);
    (
        value,
        cache.other_sampled_at,
        cache.storage_sampled_at,
        gpu_temperature,
        gpu_temperature_observed,
    )
}

#[derive(Clone)]
struct FanSource {
    path: PathBuf,
    validity_base: Option<PathBuf>,
    metadata: SensorMetadata,
}

#[derive(Clone)]
struct FanReading {
    metadata: SensorMetadata,
    value: f64,
    sampled_at: i64,
}

fn fan_reading_value(reading: &FanReading) -> Value {
    let mut fields = reading.metadata.fields();
    if let Some(name) = &reading.metadata.name {
        fields.insert("label".into(), json!(name));
    } else {
        fields.remove("label");
    }
    fields.insert("rpm".into(), json!(reading.value));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

#[derive(Default)]
struct FanCache {
    discovered_at: Option<Instant>,
    paths: Vec<FanSource>,
}

fn discover_fan_sources() -> Vec<FanSource> {
    let mut by_input = BTreeMap::<String, FanSource>::new();
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let driver = clean_optional_text(&entry.path().join("name"));
            // GPU fan observations are device-scoped by the Rev collector.
            if driver.as_deref().map_or(false, |name| name == "amdgpu" || name.starts_with("nvidia")) {
                continue;
            }
            if let Ok(files) = fs::read_dir(entry.path()) {
                for file in files.flatten() {
                    let filename = file.file_name().to_string_lossy().to_string();
                    let Some(channel) = indexed_input(&filename, "fan") else {
                        continue;
                    };
                    let path = file.path();
                    let metadata = SensorMetadata {
                        source: input_identity(&path),
                        name: driver.clone(),
                        sensor_label: clean_optional_text(
                            &path.with_file_name(format!("{channel}_label")),
                        ),
                        channel: channel.clone(),
                        label: "fan",
                    };
                    let source = FanSource {
                        path,
                        validity_base: Some(file.path().with_file_name(channel)),
                        metadata,
                    };
                    by_input
                        .entry(source.metadata.source.clone())
                        .or_insert(source);
                }
            }
        }
    }
    by_input.into_values().collect()
}

fn read_fan_source(source: &FanSource) -> Result<f64, &'static str> {
    sensor_status(source.validity_base.as_ref())?;
    let rpm = read_numeric(&source.path)?;
    if rpm < 0.0 {
        return Err("implausible");
    }
    Ok(rpm)
}

fn fans(cache: &mut FanCache) -> (Vec<Value>, Vec<Value>) {
    if cache
        .discovered_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
    {
        cache.paths = discover_fan_sources();
        cache.discovered_at = Some(Instant::now());
    }
    let mut accepted = Vec::new();
    let mut unavailable = Vec::new();
    for source in &cache.paths {
        let result = read_fan_source(source);
        let sampled_at = now();
        match result {
            Ok(value) => accepted.push(fan_reading_value(&FanReading {
                metadata: source.metadata.clone(),
                value,
                sampled_at,
            })),
            Err(reason) => unavailable.push(unavailable_reading_value(&UnavailableReading {
                metadata: source.metadata.clone(),
                reason,
                sampled_at,
            })),
        }
    }
    (accepted, unavailable)
}
#[derive(Default)]
struct InterfaceCache {
    discovered_at: Option<Instant>,
    paths: Vec<(String, PathBuf)>,
}

fn excluded_interface(name: &str) -> bool {
    name == "lo"
        || name == "docker0"
        || name.starts_with("br-")
        || name.starts_with("virbr")
        || name.starts_with("vnet")
        || name.starts_with("zt")
}

fn network(cache: &mut InterfaceCache) -> Value {
    if cache
        .discovered_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
    {
        cache.paths = fs::read_dir("/sys/class/net")
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                (!excluded_interface(&name)).then(|| {
                    (name, entry.path().join("operstate"))
                })
            })
            .collect();
        cache.paths.sort_by(|a, b| a.0.cmp(&b.0));
        cache.discovered_at = Some(Instant::now());
    }
    let mut list = Vec::new();
    let counters = read_text("/proc/net/dev").unwrap_or_default();
    let counters = counters
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let fields = rest.split_whitespace().collect::<Vec<_>>();
            (fields.len() >= 9).then(|| {
                (
                    name.trim().to_owned(),
                    (
                        fields[0].parse::<u64>().unwrap_or(0),
                        fields[8].parse::<u64>().unwrap_or(0),
                    ),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    for (name, operstate) in &cache.paths {
        if let Some((rx, tx)) = counters.get(name) {
            let state = fs::read_to_string(operstate).ok().map(|value| value.trim().to_owned());
            let interface_dir = operstate.parent();
            let flags = interface_dir
                .and_then(|directory| fs::read_to_string(directory.join("flags")).ok())
                .and_then(|value| {
                    u32::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
                });
            let is_up = flags.map(|flags| flags & 0x1 != 0);
            let lower_up = interface_dir
                .and_then(|directory| fs::read_to_string(directory.join("carrier")).ok())
                .and_then(|value| match value.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });
            list.push(json!({"name":name,"rxBytes":rx,"txBytes":tx,"operstate":state,"isUp":is_up,"lowerUp":lower_up}));
        }
    }
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!(list)
}
fn tcp() -> Value {
    let mut counts = serde_json::Map::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Some(t) = read_text(file) {
            for line in t.lines().skip(1) {
                if let Some(state) = line.split_whitespace().nth(3) {
                    let k = match state {
                        "01" => "established",
                        "0A" => "listen",
                        "02" => "synSent",
                        "03" => "synRecv",
                        "04" => "finWait1",
                        "05" => "finWait2",
                        "06" => "timeWait",
                        "07" => "close",
                        "08" => "closeWait",
                        "09" => "lastAck",
                        "0B" => "closing",
                        _ => "other",
                    };
                    *counts.entry(k).or_insert(json!(0)) =
                        json!(counts.get(k).and_then(Value::as_u64).unwrap_or(0) + 1);
                }
            }
        }
    }
    Value::Object(counts)
}
fn disk_io(usage: &Value) -> Value {
    let mut wanted = BTreeSet::new();
    if let Some(rows) = usage.as_array() {
        for row in rows {
            if let (Some(fs), Some(mount)) = (row["filesystem"].as_str(), row["path"].as_str()) {
                wanted.insert((
                    fs.rsplit('/').next().unwrap_or(fs).to_string(),
                    mount.to_string(),
                ));
            }
        }
    }
    let mut stats = std::collections::BTreeMap::new();
    if let Some(t) = read_text("/proc/diskstats") {
        for l in t.lines() {
            let p: Vec<_> = l.split_whitespace().collect();
            if p.len() > 9 {
                stats.insert(
                    p[2].to_string(),
                    (
                        p[5].parse::<u64>().unwrap_or(0) * 512,
                        p[9].parse::<u64>().unwrap_or(0) * 512,
                    ),
                );
            }
        }
    }
    let mut out = Vec::new();
    for (device, mount) in wanted {
        if let Some((r, w)) = stats.get(&device) {
            out.push(json!({"device":device,"mount":mount,"readBytes":r,"writeBytes":w}));
        }
    }
    json!(out)
}
struct GpuSysfsDevice {
    metrics: Vec<(String, PathBuf)>,
    fan_percent_sources: Vec<(SensorMetadata, PathBuf, PathBuf)>,
}

struct GpuSysfsSample {
    metrics: serde_json::Map<String, Value>,
    fans_unavailable: Vec<Value>,
}

#[derive(Default)]
struct GpuSysfsCache {
    discovered_at: Option<Instant>,
    devices: Vec<GpuSysfsDevice>,
    nvidia_present: bool,
}

impl GpuSysfsCache {
    fn refresh_discovery_if_due(&mut self) {
        if !self
            .discovered_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
        {
            return;
        }
        let proc_nvidia = fs::read_dir("/proc/driver/nvidia/gpus")
            .ok()
            .and_then(|mut entries| entries.next())
            .is_some();
        let mut devices = Vec::new();
        let mut nvidia_present = proc_nvidia;
        if let Ok(entries) = fs::read_dir("/sys/class/drm") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.strip_prefix("card").map_or(false, |number| {
                    !number.is_empty() && number.chars().all(|c| c.is_ascii_digit())
                }) {
                    continue;
                }
                let device = entry.path().join("device");
                let Some(vendor) = read_text(&device.join("vendor").to_string_lossy()) else {
                    continue;
                };
                nvidia_present |= vendor.trim().eq_ignore_ascii_case("0x10de");
                let metrics = [
                    ("gpu_busy_percent", "utilizationPercent"),
                    ("mem_info_vram_used", "memoryUsedBytes"),
                    ("mem_info_vram_total", "memoryTotalBytes"),
                ]
                .into_iter()
                .map(|(file, key)| (key.to_owned(), device.join(file)))
                .collect();
                let mut fan_percent_sources = Vec::new();
                if let Ok(hwmon) = fs::read_dir(device.join("hwmon")) {
                    for hwmon_entry in hwmon.flatten() {
                        let hwmon_name = clean_optional_text(&hwmon_entry.path().join("name"));
                        if let Ok(files) = fs::read_dir(hwmon_entry.path()) {
                            for file in files.flatten() {
                                let filename = file.file_name().to_string_lossy().to_string();
                                if let Some(channel) = filename.strip_suffix("_max") {
                                    if channel.strip_prefix("pwm").map_or(false, |number| {
                                        !number.is_empty()
                                            && number.bytes().all(|byte| byte.is_ascii_digit())
                                    }) {
                                        let pwm = file.path().with_file_name(channel);
                                        let metadata = SensorMetadata {
                                            source: input_identity(&pwm),
                                            name: hwmon_name.clone(),
                                            sensor_label: clean_optional_text(
                                                &pwm.with_file_name(format!("{channel}_label")),
                                            ),
                                            channel: channel.to_owned(),
                                            label: "fan",
                                        };
                                        fan_percent_sources.push((metadata, pwm, file.path()));
                                    }
                                }
                            }
                        }
                    }
                }
                devices.push(GpuSysfsDevice {
                    metrics,
                    fan_percent_sources,
                });
            }
        }
        self.devices = devices;
        self.nvidia_present = nvidia_present;
        self.discovered_at = Some(Instant::now());
    }

    fn sample(&mut self) -> GpuSysfsSample {
        self.refresh_discovery_if_due();
        let mut sample = GpuSysfsSample {
            metrics: serde_json::Map::new(),
            fans_unavailable: Vec::new(),
        };
        for device in &self.devices {
            for (key, path) in &device.metrics {
                if let Some(value) = fs::read_to_string(path)
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok())
                {
                    sample.metrics.insert(key.clone(), json!(value));
                }
            }
            for (metadata, pwm, maximum) in &device.fan_percent_sources {
                // pwmN_enable describes PWM control mode, not sensor validity;
                // fanN_enable is the separate hwmon sensor-enable ABI.
                let result = (|| {
                    let max = read_numeric(maximum)?;
                    if max <= 0.0 {
                        return Err("implausible");
                    }
                    let value = read_numeric(pwm)?;
                    if value < 0.0 {
                        return Err("implausible");
                    }
                    let percent = value * 100.0 / max;
                    if !percent.is_finite() {
                        return Err("non-finite");
                    }
                    if percent > 100.0 {
                        return Err("implausible");
                    }
                    Ok(percent)
                })();
                let sampled_at = now();
                match result {
                    Ok(percent) => {
                        sample.metrics.insert("fanPercent".into(), json!(percent));
                    }
                    Err(reason) => sample.fans_unavailable.push(unavailable_reading_value(
                        &UnavailableReading {
                            metadata: metadata.clone(),
                            reason,
                            sampled_at,
                        },
                    )),
                }
            }
        }
        sample
    }
}

#[derive(Clone, Default)]
struct NvidiaGpuCache {
    metrics: serde_json::Map<String, Value>,
    temperatures: Vec<TemperatureReading>,
    temperature_unavailable: Vec<UnavailableReading>,
    fans_unavailable: Vec<Value>,
    temperature_seen: bool,
    sampled_at: i64,
}

fn refresh_nvidia_gpu_cache() -> Option<(bool, String)> {
    let mut c = Command::new("nvidia-smi");
    c.args([
        "--query-gpu=uuid,utilization.gpu,temperature.gpu,fan.speed,memory.used,memory.total",
        "--format=csv,noheader,nounits",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut child = c.spawn().ok()?;
    let start = Instant::now();
    let status = match crate::shared::child_wait::until(&mut child, start + Duration::from_millis(900)).ok()? {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let mut output = Vec::new();
    std::io::Read::read_to_end(&mut child.stdout.take()?, &mut output).ok()?;
    Some((status.success(), String::from_utf8(output).ok()?))
}
fn nvidia_gpu_output(output: &str) -> NvidiaGpuCache {
    let mut cache = NvidiaGpuCache {
        sampled_at: now(),
        ..NvidiaGpuCache::default()
    };
    let sampled_at = cache.sampled_at;
    for (row_index, line) in output.lines().filter(|line| !line.trim().is_empty()).enumerate() {
        let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        let uuid = fields.first().copied().filter(|value| {
            !value.is_empty() && !value.trim_matches(['[', ']']).eq_ignore_ascii_case("N/A")
        });
        let source_for = |channel: &str| {
            let identity = uuid.map_or_else(
                || format!("row/{row_index}"),
                |uuid| format!("{uuid}"),
            );
            format!("nvidia-smi://{identity}/{channel}")
        };
        let metadata = |channel: &str, label: &'static str| SensorMetadata {
            source: source_for(channel),
            name: Some("nvidia-smi".to_owned()),
            sensor_label: None,
            channel: channel.to_owned(),
            label,
        };

        cache.temperature_seen = true;
        let temp_metadata = metadata("temperature.gpu", "gpu");
        let temp_result = fields
            .get(2)
            .ok_or("malformed")
            .and_then(|value| value.parse::<f64>().map_err(|_| "malformed"))
            .and_then(|value| {
                if !value.is_finite() {
                    Err("non-finite")
                } else if !(-100.0..=250.0).contains(&value) {
                    Err("implausible")
                } else {
                    Ok(value)
                }
            });
        match temp_result {
            Ok(celsius) => cache.temperatures.push(TemperatureReading {
                metadata: temp_metadata,
                celsius,
                sampled_at,
            }),
            Err(reason) => cache.temperature_unavailable.push(UnavailableReading {
                metadata: temp_metadata,
                reason,
                sampled_at,
            }),
        }

        let fan_metadata = metadata("fan.speed", "fan");
        let fan_result = fields
            .get(3)
            .ok_or("malformed")
            .and_then(|value| value.parse::<f64>().map_err(|_| "malformed"))
            .and_then(|value| {
                if !value.is_finite() {
                    Err("non-finite")
                } else if !(0.0..=100.0).contains(&value) {
                    Err("implausible")
                } else {
                    Ok(value)
                }
            });
        match fan_result {
            Ok(_) => {}
            Err(reason) => cache.fans_unavailable.push(unavailable_reading_value(
                &UnavailableReading {
                    metadata: fan_metadata,
                    reason,
                    sampled_at,
                },
            )),
        }

        // Preserve the pre-existing first-row metric projection, but each
        // field is independent so N/A fan/temperature data cannot erase GPU
        // utilization or memory.
        if row_index == 0 {
            if let Some(value) = fields
                .get(1)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|value| value.is_finite())
            {
                cache.metrics.insert("utilizationPercent".into(), json!(value));
            }
            if let Some(value) = fields
                .get(3)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|value| value.is_finite() && (0.0..=100.0).contains(value))
            {
                cache.metrics.insert("fanPercent".into(), json!(value));
            }
            let mib = |index: usize| {
                fields
                    .get(index)?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)?
                    .checked_mul(1024)
            };
            if let Some(used) = mib(4) {
                cache.metrics.insert("memoryUsedBytes".into(), json!(used));
            }
            if let Some(total) = mib(5) {
                cache.metrics.insert("memoryTotalBytes".into(), json!(total));
            }
            if let Some(watts) = fields.get(6)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|watts| watts.is_finite() && *watts >= 0.0)
            {
                cache.metrics.insert("powerWatts".into(), json!(watts));
                cache.metrics.insert("powerSourcePath".into(), json!(source_for("power.draw")));
            }
        }
    }
    cache
}

fn gpu(
    cached: Option<&NvidiaGpuCache>,
    sysfs: &mut GpuSysfsCache,
    temperature: Option<f64>,
    temperature_observed: bool,
) -> (Value, Vec<Value>) {
    let temperature_observed = temperature_observed
        || cached.map_or(false, |cache| cache.temperature_seen);
    let mut out = cached
        .map(|cache| cache.metrics.clone())
        .unwrap_or_default();
    let sysfs_sample = sysfs.sample();
    for (key, value) in sysfs_sample.metrics {
        out.insert(key, value);
    }
    if let Some(temperature) = temperature {
        out.insert("temperatureCelsius".into(), json!(temperature));
    } else if temperature_observed {
        out.insert("temperatureCelsius".into(), Value::Null);
    }
    let mut fans_unavailable = cached.map_or_else(Vec::new, |cache| cache.fans_unavailable.clone());
    fans_unavailable.extend(sysfs_sample.fans_unavailable);
    let value = if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    };
    (value, fans_unavailable)
}
fn statvfs_bytes(path: &str) -> Option<(u64, u64, u64)> {
    let path = CString::new(path).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    let block = st.f_frsize.max(1) as u64;
    Some((
        (st.f_blocks as u64).checked_mul(block)?,
        (st.f_blocks as u64)
            .saturating_sub(st.f_bfree as u64)
            .checked_mul(block)?,
        (st.f_bavail as u64).checked_mul(block)?,
    ))
}
fn unescape_mountinfo(s: &str) -> String {
    let mut o = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if i + 4 <= b.len()
            && b[i] == b'\\'
            && b[i + 1..i + 4].iter().all(|x| (b'0'..=b'7').contains(x))
        {
            o.push((b[i + 1..i + 4].iter().fold(0, |n, x| n * 8 + x - b'0')) as char);
            i += 4
        } else {
            o.push(b[i] as char);
            i += 1
        }
    }
    o
}
fn mount_owner_from(mountinfo: &str, path: &str) -> Option<(String, String)> {
    let mut best = None;
    for line in mountinfo.lines() {
        let Some((l, r)) = line.split_once(" - ") else {
            continue;
        };
        let f: Vec<_> = l.split_whitespace().collect();
        let Some(mf) = f.get(4) else { continue };
        let m = unescape_mountinfo(mf);
        if (path == m || path.starts_with(&(m.trim_end_matches('/').to_owned() + "/")))
            && best
                .as_ref()
                .map_or(true, |b: &(String, String, usize)| m.len() > b.2)
        {
            let Some(sf) = r.split_whitespace().nth(1) else {
                continue;
            };
            let mount_len = m.len();
            best = Some((unescape_mountinfo(sf), m, mount_len));
        }
    }
    best.map(|(s, m, _)| (s, m))
}
#[derive(Default)]
struct MountCache {
    refreshed_at: Option<Instant>,
    contents: String,
}

impl MountCache {
    fn refresh_if_due(&mut self) -> &str {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
        {
            self.contents = read_text("/proc/self/mountinfo").unwrap_or_default();
            self.refreshed_at = Some(Instant::now());
        }
        &self.contents
    }
}

fn disk_usage(mountinfo: &str) -> Value {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for path in ["/", "/home", "/vault", "/mnt/nas"] {
        let Some((total, used, available)) = statvfs_bytes(path) else {
            continue;
        };
        let (fsname, mount) =
            mount_owner_from(mountinfo, path).unwrap_or_else(|| ("unknown".into(), path.into()));
        if !seen.insert(mount.clone()) {
            continue;
        }
        let d = used.saturating_add(available);
        let pct = if d == 0 {
            0
        } else {
            used.saturating_mul(100).saturating_add(d - 1) / d
        };
        out.push(json!({"filesystem":fsname,"path":mount,"totalBytes":total,"usedBytes":used,"availableBytes":available,"usePercent":format!("{pct}%")}));
    }
    json!(out)
}
const PROC_STAT_BUFFER_SIZE: usize = 4096;

fn processes(
    previous: &BTreeMap<u32, u64>,
    elapsed: Option<Duration>,
    stat_buffer: &mut Vec<u8>,
    statm_buffer: &mut String,
) -> (Value, BTreeMap<u32, u64>) {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
    let mut next = BTreeMap::new();
    let mut candidates = Vec::new();
    if let Ok(es) = fs::read_dir("/proc") {
        for e in es.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            stat_buffer.resize(PROC_STAT_BUFFER_SIZE, 0);
            let Ok(mut stat_file) = File::open(e.path().join("stat")) else {
                continue;
            };
            let Ok(bytes_read) = stat_file.read(stat_buffer.as_mut_slice()) else {
                continue;
            };
            if bytes_read == 0 {
                continue;
            }
            stat_buffer.truncate(bytes_read);
            let stat = String::from_utf8_lossy(&stat_buffer[..]);
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let Some(open) = stat.find('(').filter(|open| *open < close) else {
                continue;
            };
            let f: Vec<_> = stat[close + 2..].split_whitespace().collect();
            if f.len() <= 19 {
                continue;
            }
            let Ok(u) = f[11].parse::<u64>() else {
                continue;
            };
            let Ok(st) = f[12].parse::<u64>() else {
                continue;
            };
            let ticks = u + st;
            next.insert(pid, ticks);
            let command = stat[open + 1..close].to_string();
            let cpu = match (previous.get(&pid), elapsed) {
                (Some(old), Some(dt)) if dt.as_secs_f64() > 0.0 => {
                    ticks.saturating_sub(*old) as f64 / hz / dt.as_secs_f64() * 100.0
                }
                _ => 0.0,
            };
            let rss_pages = f
                .get(21)
                .and_then(|field| field.parse::<i64>().ok())
                .unwrap_or(0);
            if !["ps", "sh", "bash", "sudo", "python3"].contains(&command.as_str())
                && (cpu > 0.0 || rss_pages > 0)
            {
                candidates.push((pid, command, cpu, ticks, e.path()));
            }
        }
    }
    candidates.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    let rows = candidates
        .into_iter()
        .take(10)
        .map(|(_, command, cpu, _, path)| {
            statm_buffer.clear();
            let rss = File::open(path.join("statm"))
                .and_then(|mut file| file.read_to_string(statm_buffer))
                .ok()
                .and_then(|_| statm_buffer.split_whitespace().nth(1)?.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(page);
            json!({"command":command,"cpuPercent":cpu,"rssBytes":rss,"processCount":1})
        })
        .collect::<Vec<_>>();
    (json!(rows), next)
}

fn loopback_listener_ports() -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for (path, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Some(contents) = read_text(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            let Some((address, port)) = fields[1].split_once(':') else {
                continue;
            };
            let loopback = if ipv6 {
                if address.len() != 32 {
                    false
                } else {
                    let mut bytes = [0u8; 16];
                    let parsed = (0..16).all(|i| {
                        u8::from_str_radix(&address[i * 2..i * 2 + 2], 16)
                            .map(|v| bytes[i] = v)
                            .is_ok()
                    });
                    for chunk in bytes.chunks_exact_mut(4) {
                        chunk.reverse();
                    }
                    parsed
                        && (bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                            || (0..10).all(|i| bytes[i] == 0)
                                && bytes[10..12] == [255, 255]
                                && bytes[12..] == [127, 0, 0, 1])
                }
            } else if address.len() == 8 {
                u32::from_str_radix(address, 16)
                    .ok()
                    .map(|v| v.to_le_bytes() == [127, 0, 0, 1])
                    .unwrap_or(false)
            } else {
                false
            };
            if loopback {
                if let Ok(port) = u16::from_str_radix(port, 16) {
                    ports.insert(port);
                }
            }
        }
    }
    ports
}

fn http_json(port: u16, path: &str) -> Option<Value> {
    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        MODEL_LANE_TIMEOUT,
    )
    .ok()?;
    stream.set_read_timeout(Some(MODEL_LANE_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(MODEL_LANE_TIMEOUT)).ok()?;
    use std::io::{Read, Write};
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).ok()?;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&bytes[..split]).ok()?;
    if !headers.lines().next()?.contains(" 200 ") {
        return None;
    }
    serde_json::from_slice(&bytes[split + 4..]).ok()
}

fn model_lane(port: u16) -> Option<Value> {
    let props = http_json(port, "/props");
    if let Some(props) = props.as_ref() {
        let total_slots = props.get("total_slots").and_then(Value::as_i64);
        let alias = props
            .get("model_alias")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let (Some(alias), Some(total_slots)) = (alias, total_slots) {
            let n_ctx_per_slot = props
                .pointer("/default_generation_settings/n_ctx")
                .and_then(Value::as_i64);
            let busy_slots = if props.get("endpoint_slots").and_then(Value::as_bool) == Some(true) {
                http_json(port, "/slots").and_then(|slots| {
                    slots.as_array().map(|items| {
                        items
                            .iter()
                            .filter(|item| {
                                item.get("is_processing").and_then(Value::as_bool) == Some(true)
                            })
                            .count() as i64
                    })
                })
            } else {
                None
            };
            return Some(
                json!({"alias":alias,"total_slots":total_slots,"n_ctx_per_slot":n_ctx_per_slot,"busy_slots":busy_slots}),
            );
        }
    }
    let models = http_json(port, "/v1/models")?;
    let first = models.get("data")?.as_array()?.first()?;
    let n_ctx = first.pointer("/meta/n_ctx").and_then(Value::as_i64)?;
    let alias = first
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            first
                .pointer("/meta/model_alias")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })?;
    Some(
        json!({"alias":alias,"total_slots":Value::Null,"n_ctx_per_slot":n_ctx,"busy_slots":Value::Null}),
    )
}

fn scan_model_lanes() -> Vec<Value> {
    loopback_listener_ports()
        .into_iter()
        .filter_map(model_lane)
        .collect()
}

fn proc_status_value(status: &str, key: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name != key {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

fn proc_stat_fields(stat: &str) -> Option<(u64, u64, u64)> {
    let close = stat.rfind(')')?;
    let fields: Vec<_> = stat[close + 2..].split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    Some((
        fields[11].parse().ok()?,
        fields[12].parse().ok()?,
        fields[19].parse().ok()?,
    ))
}

fn proc_maps_metrics(maps: &str) -> (u64, u64) {
    const LARGE_ANON: u64 = 64 * 1024 * 1024;
    let mut large_anonymous = 0u64;
    let mut arenas = 0u64;
    for line in maps.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(range) = fields.first() else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        let size = end.saturating_sub(start);
        if fields.get(1) == Some(&"rw-p") && fields.len() == 5 && size >= LARGE_ANON {
            large_anonymous = large_anonymous.saturating_add(1);
        }
        if fields.last() == Some(&"[heap]") {
            arenas = arenas.saturating_add(1);
        }
    }
    (large_anonymous, arenas.min(1024))
}

fn proc_uptime_seconds() -> Option<f64> {
    read_text("/proc/uptime")
        .and_then(|value| value.split_whitespace().next()?.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
}

fn file_bytes(path: &PathBuf) -> u64 {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

fn db_file_bytes() -> (u64, u64) {
    let path = db_path();
    (
        file_bytes(&path),
        file_bytes(&PathBuf::from(format!("{}-wal", path.display()))),
    )
}

#[derive(Default)]
struct SelfMetricsCache {
    refreshed_at: Option<Instant>,
    fd_count: u64,
    anon_mappings_over_64_mib: u64,
    fd_sampled_at: i64,
    maps_sampled_at: i64,
}

impl SelfMetricsCache {
    fn refresh_if_due(&mut self) {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
        {
            self.fd_count = fs::read_dir("/proc/self/fd")
                .map(|entries| entries.flatten().count() as u64)
                .unwrap_or(0)
                .min(65_536);
            let maps = read_text("/proc/self/maps").unwrap_or_default();
            self.anon_mappings_over_64_mib = proc_maps_metrics(&maps).0;
            let sampled_at = now();
            self.fd_sampled_at = sampled_at;
            self.maps_sampled_at = sampled_at;
            self.refreshed_at = Some(Instant::now());
        }
    }
}

fn self_sample(
    doors: Value,
    tick_millis: u64,
    persist_millis: u64,
    previous_ticks: Option<u64>,
    elapsed: Option<Duration>,
    cache: &mut SelfMetricsCache,
) -> (Value, Option<u64>, u64, i64, i64) {
    cache.refresh_if_due();
    let status = read_text("/proc/self/status").unwrap_or_default();
    let stat = read_text("/proc/self/stat").and_then(|value| proc_stat_fields(&value));
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let (user_ticks, system_ticks, start_ticks) = stat.unwrap_or((0, 0, 0));
    let total_ticks = user_ticks.saturating_add(system_ticks);
    let cpu_percent = match (previous_ticks, elapsed) {
        (Some(previous), Some(elapsed)) if elapsed.as_secs_f64() > 0.0 => {
            (total_ticks.saturating_sub(previous) as f64 / hz / elapsed.as_secs_f64() * 100.0)
                .clamp(0.0, 100_000.0)
        }
        _ => 0.0,
    };
    let uptime_seconds = proc_uptime_seconds()
        .map(|uptime| (uptime - start_ticks as f64 / hz).max(0.0))
        .unwrap_or(0.0);
    let rss = proc_status_value(&status, "VmRSS")
        .unwrap_or(0)
        .saturating_mul(1024);
    let hwm = proc_status_value(&status, "VmHWM")
        .unwrap_or(0)
        .saturating_mul(1024);
    let swap = proc_status_value(&status, "VmSwap")
        .unwrap_or(0)
        .saturating_mul(1024);
    let data = proc_status_value(&status, "VmData")
        .unwrap_or(0)
        .saturating_mul(1024);
    let threads = proc_status_value(&status, "Threads")
        .unwrap_or(0)
        .min(65_536);
    let (db_bytes, wal_bytes) = db_file_bytes();
    (
        json!({
            "pid": std::process::id(),
            "uptimeSeconds": uptime_seconds,
            "rssBytes": rss,
            "hwmBytes": hwm,
            "swapBytes": swap,
            "dataBytes": data,
            "threads": threads,
            "fdCount": cache.fd_count,
            "cpuPercent": cpu_percent,
            "tickMillis": tick_millis,
            "persistMillis": persist_millis,
            "dbBytes": db_bytes,
            "walBytes": wal_bytes,
            "anonMappingsOver64MiB": cache.anon_mappings_over_64_mib,
            "doors": doors,
        }),
        Some(total_ticks),
        rss,
        cache.maps_sampled_at,
        cache.fd_sampled_at,
    )
}

#[derive(Default)]
struct ProcessCache {
    sampled_at: Option<Instant>,
    sampled_ts: i64,
    value: Value,
    ticks: BTreeMap<u32, u64>,
    stat_buffer: Vec<u8>,
    statm_buffer: String,
}

impl ProcessCache {
    fn refresh_if_due(&mut self) {
        let instant = Instant::now();
        if self
            .sampled_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(5))
        {
            let elapsed = self.sampled_at.map(|at| instant.saturating_duration_since(at));
            let (value, ticks) = processes(
                &self.ticks,
                elapsed,
                &mut self.stat_buffer,
                &mut self.statm_buffer,
            );
            self.value = value;
            self.ticks = ticks;
            self.sampled_at = Some(Instant::now());
            self.sampled_ts = now();
        }
    }
}

#[derive(Default)]
struct TcpCache {
    refreshed_at: Option<Instant>,
    sampled_ts: i64,
    value: Value,
}

impl TcpCache {
    fn refresh_if_due(&mut self) {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(10))
        {
            self.value = tcp();
            self.sampled_ts = now();
            self.refreshed_at = Some(Instant::now());
        }
    }
}

fn snapshot_with_state(
    previous: Option<&Value>,
    hardware: Option<&Value>,
    hardware_cache: &mut hardware::HardwareCache,
    process_cache: &mut ProcessCache,
    tcp_cache: &mut TcpCache,
    fan_cache: &mut FanCache,
    interface_cache: &mut InterfaceCache,
    mount_cache: &mut MountCache,
    self_cache: &mut SelfMetricsCache,
    doors: Value,
    tick_millis: u64,
    persist_millis: u64,
    previous_self_ticks: Option<u64>,
    elapsed: Option<Duration>,
    previous_cpu: Option<CpuCounters>,
) -> (Value, Option<u64>, u64, Option<CpuCounters>) {
    process_cache.refresh_if_due();
    tcp_cache.refresh_if_due();
    let ts = now();
    let cpu_counters = read_text("/proc/stat").and_then(|stat| parse_cpu_counters(&stat));
    let cpu_usage = cpu_usage_percent(previous_cpu, cpu_counters);
    let net = network(interface_cache);
    let mountinfo = mount_cache.refresh_if_due();
    let usage = disk_usage(mountinfo);
    let io = disk_io(&usage);
    let (self_value, self_ticks, self_rss, maps_ts, fd_ts) = self_sample(
        doors,
        tick_millis,
        persist_millis,
        previous_self_ticks,
        elapsed,
        self_cache,
    );
    let (temperature, gpu, gpu_fans_unavailable, gpu_cache_ts) =
        hardware::collect(hardware_cache, hardware);
    let temperature_ts = if hardware.is_some() { ts } else { 0 };
    let storage_temperature_ts = 0;
    let (accepted_fans, mut unavailable_fans) = if hardware.is_some() {
        fans(fan_cache)
    } else {
        (Vec::new(), Vec::new())
    };
    unavailable_fans.extend(gpu_fans_unavailable);
    let fan_value = if accepted_fans.is_empty() {
        Value::Null
    } else {
        json!(accepted_fans)
    };
    let mut value = json!({
        "schema":"caduceus.appliance.stats.sample.v1",
        "ts":ts,
        "collectedAt":chrono::DateTime::<chrono::Utc>::from_timestamp(ts,0).map(|d|d.to_rfc3339()),
        "cpu":{"usagePercent":cpu_usage},
        "uptime":{"seconds":proc_uptime_seconds()},
        "pressure":{"io":io_pressure()},
        "load":load(),
        "temperature":temperature,
        "temperatureTs":temperature_ts,
        "storageTemperatureTs":storage_temperature_ts,
        "fans":fan_value,
        "gpu":gpu,
        "gpuCacheTs":gpu_cache_ts,
        "memory":meminfo(),
        "network":{"interfaces":net,"throughput":Value::Null},
        "tcp":tcp_cache.value,
        "tcpTs":tcp_cache.sampled_ts,
        "disk":{"io":io,"usage":usage,"throughput":Value::Null},
        "processes":process_cache.value,
        "processesTs":process_cache.sampled_ts,
        "selfMapsTs":maps_ts,
        "selfFdTs":fd_ts,
        "self":self_value
    });
    if hardware.is_none() {
        value["gaps"] = json!(["hardware-rev-unknown"]);
        value["quality"] = json!("partial");
    }
    if !unavailable_fans.is_empty() {
        value["fansUnavailable"] = json!(unavailable_fans);
    }
    if let Some(prev) = previous {
        let dt = (ts - prev.get("ts").and_then(Value::as_i64).unwrap_or(ts)).max(1) as f64;
        let mut throughput = json!({});
        if let (Some(a), Some(b)) = (
            prev.pointer("/network/interfaces")
                .and_then(Value::as_array),
            value
                .pointer("/network/interfaces")
                .and_then(Value::as_array),
        ) {
            let total = |items: &[Value], key: &str| {
                items
                    .iter()
                    .filter_map(|item| item[key].as_u64())
                    .sum::<u64>()
            };
            throughput = json!({
                "rxBytesPerSecond": total(b, "rxBytes").saturating_sub(total(a, "rxBytes")) as f64 / dt,
                "txBytesPerSecond": total(b, "txBytes").saturating_sub(total(a, "txBytes")) as f64 / dt,
            });
        }
        value["network"]["throughput"] = throughput;
        let total = |items: &Value, key: &str| {
            items
                .as_array()
                .map(|array| {
                    array
                        .iter()
                        .filter_map(|row| row[key].as_u64())
                        .sum::<u64>()
                })
                .unwrap_or(0)
        };
        if let (Some(a), Some(b)) = (prev.pointer("/disk/io"), value.pointer("/disk/io")) {
            value["disk"]["throughput"] = json!({
                "readBytesPerSecond": total(b, "readBytes").saturating_sub(total(a, "readBytes")) as f64 / dt,
                "writeBytesPerSecond": total(b, "writeBytes").saturating_sub(total(a, "writeBytes")) as f64 / dt,
            });
        }
    }
    (value, self_ticks, self_rss, cpu_counters)
}

fn sql_value(value: Option<f64>) -> Value {
    value.map_or(Value::Null, |value| json!(value))
}

// Fold at collection time so a retry of the minute writer needs neither a
// second raw queue nor the raw hour to retain an already sampled bucket.
#[derive(Default)]
struct MinuteAggregate {
    sums: [f64; 22],
    counts: [u64; 22],
    rss_max: Option<f64>,
    tick_max: Option<f64>,
    samples: u64,
}

impl MinuteAggregate {
    fn record(&mut self, value: &Value) {
        const PATHS: [&str; 22] = [
            "/load/one", "/load/five", "/load/fifteen", "/temperature/celsius",
            "/gpu/utilizationPercent", "/gpu/temperatureCelsius", "/memory/usedBytes",
            "/memory/usedBytesSwap", "/network/throughput/rxBytesPerSecond",
            "/network/throughput/txBytesPerSecond", "/disk/throughput/readBytesPerSecond",
            "/disk/throughput/writeBytesPerSecond", "/self/rssBytes", "/self/tickMillis",
            "/cpu/usagePercent", "/pressure/io/someAvg10", "/pressure/io/fullAvg10",
            "/power/watts", "/gpu/memoryUsedBytes", "/gpu/memoryTotalBytes",
            "/gpu/powerWatts", "/gpu/fanPercent",
        ];
        self.samples += 1;
        for (index, path) in PATHS.iter().enumerate() {
            if let Some(number) = value.pointer(path).and_then(Value::as_f64).filter(|number| number.is_finite()) {
                self.sums[index] += number;
                self.counts[index] += 1;
                if index == 12 {
                    self.rss_max = Some(self.rss_max.map_or(number, |v| v.max(number)));
                }
                if index == 13 {
                    self.tick_max = Some(self.tick_max.map_or(number, |v| v.max(number)));
                }
            }
        }
    }

    fn encode(&self, bucket: i64, partial: bool) -> String {
        let mean = |i: usize| {
            sql_value((self.counts[i] != 0).then(|| self.sums[i] / self.counts[i] as f64))
        };
        let mut result = json!({
            "schema": "caduceus.appliance.stats.minute.v1",
            "bucket": bucket,
            "samples": self.samples,
            "aggregation": {
                "loadOne": mean(0),
                "loadFive": mean(1),
                "loadFifteen": mean(2),
                "temperatureCelsius": mean(3),
                "gpuUtilizationPercent": mean(4),
                "gpuTemperatureCelsius": mean(5),
                "memoryUsedBytes": mean(6),
                "swapUsedBytes": mean(7),
                "networkRxBytesPerSecond": mean(8),
                "networkTxBytesPerSecond": mean(9),
                "diskReadBytesPerSecond": mean(10),
                "diskWriteBytesPerSecond": mean(11),
                "selfRssBytes": mean(12),
                "selfRssBytesMax": sql_value(self.rss_max),
                "selfTickMillis": mean(13),
                "selfTickMillisMax": sql_value(self.tick_max),
                "cpuUsagePercent": mean(14),
                "ioPressureSomeAvg10": mean(15),
                "ioPressureFullAvg10": mean(16),
                "powerWatts": mean(17),
                "gpuMemoryUsedBytes": mean(18),
                "gpuMemoryTotalBytes": mean(19),
                "gpuPowerWatts": mean(20),
                "gpuFanPercent": mean(21),
            },
        });
        if partial {
            result["partial"] = json!(true);
        }
        result.to_string()
    }
}

fn prune_retention(c: &Connection, timestamp: i64) -> Result<(), String> {
    let before = timestamp
        .saturating_div(60)
        .saturating_sub(MINUTE_RETENTION_SECONDS / 60);
    let mut minute = c
        .prepare_cached("DELETE FROM minute_samples WHERE bucket < ?1")
        .map_err(|error| error.to_string())?;
    minute
        .execute(params![before])
        .map_err(|error| error.to_string())?;
    drop(minute);

    let mut self_benchmark = c
        .prepare_cached("DELETE FROM self_benchmark WHERE bucket < ?1")
        .map_err(|error| error.to_string())?;
    self_benchmark
        .execute(params![before])
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn persist_minute(c: &Connection, bucket: i64, data: &str, benchmark: &str) -> Result<(), String> {
    // Called inside the writer's IMMEDIATE transaction. The first persisted
    // slice of a cut minute wins; the next process never overwrites or appends
    // to it. The raw history of the next process still starts from its own tick.
    c.execute(
        "INSERT INTO minute_samples(bucket,data) SELECT ?1,?2
         WHERE NOT EXISTS (SELECT 1 FROM minute_samples WHERE bucket=?1)",
        params![bucket, data],
    )
        .map_err(|error| error.to_string())?;
    c.execute(
        "INSERT INTO self_benchmark(bucket,data) SELECT ?1,?2
         WHERE NOT EXISTS (SELECT 1 FROM self_benchmark WHERE bucket=?1)",
        params![bucket, benchmark],
    )
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn histogram_index(duration: Duration) -> usize {
    match duration.as_millis() {
        0..=1 => 0,
        2..=4 => 1,
        5..=9 => 2,
        10..=24 => 3,
        25..=49 => 4,
        50..=99 => 5,
        100..=249 => 6,
        _ => 7,
    }
}

fn percentile(histogram: &[u64; 8]) -> u64 {
    let total: u64 = histogram.iter().copied().sum();
    if total == 0 {
        return 0;
    }
    let target = (total.saturating_mul(95).saturating_add(99)) / 100;
    let mut seen = 0u64;
    for (index, count) in histogram.iter().copied().enumerate() {
        seen = seen.saturating_add(count);
        if seen >= target {
            return match index {
                0 => 1,
                1 => 4,
                2 => 9,
                3 => 24,
                4 => 49,
                5 => 99,
                6 => 249,
                _ => u64::MAX,
            };
        }
    }
    u64::MAX
}

fn scalar_percentiles(histogram: &[u64; 8]) -> Value {
    let p50 = {
        let total: u64 = histogram.iter().copied().sum();
        if total == 0 {
            0
        } else {
            let target = (total.saturating_add(1)) / 2;
            let mut seen: u64 = 0;
            let mut value = 0;
            for (index, count) in histogram.iter().copied().enumerate() {
                seen = seen.saturating_add(count);
                if seen >= target {
                    value = match index {
                        0 => 1,
                        1 => 4,
                        2 => 9,
                        3 => 24,
                        4 => 49,
                        5 => 99,
                        6 => 249,
                        _ => u64::MAX,
                    };
                    break;
                }
            }
            value
        }
    };
    let p95 = percentile(histogram);
    let max = histogram
        .iter()
        .rposition(|count| *count != 0)
        .map(|index| match index {
            0 => 1,
            1 => 4,
            2 => 9,
            3 => 24,
            4 => 49,
            5 => 99,
            6 => 249,
            _ => u64::MAX,
        })
        .unwrap_or(0);
    json!({"p50Millis":p50,"p95Millis":p95,"maxMillis":max})
}

fn route_percentiles(histogram: &[u64; 32]) -> (u64, u64, u64) {
    let total: u64 = histogram.iter().copied().sum();
    if total == 0 {
        return (0, 0, 0);
    }
    let quantile = |fraction: u64| {
        let target = (total.saturating_mul(fraction).saturating_add(99)) / 100;
        let mut seen = 0u64;
        for (index, count) in histogram.iter().copied().enumerate() {
            seen = seen.saturating_add(count);
            if seen >= target {
                return if index == 0 {
                    1
                } else {
                    (1u64 << (index + 1)).saturating_sub(1)
                };
            }
        }
        u64::MAX
    };
    let max = histogram
        .iter()
        .rposition(|count| *count != 0)
        .map(|index| {
            if index == 0 {
                1
            } else {
                (1u64 << (index + 1)).saturating_sub(1)
            }
        })
        .unwrap_or(0);
    (quantile(50), quantile(95), max)
}

fn route_benchmark(doors: &crate::routes::leaf_appliance_stats::DoorSnapshot) -> Value {
    let mut result = serde_json::Map::new();
    for (index, label) in crate::routes::leaf_appliance_stats::ROUTE_LABELS
        .iter()
        .enumerate()
    {
        let (p50, p95, max) = route_percentiles(&doors.latency_log2[index]);
        result.insert(
            (*label).to_owned(),
            json!({
                "requests": doors.requests[index],
                "errors": doors.errors[index],
                "p50Millis": p50,
                "p95Millis": p95,
                "maxMillis": max,
            }),
        );
    }
    Value::Object(result)
}

fn benchmark(
    bucket: i64,
    tick_histogram: &[u64; 8],
    persist_histogram: &[u64; 8],
    rss_start: u64,
    rss_end: u64,
    rss_max: u64,
    skipped_ticks: u64,
    anon_mappings_over_64_mib: u64,
    doors: &crate::routes::leaf_appliance_stats::DoorSnapshot,
    c: &Connection,
    raw_rows: usize,
) -> Result<String, String> {
    let (db_bytes, wal_bytes) = db_file_bytes();
    let minute_rows = c
        .query_row("SELECT COUNT(*) FROM minute_samples", [], |row| {
            row.get::<_, u64>(0)
        })
        .map_err(|error| error.to_string())?;
    let value = json!({
        "schema": "caduceus.self.benchmark.v1",
        "bucket": bucket,
        "tick": scalar_percentiles(tick_histogram),
        "skippedTicks": skipped_ticks,
        "persist": scalar_percentiles(persist_histogram),
        "rss": {
            "startBytes": rss_start,
            "endBytes": rss_end,
            "deltaBytes": rss_end.saturating_sub(rss_start),
            "maxBytes": rss_max,
        },
        "db": {
            "bytes": db_bytes,
            "walBytes": wal_bytes,
            // Keep the established key; it now counts live in-memory points.
            "rawRows": raw_rows,
            "minuteRows": minute_rows,
        },
        "arena": {
            "anonMappingsOver64MiB": anon_mappings_over_64_mib,
        },
        "doors": route_benchmark(doors),
        "mallocTrim": true,
    });
    Ok(value.to_string())
}

fn collector_error(state: &Arc<RwLock<StatsState>>, error: String) {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .error = Some(format!("{UNAVAILABLE}: {error}"));
}

fn clear_collector_error(state: &Arc<RwLock<StatsState>>) {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .error = None;
}

struct FlushResult {
    committed: bool,
    error: Option<String>,
}

fn flush_rollover(
    database: &'static Mutex<Connection>,
    minutes: &BTreeMap<i64, MinuteAggregate>,
    first_bucket: i64,
    through_bucket: i64,
    cut_buckets: [Option<i64>; 2],
    tick_histogram: &[u64; 8],
    persist_histogram: &[u64; 8],
    rss_start: u64,
    rss_end: u64,
    rss_max: u64,
    skipped_ticks: u64,
    anon_mappings_over_64_mib: u64,
    doors: &crate::routes::leaf_appliance_stats::DoorSnapshot,
) -> FlushResult {
    let raw_rows = raw_rows_in_memory();
    let mut connection = match database.lock() {
        Ok(connection) => connection,
        Err(_) => {
            return FlushResult {
                committed: false,
                error: Some("stats database lock poisoned".to_owned()),
            }
        }
    };
    let transaction = match connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    {
        Ok(transaction) => transaction,
        Err(error) => {
            return FlushResult {
                committed: false,
                error: Some(error.to_string()),
            }
        }
    };
    let first_bucket = first_bucket.max(
        through_bucket.saturating_sub(MINUTE_RETENTION_SECONDS / 60),
    );
    let write_result = (|| -> Result<(), String> {
        let empty_histogram = [0u64; 8];
        let empty_doors = crate::routes::leaf_appliance_stats::DoorSnapshot::default();
        let empty_minute = MinuteAggregate::default();
        for bucket in first_bucket..through_bucket {
            let minute = minutes
                .get(&bucket)
                .unwrap_or(&empty_minute)
                .encode(bucket, cut_buckets.contains(&Some(bucket)));
            let (ticks, persists, start, end, max, skipped, bucket_doors) = if bucket == first_bucket {
                (
                    tick_histogram,
                    persist_histogram,
                    rss_start,
                    rss_end,
                    rss_max,
                    skipped_ticks,
                    doors,
                )
            } else {
                (
                    &empty_histogram,
                    &empty_histogram,
                    0,
                    0,
                    0,
                    0,
                    &empty_doors,
                )
            };
            let benchmark = benchmark(
                bucket,
                ticks,
                persists,
                start,
                end,
                max,
                skipped,
                anon_mappings_over_64_mib,
                bucket_doors,
                &transaction,
                raw_rows,
            )?;
            persist_minute(&transaction, bucket, &minute, &benchmark)?;
        }
        prune_retention(&transaction, now())?;
        Ok(())
    })();
    if let Err(error) = write_result {
        drop(transaction);
        return FlushResult {
            committed: false,
            error: Some(error),
        };
    }
    if let Err(error) = transaction.commit() {
        return FlushResult {
            committed: false,
            error: Some(error.to_string()),
        };
    }
    let checkpoint_error = connection
        .execute_batch("PRAGMA incremental_vacuum(16); PRAGMA wal_checkpoint(PASSIVE);")
        .err()
        .map(|error| error.to_string());
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
    FlushResult {
        committed: true,
        error: checkpoint_error,
    }
}

fn collect_loop(
    state: Arc<RwLock<StatsState>>,
    database: &'static Mutex<Connection>,
    stopping: Arc<AtomicBool>,
) -> Result<(), String> {
    let mut next = Instant::now() + Duration::from_secs(1);
    let mut previous: Option<Value> = None;
    let mut previous_self_ticks: Option<u64> = None;
    let mut previous_cpu: Option<CpuCounters> = None;
    let mut previous_persist_millis: Option<u64> = None;
    let started_at = now();
    let mut bucket = started_at / 60;
    // Coverage is about the collector's lifetime, not distinct tick times.
    let start_cut = (started_at % 60 != 0).then_some(bucket);
    let mut minutes = BTreeMap::<i64, MinuteAggregate>::new();
    let mut tick_histogram = [0u64; 8];
    let mut persist_histogram = [0u64; 8];
    let mut bucket_rss_start = 0u64;
    let mut bucket_rss_end = 0u64;
    let mut bucket_rss_max = 0u64;
    let mut minute_doors = crate::routes::leaf_appliance_stats::DoorSnapshot::default();
    let mut hardware_cache = hardware::HardwareCache::default();
    let mut process_cache = ProcessCache::default();
    let mut tcp_cache = TcpCache::default();
    let mut fan_cache = FanCache::default();
    let mut interface_cache = InterfaceCache::default();
    let mut mount_cache = MountCache::default();
    let mut self_cache = SelfMetricsCache::default();
    let mut indicators = indicators::Collector::start();
    let mut skipped_ticks = 0u64;
    let mut collector_healthy = true;
    loop {
        if stopping.load(Ordering::Acquire) {
            let stop_cut = Some(now() / 60);
            // Flush minute folds even when an indicator worker failed to stop cleanly.
            let indicators_stopped = indicators.stop();
            // No current samples means there is no partial minute to emit;
            // avoiding an empty shutdown row also prevents duplicate rows when
            // a process is repeatedly stopped before its first sample.
            let through_bucket = minutes
                .last_key_value()
                .filter(|(latest, _)| **latest >= bucket)
                .map_or(bucket, |(&latest, _)| latest.saturating_add(1));
            let flush = flush_rollover(
                database,
                &minutes,
                bucket,
                through_bucket,
                [start_cut, stop_cut],
                &tick_histogram,
                &persist_histogram,
                bucket_rss_start,
                bucket_rss_end,
                bucket_rss_max,
                skipped_ticks,
                self_cache.anon_mappings_over_64_mib,
                &minute_doors,
            );
            if let Some(error) = flush.error {
                collector_error(&state, error.clone());
                return Err(error);
            }
            if !flush.committed {
                return Err("stats shutdown flush did not commit".to_owned());
            }
            if let Err(error) = indicators_stopped {
                collector_error(&state, error.clone());
                return Err(error);
            }
            clear_collector_error(&state);
            return Ok(());
        }
        let behind = Instant::now().saturating_duration_since(next);
        if behind > Duration::from_secs(1) {
            // Stalled (suspend, slow tick, scheduler): resnap instead of bursting catch-up samples.
            skipped_ticks = skipped_ticks.saturating_add(behind.as_secs());
            next = Instant::now();
        }
        let delay = next.saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            thread::park_timeout(delay);
        }
        if stopping.load(Ordering::Acquire) {
            continue;
        }
        let indicator_pokes = INDICATOR_POKE_MASK.swap(0, Ordering::AcqRel) as u32;
        pulse_update_check();
        crate::shared::local_ai_library::warm_once();
        crate::shared::hermes_assistant::warm_once();
        crate::shared::harmonia_posture::warm_once();
        if indicator_pokes != 0 {
            indicators.wake(indicator_pokes);
        }
        next += Duration::from_secs(1);
        let instant = Instant::now();
        let elapsed = process_cache
            .sampled_at
            .map(|at| instant.saturating_duration_since(at));
        let pulse = match state.read() {
            Ok(guard) => {
                guard
                    .model_lane_pulse_requested
                    .swap(false, Ordering::AcqRel)
                    || old_elapsed(guard.last_model_lane_pulse_unix.load(Ordering::Acquire))
            }
            Err(_) => false,
        };
        // GPU collection is scoped by the hardware Rev in snapshot_with_state.
        if pulse {
            let lanes = scan_model_lanes();
            if let Ok(guard) = state.read() {
                guard
                    .last_model_lane_pulse_unix
                    .store(now() as u64, Ordering::Release);
            }
            if let Ok(mut guard) = state.write() {
                guard.model_lanes = lanes;
            }
        }

        let current_bucket = now() / 60;
        if current_bucket > bucket {
            let flush = flush_rollover(
                database,
                &minutes,
                bucket,
                current_bucket,
                [start_cut, None],
                &tick_histogram,
                &persist_histogram,
                bucket_rss_start,
                bucket_rss_end,
                bucket_rss_max,
                skipped_ticks,
                self_cache.anon_mappings_over_64_mib,
                &minute_doors,
            );
            if flush.committed {
                bucket = current_bucket;
                // A tick that straddled the boundary belongs to its own bucket.
                minutes.retain(|&sample_bucket, _| sample_bucket >= bucket);
                tick_histogram = [0u64; 8];
                persist_histogram = [0u64; 8];
                bucket_rss_start = 0;
                bucket_rss_end = 0;
                bucket_rss_max = 0;
                minute_doors = crate::routes::leaf_appliance_stats::DoorSnapshot::default();
                skipped_ticks = 0;
            }
            match flush.error {
                Some(error) => {
                    collector_healthy = false;
                    collector_error(&state, error);
                }
                None if flush.committed => {
                    collector_healthy = true;
                    clear_collector_error(&state);
                }
                None => {
                    collector_healthy = false;
                    collector_error(&state, "stats rollover did not commit".to_owned());
                }
            }
        }
        let door_snapshot = crate::routes::leaf_appliance_stats::snapshot_and_reset();
        minute_doors.add_assign(&door_snapshot);
        let doors = door_snapshot.as_value();
        let sample_started = Instant::now();
        let hardware = config::hardware_for_profile();
        let (mut value, self_ticks, self_rss, cpu_counters) = snapshot_with_state(
            previous.as_ref(),
            hardware.as_ref(),
            &mut hardware_cache,
            &mut process_cache,
            &mut tcp_cache,
            &mut fan_cache,
            &mut interface_cache,
            &mut mount_cache,
            &mut self_cache,
            doors,
            0,
            previous_persist_millis.unwrap_or(0),
            previous_self_ticks,
            elapsed,
            previous_cpu,
        );
        let interface_snapshot = value
            .pointer("/network/interfaces")
            .cloned()
            .unwrap_or(Value::Null);
        let (indicator_blocks, admin_value) = indicators.sample(&interface_snapshot);
        if let Some(blocks) = indicator_blocks.as_object() {
            for (name, block) in blocks {
                value[name] = block.clone();
            }
        }
        let admin_data: Arc<str> = Arc::from(admin_value.to_string());
        let sample_millis = sample_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        value["self"]["tickMillis"] = json!(sample_millis);
        let tick_bin = histogram_index(Duration::from_millis(sample_millis));
        tick_histogram[tick_bin] = tick_histogram[tick_bin].saturating_add(1);
        previous_self_ticks = self_ticks;
        previous_cpu = cpu_counters;
        if bucket_rss_start == 0 {
            bucket_rss_start = self_rss;
        }
        bucket_rss_end = self_rss;
        bucket_rss_max = bucket_rss_max.max(self_rss);

        let ts = value["ts"].as_i64().unwrap_or_else(now);
        let power = project_power(&mut value, hardware.as_ref(), ts, sample_started);
        let data: Arc<str> = Arc::from(value.to_string());
        let persist_started = Instant::now();
        let sample_bucket = ts / 60;
        if sample_bucket >= bucket {
            minutes.entry(sample_bucket).or_default().record(&value);
            // During a prolonged write failure, retain no more than the
            // week of minute folds the writer could still persist.
            while minutes.len() > MINUTE_HISTORY_DEFAULT_LIMIT + 1 {
                minutes.pop_first();
            }
        }
        let raw_result = record_raw(ts, &data, sample_started, power);
        let persist_millis = persist_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let persist_bin = histogram_index(Duration::from_millis(persist_millis));
        persist_histogram[persist_bin] = persist_histogram[persist_bin].saturating_add(1);
        previous_persist_millis = Some(persist_millis);
        if let Err(error) = raw_result {
            collector_error(&state, format!("raw history: {error}"));
        } else if collector_healthy {
            clear_collector_error(&state);
        }
        {
            let mut guard = state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.latest = Some(Arc::clone(&data));
            guard.latest_admin = Some(Arc::clone(&admin_data));
            guard.latest_ts = ts;
        }
        previous = Some(value);
    }
}

fn old_elapsed(last: u64) -> bool {
    now().max(0) as u64 >= last.saturating_add(MODEL_LANE_PULSE_INTERVAL)
}

pub fn start() {
    if STATE.get().is_some() {
        return;
    }
    if let Err(error) = update_check_state() {
        eprintln!("harmonia check hydration outcome=failed signal={error}");
    }
    let state = Arc::new(RwLock::new(StatsState {
        latest: None,
        latest_admin: None,
        latest_ts: 0,
        model_lanes: Vec::new(),
        last_model_lane_pulse_unix: AtomicU64::new(0),
        model_lane_pulse_requested: AtomicBool::new(false),
        error: None,
    }));
    let _ = STATE.set(Arc::clone(&state));
    let collector = COLLECTOR.get_or_init(|| Mutex::new(None));
    match open_db() {
        Ok(database) => {
            let stopping = Arc::new(AtomicBool::new(false));
            match thread::Builder::new()
                .name("caduceus-stats".to_owned())
                .spawn({
                    let state = Arc::clone(&state);
                    let stopping = Arc::clone(&stopping);
                    move || collect_loop(state, database, stopping)
                })
            {
                Ok(handle) => {
                    *collector
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some((stopping, handle));
                }
                Err(error) => collector_error(&state, error.to_string()),
            }
        }
        Err(error) => collector_error(&state, error),
    }
    #[cfg(leaf_storage_disk_census)]
    disk_census::start();
    nas_drives::start();
}

pub fn stop() -> Result<(), String> {
    let Some(collector) = COLLECTOR.get() else {
        return Ok(());
    };
    let handle = {
        let mut collector = collector
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        collector.take().map(|(stopping, handle)| {
            stopping.store(true, Ordering::Release);
            handle.thread().unpark();
            handle
        })
    };
    match handle {
        Some(handle) => handle
            .join()
            .map_err(|_| "stats collector thread panicked".to_owned())?,
        None => Ok(()),
    }
}

fn state() -> Result<Arc<RwLock<StatsState>>, String> {
    STATE
        .get()
        .cloned()
        .ok_or_else(|| format!("{UNAVAILABLE}: not started"))
}

pub fn snapshot() -> Value {
    let mut hardware_cache = hardware::HardwareCache::default();
    let mut process_cache = ProcessCache::default();
    let mut tcp_cache = TcpCache::default();
    let mut fan_cache = FanCache::default();
    let mut interface_cache = InterfaceCache::default();
    let mut mount_cache = MountCache::default();
    let mut self_cache = SelfMetricsCache::default();
    snapshot_with_state(
        None,
        config::hardware_for_profile().as_ref(),
        &mut hardware_cache,
        &mut process_cache,
        &mut tcp_cache,
        &mut fan_cache,
        &mut interface_cache,
        &mut mount_cache,
        &mut self_cache,
        crate::routes::leaf_appliance_stats::door_stats(false),
        0,
        0,
        None,
        None,
        None,
    )
    .0
}

fn splice_model_lanes(raw: &str, model_lanes: &[Value]) -> String {
    let encoded = serde_json::to_string(model_lanes).unwrap_or_else(|_| "[]".to_owned());
    let Some(end) = raw.rfind('}') else {
        return raw.to_owned();
    };
    let mut output = raw.to_owned();
    output.insert_str(end, &format!(",\"model_lanes\":{encoded}"));
    output
}

pub fn current() -> Result<String, String> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| format!("{UNAVAILABLE}: state lock"))?;
    if let Some(error) = &guard.error {
        return Err(error.clone());
    }
    let latest = guard
        .latest
        .as_deref()
        .ok_or_else(|| format!("{UNAVAILABLE}: no samples yet"))?;
    let mut sample = splice_model_lanes(latest, &guard.model_lanes);
    let update = update_check_state().ok().and_then(|state| state.lock().ok().and_then(|row|
        row.as_ref().map(|(checked_at, answer)| json!({"checked_at": checked_at, "answer": canonical_update_check(answer.clone())}))))
        .unwrap_or(Value::Null);
    if let Some(end) = sample.rfind('}') {
        sample.insert_str(end, &format!(",\"update\":{update},\"local_ai_library\":{},\"hermes_assistant\":{}", crate::shared::local_ai_library::sample(), crate::shared::hermes_assistant::sample()));
    }
    Ok(sample)
}

pub fn current_admin() -> Result<String, String> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| format!("{UNAVAILABLE}: state lock"))?;
    if let Some(error) = &guard.error {
        return Err(error.clone());
    }
    guard
        .latest_admin
        .as_deref()
        .map(str::to_owned)
        .ok_or_else(|| format!("{UNAVAILABLE}: no admin samples yet"))
}

pub fn request_model_lane_pulse() -> Result<Value, String> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| format!("{UNAVAILABLE}: state lock"))?;
    guard
        .model_lane_pulse_requested
        .store(true, Ordering::Release);
    Ok(json!(guard.model_lanes))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQuery {
    pub tier: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<usize>,
}

fn history_raw(since: i64, until: i64, limit: usize) -> Result<String, String> {
    let since = since.max(now().saturating_sub(RAW_RETENTION_SECONDS));
    if since > until {
        return Ok("[]".to_owned());
    }
    let at = Instant::now();
    // Select the newest N from memory, then emit oldest first. Release the
    // collector lock before inflating the selected points into the reply.
    let rows = RAW_HISTORY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .range(since..=until)
        .rev()
        .filter(|(_, sample)| sample.is_recent(at))
        .take(limit)
        .map(|(_, sample)| sample.clone())
        .collect::<Vec<_>>();
    let capacity = rows.iter().map(|row| row.json_len + 1).sum::<usize>() + 2;
    let mut output = Vec::with_capacity(capacity);
    output.push(b'[');
    for (index, row) in rows.iter().rev().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        let start = output.len();
        output.resize(start + row.json_len, 0);
        DeflateDecoder::new(row.deflated.as_ref())
            .read_exact(&mut output[start..])
            .map_err(|error| format!("raw history: {error}"))?;
    }
    output.push(b']');
    String::from_utf8(output).map_err(|error| format!("raw history: {error}"))
}

fn history_array(
    c: &Connection,
    sql: &str,
    since: i64,
    until: i64,
    limit: usize,
) -> Result<String, String> {
    // The SQL selects newest-first so a limit keeps the most recent rows;
    // the array is emitted oldest-first without parsing any stored JSON.
    let mut statement = c.prepare(sql).map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(params![since, until, limit], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    let mut collected: Vec<String> = Vec::with_capacity(limit.min(HISTORY_LIMIT_MAX));
    for row in rows {
        collected.push(row.map_err(|error| error.to_string())?);
    }
    let bytes = collected.iter().map(|row| row.len() + 1).sum::<usize>();
    let mut output = String::with_capacity(bytes.saturating_add(2));
    output.push('[');
    for (index, row) in collected.iter().rev().enumerate() {
        if index != 0 {
            output.push(',');
        }
        output.push_str(row);
    }
    output.push(']');
    Ok(output)
}

pub fn history_with_query(query: HistoryQuery) -> Result<String, String> {
    let tier = query.tier.as_deref().unwrap_or("both");
    if !matches!(tier, "raw" | "minute" | "both" | "self") {
        return Err(format!("{UNAVAILABLE}: invalid history tier"));
    }
    let raw_limit = query
        .limit
        .unwrap_or(RAW_HISTORY_DEFAULT_LIMIT)
        .clamp(1, HISTORY_LIMIT_MAX);
    let minute_limit = query
        .limit
        .unwrap_or(MINUTE_HISTORY_DEFAULT_LIMIT)
        .clamp(1, HISTORY_LIMIT_MAX);
    let limit_window = match query.limit {
        Some(limit) => json!(limit.clamp(1, HISTORY_LIMIT_MAX)),
        None => json!({"raw": RAW_HISTORY_DEFAULT_LIMIT, "minute": MINUTE_HISTORY_DEFAULT_LIMIT, "self": MINUTE_HISTORY_DEFAULT_LIMIT}),
    };
    let until = query.until.unwrap_or_else(now);
    let default_retention = if tier == "raw" {
        RAW_RETENTION_SECONDS
    } else {
        MINUTE_RETENTION_SECONDS
    };
    let since = query
        .since
        .unwrap_or_else(|| until.saturating_sub(default_retention));
    let raw_since = since.max(until.saturating_sub(RAW_RETENTION_SECONDS));
    let minute_points = MINUTE_RETENTION_SECONDS / 60;
    let raw = if matches!(tier, "raw" | "both") {
        history_raw(raw_since, until, raw_limit)?
    } else {
        "[]".to_owned()
    };
    let minute = if matches!(tier, "minute" | "both") {
        history_array(
            &open_db_read_only()?,
            "SELECT data FROM minute_samples WHERE bucket >= (?1 / 60) AND bucket <= (?2 / 60) ORDER BY bucket DESC,id DESC LIMIT ?3",
            since,
            until,
            minute_limit,
        )?
    } else {
        "[]".to_owned()
    };
    let self_benchmark = if tier == "self" {
        history_array(
            &open_db_read_only()?,
            "SELECT data FROM self_benchmark WHERE bucket >= (?1 / 60) AND bucket <= (?2 / 60) ORDER BY bucket DESC,id DESC LIMIT ?3",
            since,
            until,
            minute_limit,
        )?
    } else {
        "[]".to_owned()
    };
    Ok(format!(
        "{{\"schema\":\"caduceus.appliance.stats.history.v1\",\"retention\":{{\"rawSeconds\":{RAW_RETENTION_SECONDS},\"rawMaxPoints\":{RAW_RETENTION_SECONDS},\"minuteSeconds\":{MINUTE_RETENTION_SECONDS},\"minuteMaxPoints\":{minute_points},\"selfSeconds\":{MINUTE_RETENTION_SECONDS},\"selfMaxPoints\":{minute_points}}},\"consolidation\":{{\"raw\":\"memory-backed one-second samples\",\"minute\":{{\"averages\":[\"load.one\",\"load.five\",\"load.fifteen\",\"temperature.celsius\",\"gpu.utilizationPercent\",\"gpu.temperatureCelsius\",\"gpu.memoryUsedBytes\",\"gpu.memoryTotalBytes\",\"gpu.powerWatts\",\"gpu.fanPercent\",\"memory.usedBytes\",\"memory.usedBytesSwap\",\"network.throughput\",\"disk.throughput\",\"self.rssBytes\",\"self.tickMillis\",\"cpu.usagePercent\",\"pressure.io.someAvg10\",\"pressure.io.fullAvg10\",\"power.watts\"]}}}},\"window\":{{\"tier\":{},\"since\":{},\"until\":{},\"limit\":{}}},\"tiers\":{{\"raw\":{},\"minute\":{},\"self\":{}}}}}",
        serde_json::to_string(tier).unwrap_or_else(|_| "\"both\"".to_owned()),
        since,
        until,
        limit_window,
        raw,
        minute,
        self_benchmark,
    ))
}

pub fn history(query: HistoryQuery) -> Result<String, String> {
    history_with_query(query)
}
