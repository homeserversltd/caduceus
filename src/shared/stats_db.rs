use crate::shared::paths;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const UNAVAILABLE: &str = "collector unavailable";
pub(crate) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}
use crate::error::CaduceusError;
use crate::shared::config;
use rusqlite::Connection;
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf, sync::{Mutex, OnceLock}};

static DATABASE: OnceLock<Result<Mutex<Connection>, CaduceusError>> = OnceLock::new();
static READER: Mutex<Option<StatsReader>> = Mutex::new(None);

struct StatsReader {
    identity: (u64, u64),
    connection: Connection,
}
pub(crate) fn stats_unavailable(message: impl Into<String>) -> CaduceusError {
    CaduceusError::unavailable(UNAVAILABLE).with_wire_message(message)
}

pub(crate) fn stats_store_error(error: impl std::error::Error + Send + Sync + 'static) -> CaduceusError {
    CaduceusError::unavailable("caduceus-stats-store-unavailable")
        .with_wire_message(error.to_string())
        .caused_by(error)
}

pub(crate) fn db_path() -> PathBuf {
    config::path(paths::STATS_DB)
}
pub(crate) fn open_db() -> Result<&'static Mutex<Connection>, CaduceusError> {
    match DATABASE.get_or_init(|| open_db_once().map(Mutex::new)) {
        Ok(connection) => Ok(connection),
        Err(error) => Err(error.clone()),
    }
}

pub(crate) fn existing_db() -> Option<&'static Mutex<Connection>> {
    DATABASE.get().and_then(|result| result.as_ref().ok())
}

fn open_db_once() -> Result<Connection, CaduceusError> {
    open_db_at(&db_path())
}

pub(crate) fn open_db_at(path: &std::path::Path) -> Result<Connection, CaduceusError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(stats_store_error)?;
    }
    let mut c = Connection::open(path).map_err(stats_store_error)?;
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
    ).map_err(stats_store_error)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS ruyi_perspective (mac TEXT PRIMARY KEY, json TEXT NOT NULL, received_at INTEGER NOT NULL);")
        .map_err(stats_store_error)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS harmonia_check (id INTEGER PRIMARY KEY CHECK(id=1), checked_at INTEGER NOT NULL, answer TEXT NOT NULL);")
        .map_err(stats_store_error)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS local_ai_library (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, facts TEXT NOT NULL, answer TEXT NOT NULL, updated_at INTEGER NOT NULL);")
        .map_err(stats_store_error)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS hermes_assistant (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, updated_at INTEGER NOT NULL, model_ok INTEGER NOT NULL, use_local_brain INTEGER, provider TEXT, model TEXT, base_url TEXT, auth_present INTEGER, saved_config_present INTEGER, brain_slot_model TEXT, model_signal TEXT, kanban_ok INTEGER NOT NULL, kanban_position TEXT, dispatch_in_gateway INTEGER, routine_enabled INTEGER, kanban_signal TEXT, checkin_ok INTEGER NOT NULL DEFAULT 0, checkin_enabled INTEGER, checkin_frequency TEXT, checkin_time TEXT, checkin_days_json TEXT, checkin_day_of_month INTEGER, checkin_cron_expr TEXT, checkin_next_run_at TEXT, checkin_matrix_ready INTEGER, checkin_signal TEXT);")
        .map_err(stats_store_error)?;
    migrate_hermes_checkin(&mut c).map_err(stats_store_error)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS harmonia_posture (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, updated_at INTEGER NOT NULL, waiting_count_ok INTEGER NOT NULL, waiting_count INTEGER, service_ok INTEGER NOT NULL, service_enabled INTEGER, timer_state TEXT, module_mode_ok INTEGER NOT NULL, schedule_ok INTEGER NOT NULL, schedule_calendar TEXT); CREATE TABLE IF NOT EXISTS harmonia_posture_safe_modules (module_id TEXT PRIMARY KEY);")
        .map_err(stats_store_error)?;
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
    .map_err(stats_store_error)?;
    if let Err(error) = retire_raw_tier(&mut c) {
        // Do not cache a retirement failure as a failed store open. An intact
        // legacy table will be seen again on the next process start.
        eprintln!("stats raw retirement outcome=deferred signal={error}");
    }
    Ok(c)
}

const HERMES_CHECKIN_COLUMNS: &[(&str, &str)] = &[
    ("checkin_ok", "INTEGER NOT NULL DEFAULT 0"),
    ("checkin_enabled", "INTEGER"),
    ("checkin_frequency", "TEXT"),
    ("checkin_time", "TEXT"),
    ("checkin_days_json", "TEXT"),
    ("checkin_day_of_month", "INTEGER"),
    ("checkin_cron_expr", "TEXT"),
    ("checkin_next_run_at", "TEXT"),
    ("checkin_matrix_ready", "INTEGER"),
    ("checkin_signal", "TEXT"),
];

fn hermes_assistant_columns(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut statement = c.prepare("PRAGMA table_info(hermes_assistant)")?;
    let columns = statement.query_map([], |row| row.get(1))?.collect();
    columns
}

fn migrate_hermes_checkin(c: &mut Connection) -> rusqlite::Result<()> {
    let columns = hermes_assistant_columns(c)?;
    if HERMES_CHECKIN_COLUMNS.iter().all(|(name, _)| columns.iter().any(|column| column == name)) {
        return Ok(());
    }
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // A concurrent opener may have added some or all columns while we waited.
    let columns = hermes_assistant_columns(&tx)?;
    for (name, definition) in HERMES_CHECKIN_COLUMNS {
        if !columns.iter().any(|column| column == name) {
            tx.execute_batch(&format!("ALTER TABLE hermes_assistant ADD COLUMN {name} {definition};"))?;
        }
    }
    tx.commit()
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

pub(crate) fn with_db_read_only<T>(
    query: impl FnOnce(&Connection) -> Result<T, CaduceusError>,
) -> Result<T, CaduceusError> {
    let mut reader = READER.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let path = db_path();
    let identity = || fs::metadata(&path).map(|meta| (meta.dev(), meta.ino()));
    let current = match identity() {
        Ok(current) => current,
        Err(error) => {
            *reader = None;
            return Err(stats_store_error(error));
        }
    };
    if reader.as_ref().is_none_or(|entry| entry.identity != current) {
        *reader = None;
        let connection = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(stats_store_error)?;
        if identity().map_err(stats_store_error)? != current {
            return Err(stats_store_error(std::io::Error::other("stats database replaced while opening reader")));
        }
        *reader = Some(StatsReader { identity: current, connection });
    }
    let open_reader = reader.as_ref().ok_or_else(|| {
        stats_store_error(std::io::Error::other("stats database reader unavailable"))
    })?;
    let result = query(&open_reader.connection);
    match identity() {
        Ok(after) if after == current => result,
        after => {
            *reader = None;
            Err(stats_store_error(after.err().unwrap_or_else(|| {
                std::io::Error::other("stats database replaced during read")
            })))
        }
    }
}
