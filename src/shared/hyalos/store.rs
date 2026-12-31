//! The Hyalos store. Only the writer and bounded upkeep open it for writing.
use crate::shared::paths;
use super::{metadata_alias, ChannelEvent, TailFilters};
use crate::shared::config;
use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, ErrorCode, OpenFlags, OptionalExtension,
    Row, ToSql, TransactionBehavior,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::{fs, io};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/hyalos_seats.rs"));

const STORE_WAIT: Duration = Duration::from_millis(250);
const TROUBLE_CACHE_KEYS: usize = 1024;
type StoreResult<T> = Result<T, &'static str>;
static WRITER: LazyLock<Mutex<WriterSlot>> = LazyLock::new(|| {
    Mutex::new(WriterSlot {
        store: Some(Store::default()),
        forget_troubles: false,
    })
});
static WRITER_READY: Condvar = Condvar::new();

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Disposition {
    Written,
    Dropped,
    Failed,
}

#[derive(Clone, Copy)]
pub(super) enum OfferMode {
    Normal,
    Debug,
    // A real retention or clear deletion is recorded at its seated level.
    // No sender or door can select this mode for an incoming deed.
    Upkeep,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    organ: String,
    verb: Option<String>,
    target: Option<String>,
}

#[derive(Default)]
struct Store {
    writer: Option<Connection>,
    reader: Option<Connection>,
    data_version: Option<i64>,
    troubles: HashMap<Key, bool>,
}

struct WriterSlot {
    store: Option<Store>,
    forget_troubles: bool,
}

// Lend the connection out without holding the mutex across SQLite I/O.
// A queued deed spends the same deadline on the writer slot and SQLite locks.
struct WriterLease(Store);

impl WriterLease {
    fn acquire(deadline: Instant) -> StoreResult<Self> {
        let slot = WRITER.lock().map_err(|_| "sqlite-writer-lock-failed")?;
        let (mut slot, _) = WRITER_READY
            .wait_timeout_while(
                slot,
                deadline.saturating_duration_since(Instant::now()),
                |slot| slot.store.is_none(),
            )
            .map_err(|_| "sqlite-writer-lock-failed")?;
        slot.store.take().map(Self).ok_or("sqlite-writer-busy")
    }
}

impl Drop for WriterLease {
    fn drop(&mut self) {
        let mut slot = WRITER.lock().unwrap_or_else(|error| error.into_inner());
        if std::mem::take(&mut slot.forget_troubles) {
            self.0.troubles.clear();
        }
        slot.store = Some(std::mem::take(&mut self.0));
        WRITER_READY.notify_one();
    }
}

pub(super) fn forget_troubles() {
    let mut slot = WRITER.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(store) = &mut slot.store {
        store.troubles.clear();
    } else {
        // Even an in-flight deed cannot return a warm cache after the clear.
        slot.forget_troubles = true;
    }
}

impl Store {
    fn remember(&mut self, key: Key, trouble: bool) {
        if self.troubles.len() >= TROUBLE_CACHE_KEYS && !self.troubles.contains_key(&key) {
            self.troubles.clear(); // A forgotten key is read again, never guessed.
        }
        self.troubles.insert(key, trouble);
    }

    fn newest_is_trouble(&mut self, key: &Key, deadline: Instant) -> StoreResult<bool> {
        let connection = match (&self.writer, &mut self.reader) {
            (Some(connection), _) => connection,
            (None, Some(connection)) => connection,
            (None, reader) => {
                let path = config::path(paths::HYALOS_DB);
                if !path.try_exists().map_err(|_| "sqlite-path-check-failed")? {
                    return Ok(false); // A cold drop never creates the database.
                }
                reader.insert(
                    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .map_err(|_| "sqlite-read-open-failed")?,
                )
            }
        };
        // The daemon and native CLI can both write this file. A commit from
        // another connection invalidates the hints before they can drop a recovery.
        let version = data_version(connection, deadline)?;
        if self.data_version != Some(version) {
            self.troubles.clear();
            self.data_version = Some(version);
        }
        if let Some(&trouble) = self.troubles.get(key) {
            return Ok(trouble);
        }
        limit_busy(connection, deadline)?;
        let trouble = connection
            .query_row(
                "SELECT trouble FROM deeds WHERE organ = ?1 AND verb IS ?2 AND target IS ?3
             ORDER BY id DESC LIMIT 1",
                params![key.organ, key.verb, key.target],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(|_| "sqlite-trouble-check-failed")?
            .unwrap_or(false);
        self.remember(key.clone(), trouble);
        Ok(trouble)
    }

    fn writable(&mut self, deadline: Instant) -> StoreResult<&mut Connection> {
        if self.writer.is_none() {
            let writer = open(deadline)?;
            // Versions are connection-local. Baseline the writer before its
            // first commit warms a key; its own commits do not move the version.
            let version = data_version(&writer, deadline)?;
            self.writer = Some(writer);
            self.reader = None;
            self.data_version = Some(version);
            self.troubles.clear();
        }
        self.writer.as_mut().ok_or("sqlite-writer-unavailable")
    }
}

fn limit_busy(connection: &Connection, deadline: Instant) -> StoreResult<()> {
    connection
        .busy_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| "sqlite-busy-timeout-failed")
}

fn data_version(connection: &Connection, deadline: Instant) -> StoreResult<i64> {
    limit_busy(connection, deadline)?;
    connection
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .map_err(|_| "sqlite-data-version-failed")
}

#[derive(Deserialize)]
struct RowSeat {
    schema: String,
    fields: RowFields,
}

#[derive(Deserialize)]
struct RowFields {
    families: FamilyFields,
}

#[derive(Deserialize)]
struct FamilyFields {
    projected_fields: BTreeMap<String, Vec<String>>,
    uncompared_fields: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(Deserialize)]
struct KindsSeat {
    schema: String,
    kinds: Vec<String>,
    bad_outcomes: Vec<String>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Names {
    One(String),
    Many(Vec<String>),
}

impl Names {
    fn matches(&self, value: Option<&str>) -> bool {
        match self {
            Self::One(name) => value == Some(name.as_str()),
            Self::Many(names) => names.iter().any(|name| value == Some(name.as_str())),
        }
    }
}

#[derive(Deserialize)]
struct Rule {
    organ: Option<String>,
    kind: Option<Names>,
    verb: Option<Names>,
    outcome: Option<String>,
    signal: Option<String>,
    bad: Option<bool>,
    #[serde(default)]
    updated: Option<bool>,
    #[serde(default)]
    clean_noop: Option<bool>,
    row: Class,
}

#[derive(Deserialize)]
struct Class {
    kind: String,
    level: i64,
}

struct Policy {
    row: RowSeat,
    table: KindsSeat,
    lowest: i64,
    highest: i64,
}

fn read_seat<T: DeserializeOwned>(id: &str) -> StoreResult<T> {
    let bytes = crate::protocol::schema::schema_bytes(id).ok().flatten().ok_or("seat-unreadable")?;
    serde_json::from_str(bytes).map_err(|_| "seat-invalid")
}

fn load_policy() -> StoreResult<Policy> {
    let row: RowSeat = read_seat(ROW_SCHEMA)?;
    let table: KindsSeat = read_seat(KINDS_SCHEMA)?;
    if row.schema != ROW_SCHEMA || table.schema != KINDS_SCHEMA {
        return Err("seat-schema-foreign");
    }
    if table
        .rules
        .iter()
        .any(|rule| !table.kinds.contains(&rule.row.kind))
    {
        return Err("seat-kind-undeclared");
    }
    let levels = table.rules.iter().map(|rule| rule.row.level);
    let (lowest, highest) = levels.clone().min().zip(levels.max()).ok_or("seat-empty")?;
    Ok(Policy {
        row,
        table,
        lowest,
        highest,
    })
}

fn policy() -> StoreResult<&'static Policy> {
    static POLICY: OnceLock<Policy> = OnceLock::new();
    if let Some(policy) = POLICY.get() {
        return Ok(policy);
    }
    let loaded = load_policy()?; // Only a valid pair is published; try again on the next deed.
    Ok(POLICY.get_or_init(|| loaded))
}

impl Policy {
    fn classify<'a>(
        &'a self,
        event: &ChannelEvent,
        projected: &ChannelEvent,
    ) -> StoreResult<(&'a Class, bool, bool)> {
        let fields = &projected.attributes_redacted;
        let verb = fields["verb"].as_str();
        let signal = fields["signal"].as_str();
        // The legacy run-profile projection can narrow an explicit outcome.
        // Classify the reported outcome; keep the projected words in the row.
        let outcome = event.attributes_redacted["outcome"]
            .as_str()
            .or_else(|| fields["outcome"].as_str());
        let outcome_is = |name: &str| outcome.is_some_and(|value| value.eq_ignore_ascii_case(name));
        let bad = !event.ok || self.table.bad_outcomes.iter().any(|name| outcome_is(name));
        let source = &event.attributes_redacted;
        let updated_count = source.get("updated_count").and_then(Value::as_u64);
        let updated_names = source.get("updated");
        let updated_more = source.get("updated_more");
        let updated = updated_count.is_some_and(|count| count > 0)
            || updated_names.and_then(Value::as_array).is_some_and(|names| !names.is_empty())
            || updated_more.and_then(Value::as_u64).is_some_and(|more| more > 0);
        let clean_noop = event.ok
            && !bad
            && fields["outcome"].as_str().is_some_and(|value| {
                value.eq_ignore_ascii_case("ok") || value.eq_ignore_ascii_case("success")
            })
            && updated_count == Some(0)
            && updated_names.is_none_or(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
            && updated_more.is_none_or(|v| v.is_null() || v.as_u64() == Some(0));
        self.table
            .rules
            .iter()
            .find(|rule| {
                rule.organ.as_deref().is_none_or(|name| name == event.organ)
                    && rule
                        .kind
                        .as_ref()
                        .is_none_or(|names| names.matches(Some(&event.kind)))
                    && rule.verb.as_ref().is_none_or(|names| names.matches(verb))
                    && rule.outcome.as_deref().is_none_or(outcome_is)
                    && rule
                        .signal
                        .as_deref()
                        .is_none_or(|name| signal == Some(name))
                    && rule.bad.is_none_or(|expected| expected == bad)
                    && rule.updated.is_none_or(|expected| expected == updated)
                    && rule.clean_noop.is_none_or(|expected| expected == clean_noop)
            })
            .map(|rule| (&rule.row, bad, clean_noop))
            .ok_or("seat-no-match")
    }

    fn permits_level(&self, level: i64) -> bool {
        (self.lowest..=self.highest).contains(&level)
    }

    fn level_setting(&self, value: &Value) -> Option<i64> {
        value.as_i64().filter(|level| self.permits_level(*level))
    }

    fn configured_level(&self) -> Option<i64> {
        config::get_json("hyalos.level")
            .ok()
            .and_then(|answer| self.level_setting(&answer["value"]))
    }

    fn body_level(&self) -> i64 {
        self.configured_level().unwrap_or(self.lowest)
    }

    fn level_answer(&self, configured: Option<i64>) -> Value {
        json!({
            "ok": true,
            "level": configured.unwrap_or(self.lowest),
            "lowest": self.lowest,
            "highest": self.highest,
            "source": if configured.is_some() { "set" } else { "default" },
        })
    }

    fn families(&self, fields: &Value) -> Option<String> {
        let families: Map<String, Value> = self
            .row
            .fields
            .families
            .projected_fields
            .iter()
            .filter_map(|(family, keys)| {
                let values: Map<String, Value> = keys
                    .iter()
                    .filter_map(|key| {
                        fields
                            .get(key)
                            .filter(|value| !value.is_null() || (family == "arpeggio" && key == "failed_stage"))
                            .map(|value| (key.clone(), value.clone()))
                    })
                    .collect();
                (!values.is_empty()).then(|| (family.clone(), Value::Object(values)))
            })
            .collect();
        (!families.is_empty()).then(|| Value::Object(families).to_string())
    }

    fn repeat_families_match(
        &self,
        prior: Option<&str>,
        incoming: Option<&str>,
        profile_deed: bool,
    ) -> bool {
        // The incoming bytes are already valid. Keep exact equality for
        // other deeds and for a seat without exclusions.
        if prior == incoming {
            return true;
        }
        let Some(uncompared) = self
            .row
            .fields
            .families
            .uncompared_fields
            .as_ref()
            .filter(|fields| profile_deed && !fields.is_empty())
        else {
            return false;
        };
        let comparable = |text: Option<&str>| {
            let mut families: BTreeMap<String, Map<String, Value>> = match text {
                Some(text) => serde_json::from_str(text).ok()?,
                None => BTreeMap::new(),
            };
            families.retain(|family, fields| {
                let Some(keys) = uncompared.get(family) else {
                    return true;
                };
                for key in keys {
                    fields.remove(key);
                }
                !fields.is_empty()
            });
            Some(families)
        };
        // An unreadable stored family cannot establish a repeat.
        comparable(prior)
            .zip(comparable(incoming))
            .is_some_and(|(prior, incoming)| prior == incoming)
    }
}

pub(crate) fn body_level() -> StoreResult<i64> {
    Ok(policy()?.body_level())
}

pub(super) fn level_status() -> StoreResult<Value> {
    let policy = policy()?;
    Ok(policy.level_answer(policy.configured_level()))
}

pub(super) fn set_level(level: i64) -> Result<Option<Value>, String> {
    let policy = policy()?;
    if !policy.permits_level(level) {
        return Ok(None);
    }
    let setting =
        |block: Option<&Value>| block.and_then(|block| policy.level_setting(&block["level"]));
    // Compare under the household config lock. This primitive leaves the
    // single deed to Hyalos instead of also writing the generic config deed.
    let (block, changed) = config::update_block_json("hyalos", |block| {
        if setting(block).unwrap_or(policy.lowest) == level {
            return Ok(block.cloned());
        }
        let mut hyalos = match block {
            None => Map::new(),
            Some(Value::Object(hyalos)) => hyalos.clone(),
            _ => return Err(crate::error::CaduceusError::bad_request("caduceus-household-config-path-invalid")),
        };
        hyalos.insert("level".into(), json!(level));
        Ok(Some(Value::Object(hyalos)))
    })?;
    let mut answer = policy.level_answer(setting(block.as_ref()));
    answer["changed"] = json!(changed);
    Ok(Some(answer))
}

pub(super) fn recognizes_kind(kind: &str) -> StoreResult<bool> {
    Ok(policy()?.table.kinds.iter().any(|seated| seated == kind))
}

fn has_deeds(connection: &Connection) -> StoreResult<bool> {
    read_has_deeds(connection).map_err(|_| "sqlite-schema-read-failed")
}

fn read_has_deeds(connection: &Connection) -> rusqlite::Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'deeds' LIMIT 1)",
            [],
            |row| row.get(0),
        )
}

fn indexes_installed(connection: &Connection) -> StoreResult<bool> {
    // The last index is installed in the same transaction as all the others.
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = 'deeds_by_activity' LIMIT 1)",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "sqlite-schema-read-failed")
}

// Older projected timestamps were not parsed. Only ISO date-shaped values can
// reach julianday() in the index; SQLite treats inputs such as "now" as volatile.
const AGE_KEY: &str = "julianday(CASE WHEN substr(at, 5, 1) = '-' THEN at END)";
const PROFILE_DEEDS: &str = "organ = 'harmonia' AND routine IS NOT NULL
                           AND verb IN ('harmonia.run_profile', 'harmonia.run_profile.v1')";

const ACTIVITY_DEEDS: &str = "kind <> 'step' OR trouble = 1";

// The sender's ok flag is not the seated trouble predicate. March 1 rows
// lack that bit, so use inverse trouble only for those rows. This storage
// column serves the tail filter and is not part of the public row shape.
const OK_KEY: &str = "coalesce(source_ok, NOT trouble)";

fn has_source_ok(connection: &Connection) -> StoreResult<bool> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('deeds') WHERE name = 'source_ok' LIMIT 1)",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "sqlite-schema-read-failed")
}

fn install_read_indexes(connection: &mut Connection, deadline: Instant) -> StoreResult<()> {
    limit_busy(connection, deadline)?;
    if indexes_installed(connection)? {
        return Ok(());
    }
    limit_busy(connection, deadline)?;
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "sqlite-index-begin-failed")?;
    if !has_source_ok(&tx)? {
        tx.execute(
            "ALTER TABLE deeds ADD COLUMN source_ok INTEGER CHECK (source_ok IN (0, 1))",
            [],
        )
        .map_err(|_| "sqlite-tail-filter-column-failed")?;
    }
    tx.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS deeds_by_kind ON deeds (kind, id DESC);
         CREATE INDEX IF NOT EXISTS deeds_by_organ ON deeds (organ, id DESC);
         CREATE INDEX IF NOT EXISTS deeds_by_verb ON deeds (verb, id DESC);
         CREATE INDEX IF NOT EXISTS deeds_by_level ON deeds (level, id DESC);
         CREATE INDEX IF NOT EXISTS deeds_by_routine ON deeds (routine, id DESC) WHERE routine IS NOT NULL;
         CREATE INDEX IF NOT EXISTS deeds_by_age ON deeds ({AGE_KEY});
         CREATE INDEX IF NOT EXISTS deeds_harmonia_runs ON deeds (organ, kind, id DESC)
             WHERE organ = 'harmonia' AND kind = 'run';
         CREATE INDEX IF NOT EXISTS deeds_by_ok ON deeds ({OK_KEY}, id DESC);
         CREATE INDEX IF NOT EXISTS deeds_profile_history ON deeds (id DESC) WHERE {PROFILE_DEEDS};
         CREATE INDEX IF NOT EXISTS deeds_by_activity ON deeds (id DESC) WHERE {ACTIVITY_DEEDS};",
    ))
    .map_err(|_| "sqlite-index-install-failed")?;
    limit_busy(&tx, deadline)?;
    tx.commit().map_err(|_| "sqlite-index-commit-failed")
}

const STORE_MODE: u32 = 0o640;
const WAL_SIDECARS: [&str; 2] = ["-wal", "-shm"];

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn staff_gid() -> Option<libc::gid_t> {
    let name = std::env::var_os("CADUCEUS_STAFF_GROUP").unwrap_or_else(|| "caduceus-staff".into());
    let name = CString::new(name.as_bytes()).ok()?;
    crate::shared::os::group_id_by_name(&name, 64 * 1024).ok().flatten()
}

fn enforce_custody(path: &Path, gid: Option<libc::gid_t>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return; };
    if !meta.is_file() { return; }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else { return; };
    // Use no-follow metadata operations, not separate fds: closing another
    // fd for an SQLite inode can release this process's POSIX SQLite locks.
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    unsafe {
        if meta.mode() & 0o7777 != STORE_MODE {
            let _ = libc::fchmodat(libc::AT_FDCWD, path.as_ptr(), STORE_MODE, flags);
        }
        if let Some(gid) = gid.filter(|gid| *gid != meta.gid()) {
            let _ = libc::fchownat(libc::AT_FDCWD, path.as_ptr(), !0, gid, flags);
        }
    }
}

fn enforce_sidecar_custody(path: &Path, gid: Option<libc::gid_t>) {
    for suffix in WAL_SIDECARS {
        enforce_custody(&sidecar(path, suffix), gid);
    }
}

fn open(deadline: Instant) -> StoreResult<Connection> {
    let path = config::path(paths::HYALOS_DB);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "sqlite-parent-failed")?;
    }
    // SQLite derives WAL/SHM permissions from the database. Give a new
    // database its restricted mode at creation, before SQLite opens it.
    match fs::OpenOptions::new().write(true).create_new(true).mode(STORE_MODE).open(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("sqlite-open-failed"),
    }
    let gid = staff_gid();
    enforce_custody(&path, gid);
    enforce_sidecar_custody(&path, gid);
    let mut connection = Connection::open(&path).map_err(|_| "sqlite-open-failed")?;
    limit_busy(&connection, deadline)?;
    let auto_vacuum: i64 = connection
        .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
        .map_err(|_| "sqlite-auto-vacuum-failed")?;
    if auto_vacuum != 2 {
        // Set the file's mode before the first table, not on every CLI open.
        limit_busy(&connection, deadline)?;
        connection
            .execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
            .map_err(|_| "sqlite-auto-vacuum-failed")?;
    }
    limit_busy(&connection, deadline)?;
    let mode: String = connection
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .map_err(|_| "sqlite-wal-failed")?;
    if mode != "wal" {
        return Err("sqlite-wal-failed");
    }
    enforce_sidecar_custody(&path, gid);
    limit_busy(&connection, deadline)?;
    connection
        .execute_batch(
            "PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=ON;
         PRAGMA journal_size_limit=8388608;
         CREATE TABLE IF NOT EXISTS deeds (
             id INTEGER PRIMARY KEY,
             schema TEXT NOT NULL,
             kind TEXT NOT NULL,
             at TEXT NOT NULL,
             level INTEGER NOT NULL,
             routine TEXT,
             body TEXT,
             organ TEXT,
             target TEXT,
             who TEXT,
             verb TEXT,
             outcome TEXT,
             signal TEXT,
             duration_ms ANY,
             families TEXT,
             trouble INTEGER NOT NULL CHECK (trouble IN (0, 1))
         ) STRICT;
         CREATE INDEX IF NOT EXISTS deeds_latest ON deeds (organ, verb, target, id DESC);",
        )
        .map_err(|_| "sqlite-initialize-failed")?;
    enforce_sidecar_custody(&path, gid);
    install_read_indexes(&mut connection, deadline)?;
    Ok(connection)
}

pub(super) fn offer(
    event: &ChannelEvent,
    projected: &ChannelEvent,
    mode: OfferMode,
) -> StoreResult<Disposition> {
    let policy = policy()?;
    let (class, trouble, clean_noop) = policy.classify(event, projected)?;
    let body_level = policy.body_level();
    let allowed = !matches!(mode, OfferMode::Normal) || class.level <= body_level;
    if !allowed && trouble {
        return Ok(Disposition::Dropped); // A high-level trouble cannot be a recovery.
    }
    let level = if matches!(mode, OfferMode::Debug) { policy.highest } else { class.level };

    let fields = &projected.attributes_redacted;
    let field = |name: &str| fields[name].as_str();
    let kind = class.kind.as_str();
    let organ = projected.organ.as_str();
    let verb = field("verb");
    let outcome = field("outcome");
    let signal = field("signal");
    let target = if projected.kind == "generic-http-door" {
        // Its target is the routine name even when its correlation id is set.
        field("routine_id")
    } else {
        field("target")
    };
    let routine = metadata_alias(&event.attributes_redacted, &["run_id"], 64)
        .or_else(|| field("routine_id").map(str::to_owned))
        .or_else(|| metadata_alias(&event.attributes_redacted, &["routine_id", "routine"], 64))
        .or_else(|| projected.correlation_id.clone())
        // A run-profile projection may fill run_id from its legacy correlation
        // attribute. That is a fallback, not a supplied run id.
        .or_else(|| field("run_id").map(str::to_owned));
    let key = Key {
        organ: organ.to_owned(),
        verb: verb.map(str::to_owned),
        target: target.map(str::to_owned),
    };
    let deadline = Instant::now() + STORE_WAIT;
    let mut lease = WriterLease::acquire(deadline)?;
    let store = &mut lease.0;
    if !allowed && !store.newest_is_trouble(&key, deadline)? {
        return Ok(Disposition::Dropped); // No write transaction or schema setup on a level drop.
    }

    let duration_ms = fields["duration_ms"].as_u64().map(|ms| {
        i64::try_from(ms)
            .map(SqlValue::Integer)
            .unwrap_or_else(|_| SqlValue::Text(ms.to_string()))
    });
    let families = policy.families(fields);

    let connection = store.writable(deadline)?;
    limit_busy(connection, deadline)?;
    // Recheck under the write lock: a different process may have changed the
    // key since the read-only lookup. Concurrent recoveries must not both write.
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "sqlite-begin-failed")?;
    if !allowed || trouble || kind == "state" {
        limit_busy(&tx, deadline)?;
        let latest = tx
            .query_row(
                &format!(
                    "SELECT trouble, (outcome IS ?4) AND (signal IS ?5),
                            families, ({PROFILE_DEEDS}) IS TRUE
                     FROM deeds WHERE organ = ?1 AND verb IS ?2 AND target IS ?3
                     ORDER BY id DESC LIMIT 1"
                ),
                params![organ, verb, target, outcome, signal],
                |row| {
                    let profile_deed = row.get::<_, bool>(3)?;
                    let matches = row.get::<_, bool>(1)?
                        && row.get_ref(2).is_ok_and(|value| {
                            value.as_str_or_null().is_ok_and(|prior| {
                                policy.repeat_families_match(
                                    prior,
                                    families.as_deref(),
                                    profile_deed,
                                )
                            })
                        });
                    Ok((row.get::<_, bool>(0)?, matches))
                },
            )
            .optional()
            .map_err(|_| "sqlite-repeat-check-failed")?;
        if !allowed && !latest.is_some_and(|(prior_trouble, _)| prior_trouble) {
            return Ok(Disposition::Dropped); // No longer a recovery; leave the store unchanged.
        }
        // A transition into or out of trouble is not a repeat even when the
        // sender's three projected fields happen to be identical.
        if (trouble || kind == "state") && latest == Some((trouble, true)) {
            return Ok(Disposition::Dropped);
        }
    }
    if body_level < 3
        && matches!(mode, OfferMode::Normal)
        && event.organ == "harmonia"
        && matches!(event.kind.as_str(), "harmonia.run_profile" | "harmonia.run_profile.v1")
        && clean_noop
        && routine.is_some()
    {
        limit_busy(&tx, deadline)?;
        let recovering = tx.query_row(
            "SELECT coalesce((SELECT trouble FROM deeds WHERE organ = ?1 AND verb IS ?2 AND target IS ?3 ORDER BY id DESC LIMIT 1), 0)",
            params![organ, verb, target], |row| row.get::<_, bool>(0),
        ).map_err(|_| "sqlite-trouble-check-failed")?;
        if !recovering {
            // Inspect the newest profile row's own key, not the incoming key.
            // Projection can erase malformed metadata; only coalesce rows
            // already classified at this level, and never a recovery.
            let newest = tx.query_row(
                &format!("SELECT id,
                    level = ?1 AND trouble = 0 AND coalesce(lower(outcome) IN ('ok', 'success'), 0)
                    AND CASE WHEN json_valid(families) THEN coalesce(json_type(families, '$.harmonia.updated_count') = 'integer' AND coalesce(json_extract(families, '$.harmonia.updated_count'), 0) = 0 AND coalesce(json_type(families, '$.harmonia.updated') IN ('null', 'array'), 1) AND coalesce(json_array_length(families, '$.harmonia.updated'), 0) = 0 AND coalesce(json_type(families, '$.harmonia.updated_more') IN ('null', 'integer'), 1) AND coalesce(json_extract(families, '$.harmonia.updated_more'), 0) = 0, 0) ELSE 0 END
                    AND NOT coalesce((SELECT prior.trouble FROM deeds AS prior
                        WHERE prior.organ = newest.organ AND prior.verb IS newest.verb
                            AND prior.target IS newest.target AND prior.id < newest.id
                        ORDER BY prior.id DESC LIMIT 1), 0)
                    FROM deeds AS newest WHERE {PROFILE_DEEDS} ORDER BY id DESC LIMIT 1"),
                [level], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
            ).optional().map_err(|_| "sqlite-noop-check-failed")?;
            if let Some((id, true)) = newest {
                limit_busy(&tx, deadline)?;
                tx.execute(
                    "UPDATE deeds SET at = CASE WHEN julianday(CASE WHEN substr(?1, 5, 1) = '-' THEN ?1 END) <= julianday('now', '+1 day') THEN ?1 ELSE strftime('%Y-%m-%dT%H:%M:%fZ', 'now') END, routine = ?2, duration_ms = ?3, families = ?4 WHERE id = ?5",
                    params![projected.timestamp, routine, duration_ms, families, id],
                ).map_err(|_| "sqlite-noop-update-failed")?;
                limit_busy(&tx, deadline)?;
                tx.commit().map_err(|_| "sqlite-commit-failed")?;
                // Replacing a row can expose an older key's trouble again.
                store.troubles.clear();
                store.remember(key, false);
                return Ok(Disposition::Written);
            }
        }
    }
    limit_busy(&tx, deadline)?;
    // Use the same fixed-date predicate as AGE_KEY. 'now' and bare numbers
    // are not dates on a deed. SQLite supplies the write time in this insert.
    tx.execute(
        "INSERT INTO deeds (schema, kind, at, level, routine, body, organ, target,
                            who, verb, outcome, signal, duration_ms, families, trouble, source_ok)
         VALUES (?1, ?2, CASE
                    WHEN julianday(CASE WHEN substr(?3, 5, 1) = '-' THEN ?3 END)
                         <= julianday('now', '+1 day') THEN ?3
                    ELSE strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                END, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            policy.row.schema,
            kind,
            projected.timestamp,
            level,
            routine,
            projected.body_id,
            organ,
            target,
            field("who"),
            verb,
            outcome,
            signal,
            duration_ms,
            families,
            trouble,
            event.ok,
        ],
    )
    .map_err(|_| "sqlite-insert-failed")?;
    limit_busy(&tx, deadline)?;
    tx.commit().map_err(|_| "sqlite-commit-failed")?;
    store.remember(key, trouble);
    Ok(Disposition::Written)
}

fn open_existing(flags: OpenFlags) -> StoreResult<Option<(Connection, u64)>> {
    let path = config::path(paths::HYALOS_DB);
    let size = match fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => return Err("sqlite-path-unavailable"),
    };
    if flags.contains(OpenFlags::SQLITE_OPEN_READ_WRITE) {
        let gid = staff_gid();
        enforce_custody(&path, gid);
        enforce_sidecar_custody(&path, gid);
    }
    let connection = Connection::open_with_flags(path, flags).map_err(|_| "sqlite-open-failed")?;
    connection.busy_timeout(STORE_WAIT).map_err(|_| "sqlite-busy-timeout-failed")?;
    Ok(Some((connection, size)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

struct CachedReader {
    connection: Connection,
    identity: FileIdentity,
    schema_version: i64,
    has_deeds: bool,
}

#[derive(Default)]
struct ReaderCache {
    reader: Option<CachedReader>,
}

static READ_ONLY_CACHE: LazyLock<Mutex<ReaderCache>> =
    LazyLock::new(|| Mutex::new(ReaderCache::default()));

fn file_identity(path: &std::path::Path) -> StoreResult<Option<(FileIdentity, u64)>> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some((
            FileIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            metadata.len(),
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err("sqlite-path-unavailable"),
    }
}

fn read_schema_version(connection: &Connection) -> rusqlite::Result<i64> {
    connection.query_row("PRAGMA schema_version", [], |row| row.get(0))
}

fn schema_version(connection: &Connection) -> StoreResult<i64> {
    read_schema_version(connection).map_err(|_| "sqlite-schema-version-failed")
}

type ReadOpenError = (&'static str, rusqlite::Error);

fn open_reader(path: &Path, identity: FileIdentity) -> Result<CachedReader, ReadOpenError> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| ("sqlite-open-failed", error))?;
    configure_reader(&connection)?;
    let schema_version = read_schema_version(&connection)
        .map_err(|error| ("sqlite-schema-version-failed", error))?;
    let has_deeds = read_has_deeds(&connection).map_err(|error| ("sqlite-schema-read-failed", error))?;
    Ok(CachedReader { connection, identity, schema_version, has_deeds })
}

fn configure_reader(connection: &Connection) -> Result<(), ReadOpenError> {
    connection.busy_timeout(STORE_WAIT).map_err(|error| ("sqlite-busy-timeout-failed", error))?;
    connection.execute_batch("PRAGMA temp_store=MEMORY;")
        .map_err(|error| ("sqlite-read-open-failed", error))
}

#[derive(PartialEq, Eq)]
struct DirectorySnapshot {
    identity: FileIdentity,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

fn directory_snapshot(path: &Path) -> Option<DirectorySnapshot> {
    let dir = fs::metadata(path).ok().filter(|meta| meta.is_dir())?;
    Some(DirectorySnapshot {
        identity: FileIdentity { device: dir.dev(), inode: dir.ino() },
        size: dir.len(),
        mtime: (dir.mtime(), dir.mtime_nsec()),
        ctime: (dir.ctime(), dir.ctime_nsec()),
    })
}

#[derive(PartialEq, Eq)]
struct OfflineSnapshot {
    identity: FileIdentity,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    directory: DirectorySnapshot,
}

fn offline_snapshot(path: &Path) -> Option<OfflineSnapshot> {
    let parent = path.parent()?;
    let directory = directory_snapshot(parent)?;
    // Refuse even dangling symlinks and uncertain metadata, and do not
    // ignore a rollback journal if an unexpected non-WAL store is present.
    for suffix in WAL_SIDECARS.into_iter().chain(["-journal"]) {
        if !matches!(fs::symlink_metadata(sidecar(path, suffix)),
            Err(error) if error.kind() == io::ErrorKind::NotFound)
        {
            return None;
        }
    }
    let meta = fs::metadata(path).ok().filter(|meta| meta.is_file())?;
    // Reject a directory change within the snapshot as well as across the query.
    if directory_snapshot(parent)? != directory {
        return None;
    }
    Some(OfflineSnapshot {
        identity: FileIdentity { device: meta.dev(), inode: meta.ino() },
        size: meta.len(),
        mtime: (meta.mtime(), meta.mtime_nsec()),
        ctime: (meta.ctime(), meta.ctime_nsec()),
        directory,
    })
}

fn offline_reader_eligible(path: &Path, error: &rusqlite::Error) -> bool {
    if !matches!(error.sqlite_error_code(), Some(ErrorCode::ReadOnly | ErrorCode::CannotOpen)) {
        return false;
    }
    let Some(parent) = path.parent().and_then(|p| CString::new(p.as_os_str().as_bytes()).ok()) else {
        return false;
    };
    // Writer/elevated reads use SQLite's normal locking path. AT_EACCESS
    // checks the actual reader's directory permissions, including ACLs.
    unsafe {
        libc::geteuid() != 0
            && libc::faccessat(libc::AT_FDCWD, parent.as_ptr(), libc::W_OK, libc::AT_EACCESS) != 0
            && io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied
    }
}

fn immutable_uri(path: &Path) -> String {
    use std::fmt::Write;
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes().iter().copied() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

fn read_immutable<T>(
    path: &Path, size: u64, query: &mut impl FnMut(&mut Connection, bool, u64) -> StoreResult<T>,
) -> StoreResult<T> {
    let mut connection = Connection::open_with_flags(
        immutable_uri(path), OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    ).map_err(|_| "sqlite-open-failed")?;
    configure_reader(&connection).map_err(|(signal, _)| signal)?;
    let has_deeds = has_deeds(&connection)?;
    query(&mut connection, has_deeds, size)
}

// Keep one shared, bounded read-only connection. Check the pathname's inode
// before and after each use so replacement or unlink cannot serve stale rows.
// Schema existence is refreshed only when the connection's schema version moves.
fn with_cached_reader<T>(
    mut query: impl FnMut(&mut Connection, bool, u64) -> StoreResult<T>,
) -> StoreResult<Option<T>> {
    let path = config::path(paths::HYALOS_DB);
    let mut cache = READ_ONLY_CACHE
        .lock()
        .map_err(|_| "sqlite-read-cache-lock-failed")?;

    let mut allow_immutable = true;
    for _ in 0..3 {
        let Some((identity, _)) = file_identity(&path)? else {
            cache.reader = None;
            return Ok(None);
        };
        if cache.reader.as_ref().is_some_and(|reader| reader.identity != identity) {
            cache.reader = None;
        }
        if cache.reader.is_none() {
            match open_reader(&path, identity) {
                Ok(reader) => {
                    if file_identity(&path)?.map(|(current, _)| current) != Some(identity) {
                        continue;
                    }
                    cache.reader = Some(reader);
                }
                Err((signal, error)) => {
                    if file_identity(&path)?.map(|(current, _)| current) != Some(identity) {
                        continue;
                    }
                    if allow_immutable && offline_reader_eligible(&path, &error) {
                        if let Some(before) = offline_snapshot(&path).filter(|s| s.identity == identity) {
                            let operation = read_immutable(&path, before.size, &mut query);
                            if offline_snapshot(&path).as_ref() == Some(&before) {
                                return operation.map(Some);
                            }
                            // Discard even a successful answer across a restart.
                            // This read may now only retry using SQLite locking.
                            allow_immutable = false;
                        } else {
                            // A writer may have created sidecars between the
                            // normal open failing and the first offline check.
                            allow_immutable = false;
                        }
                        continue;
                    }
                    return Err(signal);
                }
            }
        }
        let Some((current_identity, current_size)) = file_identity(&path)? else {
            cache.reader = None;
            return Ok(None);
        };
        if cache
            .reader
            .as_ref()
            .is_none_or(|reader| reader.identity != current_identity)
        {
            cache.reader = None;
            continue;
        }
        let operation = {
            let reader = cache.reader.as_mut().ok_or("sqlite-read-cache-unavailable")?;
            let version = schema_version(&reader.connection)?;
            if version != reader.schema_version {
                reader.has_deeds = has_deeds(&reader.connection)?;
                reader.schema_version = version;
            }
            let has_deeds = reader.has_deeds;
            query(&mut reader.connection, has_deeds, current_size)
        };

        let schema_changed = {
            let reader = cache.reader.as_mut().ok_or("sqlite-read-cache-unavailable")?;
            let version = schema_version(&reader.connection)?;
            if version != reader.schema_version {
                reader.has_deeds = has_deeds(&reader.connection)?;
                reader.schema_version = version;
                true
            } else {
                false
            }
        };
        if schema_changed {
            continue;
        }
        match file_identity(&path)? {
            Some((after, _)) if after == current_identity => return operation.map(Some),
            None => {
                cache.reader = None;
                return Ok(None);
            }
            _ => cache.reader = None,
        }
    }
    Err("sqlite-path-changed")
}

fn existing_writer() -> StoreResult<Option<Connection>> {
    let Some((connection, _)) = open_existing(OpenFlags::SQLITE_OPEN_READ_WRITE)? else {
        return Ok(None);
    };
    connection
        .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;")
        .map_err(|_| "sqlite-upkeep-open-failed")?;
    Ok(Some(connection))
}

pub(crate) fn checkpoint_wal_if_large(threshold_bytes: u64) -> StoreResult<()> {
    let wal = config::path(paths::HYALOS_DB).with_extension("sqlite3-wal");
    match fs::metadata(wal) {
        Ok(metadata) if metadata.len() > threshold_bytes => {}
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("sqlite-wal-path-unavailable"),
    }

    let lease = WriterLease::acquire(Instant::now() + STORE_WAIT)?;
    let cold_writer;
    let writer = if let Some(writer) = &lease.0.writer {
        writer
    } else {
        // A WAL can predate the daemon's first deed. Never create a store here.
        cold_writer = existing_writer()?;
        let Some(writer) = &cold_writer else {
            return Ok(());
        };
        writer
    };
    // Do not hold the deed writer while waiting for other readers or writers.
    writer
        .busy_timeout(Duration::ZERO)
        .map_err(|_| "sqlite-busy-timeout-failed")?;
    // SQLite can return a busy row rather than an error; the next tick retries.
    writer
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(|_| "sqlite-wal-checkpoint-failed")
}

// At service start, upgrade the March 1 database without waiting for a deed.
// This is not part of the periodic pass, and neither path creates a store.
pub(crate) fn prepare_existing() -> StoreResult<()> {
    // Read the row policy at service start even on an empty store. As in the
    // deed path, an unavailable seat is not cached and the next offer retries.
    let _ = policy();
    let deadline = Instant::now() + STORE_WAIT;
    let Some((reader, _)) = open_existing(OpenFlags::SQLITE_OPEN_READ_ONLY)? else {
        return Ok(());
    };
    if !has_deeds(&reader)? || indexes_installed(&reader)? {
        return Ok(());
    }
    drop(reader);
    if let Some(mut writer) = existing_writer()? {
        install_read_indexes(&mut writer, deadline)?;
    }
    Ok(())
}

const PRUNE_BATCH: usize = 200;
const PRUNE_GAP: Duration = Duration::from_millis(5);
// Match the repeat/recovery key, including nullable verb and target. The
// existing deeds_latest index makes this a seek rather than a second scan.
const NOT_OPEN_TROUBLE: &str = "(trouble = 0 OR EXISTS (
    SELECT 1 FROM deeds AS newer
    WHERE newer.organ IS deeds.organ AND newer.verb IS deeds.verb
      AND newer.target IS deeds.target AND newer.id > deeds.id
    LIMIT 1
))";

fn delete_batch(
    connection: &mut Connection,
    predicate: &str,
    parameters: &[&dyn ToSql],
    ids: &[i64],
) -> StoreResult<usize> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "sqlite-prune-begin-failed")?;
    let mut deleted = 0;
    {
        // Fence each delete against writers. Consume IDs oldest-first so an
        // expired recovery cannot expose an expired predecessor mid-pass.
        let mut delete = tx
            .prepare(&format!("DELETE FROM deeds WHERE {predicate} AND id = ?"))
            .map_err(|_| "sqlite-prune-delete-failed")?;
        for id in ids {
            deleted += delete
                .execute(params_from_iter(parameters.iter().copied().chain([id as &dyn ToSql])))
                .map_err(|_| "sqlite-prune-delete-failed")?;
        }
    }
    if deleted == 0 {
        return Ok(0);
    }
    {
        // Bound reclamation as well as the delete work done under this lock.
        let mut stmt = tx
            .prepare("PRAGMA incremental_vacuum(64)")
            .map_err(|_| "sqlite-prune-vacuum-failed")?;
        let mut pages = stmt.query([]).map_err(|_| "sqlite-prune-vacuum-failed")?;
        while pages.next().map_err(|_| "sqlite-prune-vacuum-failed")?.is_some() {}
    }
    // A separate connection's commit invalidates the writer's trouble hints.
    tx.commit().map_err(|_| "sqlite-prune-commit-failed")?;
    Ok(deleted)
}

#[derive(Default)]
pub(super) struct Deletion {
    pub deleted: usize,
    pub interruption: Option<&'static str>,
}

// A pass owns the same cursor, horizon and SQLite connections across batches,
// but no SQLite statement or transaction spans an async wait.
struct DeletePass {
    reader: Connection,
    writer: Option<Connection>,
    predicate: String,
    parameters: Vec<SqlValue>,
    first: i64,
    end: i64,
    age: Option<f64>,
}

impl DeletePass {
    fn new(reader: Connection, predicate: String, parameters: Vec<SqlValue>, by_age: bool) -> StoreResult<Option<Self>> {
        // Even opening a write connection on a quiet pass can checkpoint its WAL.
        let has_matches: bool = reader.query_row(
            &format!("SELECT EXISTS (SELECT 1 FROM deeds WHERE {predicate} LIMIT 1)"),
            params_from_iter(&parameters), |row| row.get(0),
        ).map_err(|_| "sqlite-prune-read-failed")?;
        if !has_matches { return Ok(None); }
        let end: Option<i64> = reader.query_row("SELECT MAX(id) FROM deeds", [], |row| row.get(0))
            .map_err(|_| "sqlite-prune-read-failed")?;
        Ok(end.map(|end| Self { reader, writer: None, predicate, parameters, first: i64::MIN, end, age: by_age.then_some(-f64::MAX) }))
    }

    fn step(&mut self) -> StoreResult<(usize, bool)> {
        let parameters = self.parameters.iter().map(|value| value as &dyn ToSql).collect::<Vec<_>>();
        // Retention follows the age index with rowid ties; clear follows rowid.
        let (page, window): (_, Vec<&dyn ToSql>) = if let Some(age) = self.age.as_ref() {
            (format!("SELECT id, {AGE_KEY} FROM deeds WHERE {} AND id <= ?
                      AND {AGE_KEY} >= ? AND ({AGE_KEY} > ? OR id > ?)
                      ORDER BY {AGE_KEY}, id LIMIT ?", self.predicate),
             vec![&self.end, age, age, &self.first, &PRUNE_BATCH])
        } else {
            (format!("SELECT id, NULL FROM deeds WHERE {} AND id <= ? AND id >= ?
                      ORDER BY id LIMIT ?", self.predicate),
             vec![&self.end, &self.first, &PRUNE_BATCH])
        };
        let batch = self.reader.prepare_cached(&page).and_then(|mut select| {
            select.query_map(params_from_iter(parameters.iter().copied().chain(window)),
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<f64>>(1)?)))?
                .collect::<Result<Vec<_>, _>>()
        }).map_err(|_| "sqlite-prune-read-failed")?;
        let Some(&(last, last_age)) = batch.last() else { return Ok((0, false)); };
        if self.writer.is_none() { self.writer = existing_writer()?; }
        let Some(writer) = self.writer.as_mut() else { return Ok((0, false)); };
        let ids: Vec<_> = batch.iter().map(|&(id, _)| id).collect();
        let deleted = delete_batch(writer, &self.predicate, &parameters, &ids)?;
        let more = ids.len() == PRUNE_BATCH && (self.age.is_some() || last < self.end);
        if more {
            if self.age.is_some() {
                self.age = Some(last_age.ok_or("sqlite-prune-read-failed")?);
                self.first = last;
            } else {
                self.first = last + 1;
            }
        }
        Ok((deleted, more))
    }
}

async fn delete_batched(pass: DeletePass, mut stop: Option<&mut tokio::sync::watch::Receiver<bool>>) -> Deletion {
    let mut result = Deletion::default();
    let mut pending = Some(pass);
    while let Some(mut pass) = pending.take() {
        if stop.as_ref().is_some_and(|stop| *stop.borrow() || stop.has_changed().is_err()) {
            pending = Some(pass);
            break;
        }
        // Await any already-started transaction on shutdown; do not queue another batch.
        let step = tokio::task::spawn_blocking(move || {
            let (deleted, more) = pass.step()?;
            Ok::<_, &'static str>((deleted, more.then_some(pass)))
        }).await;
        match step {
            Ok(Ok((deleted, next))) => {
                result.deleted += deleted;
                if next.is_none() { break; }
                pending = next;
            }
            Ok(Err(signal)) => { result.interruption = Some(signal); break; }
            Err(_) => { result.interruption = Some("sqlite-prune-worker-failed"); break; }
        }
        // Give waiting native CLI writers a turn as well as daemon writers.
        if let Some(stop) = stop.as_mut() {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stopping| *stopping) => break,
                _ = tokio::time::sleep(PRUNE_GAP) => {},
            }
        } else {
            tokio::time::sleep(PRUNE_GAP).await;
        }
    }
    // Closing the last SQLite connection can itself checkpoint. Keep that
    // close off the reactor, including when shutdown wins the timer race.
    if let Some(pass) = pending {
        if tokio::task::spawn_blocking(move || drop(pass)).await.is_err() {
            result.interruption = Some("sqlite-prune-worker-failed");
        }
    }
    result
}

pub(crate) async fn prune_expired(stop: &mut tokio::sync::watch::Receiver<bool>) -> StoreResult<usize> {
    let pass = tokio::task::spawn_blocking(|| {
        let Some((reader, _)) = open_existing(OpenFlags::SQLITE_OPEN_READ_ONLY)? else {
            return Ok(None);
        };
        if !has_deeds(&reader)? { return Ok(None); }
        let cutoff: f64 = reader.query_row("SELECT julianday('now', '-90 days')", [], |row| row.get(0))
            .map_err(|_| "sqlite-prune-read-failed")?;
        let prunable = format!("{AGE_KEY} < ? AND {NOT_OPEN_TROUBLE}");
        DeletePass::new(reader, prunable, vec![SqlValue::Real(cutoff)], true)
    }).await.map_err(|_| "sqlite-prune-worker-failed")??;
    let Some(pass) = pass else { return Ok(0); };
    let Deletion { deleted, interruption } = delete_batched(pass, Some(stop)).await;
    if let Some(error) = interruption {
        if deleted == 0 {
            return Err(error);
        }
        // Earlier transactions are durable. Report the interruption and let
        // the existing caller record their total once, not lose it on error.
        eprintln!("caduceus-hyalos-prune-incomplete: {error}");
    }
    Ok(deleted)
}

// A rehearsal counts through a read-only connection. It cannot advance the
// writer's cache or disturb the clear receipt's unchanged-state guarantee.
pub(super) fn rehearse_clear(filter: Option<(&str, &str)>) -> StoreResult<usize> {
    let count = with_cached_reader(|connection, has_deeds, _| {
        if !has_deeds {
            return Ok(0);
        }
        let count: i64 = match filter {
            Some((kind, verb)) => connection.query_row(
                "SELECT COUNT(*) FROM deeds WHERE kind = ?1 AND verb = ?2",
                params![kind, verb],
                |row| row.get(0),
            ),
            None => connection.query_row("SELECT COUNT(*) FROM deeds", [], |row| row.get(0)),
        }
        .map_err(|_| "sqlite-prune-read-failed")?;
        usize::try_from(count).map_err(|_| "sqlite-prune-read-failed")
    })?;
    Ok(count.unwrap_or(0))
}

pub(super) async fn clear(filter: Option<(String, String)>) -> StoreResult<Deletion> {
    let pass = tokio::task::spawn_blocking(move || {
        let Some((reader, _)) = open_existing(OpenFlags::SQLITE_OPEN_READ_ONLY)? else {
            return Ok(None);
        };
        if !has_deeds(&reader)? { return Ok(None); }
        let (predicate, parameters) = match filter {
            Some((kind, verb)) => ("kind = ? AND verb = ?", vec![SqlValue::Text(kind), SqlValue::Text(verb)]),
            None => ("1", vec![]),
        };
        DeletePass::new(reader, predicate.into(), parameters, false)
    }).await.map_err(|_| "sqlite-prune-worker-failed")??;
    match pass {
        Some(pass) => Ok(delete_batched(pass, None).await),
        None => Ok(Deletion::default()),
    }
}

pub(crate) struct LogFilters {
    pub kind: Option<String>,
    pub organ: Option<String>,
    pub verb: Option<String>,
    pub level: Option<i64>,
    pub since: Option<String>,
    pub include_routine_steps: bool,
}

impl Default for LogFilters {
    fn default() -> Self {
        Self {
            kind: None,
            organ: None,
            verb: None,
            level: None,
            since: None,
            include_routine_steps: true,
        }
    }
}

#[derive(Default)]
pub(crate) struct DeedPage {
    pub rows: Vec<Value>,
    pub total: i64,
    pub file_size: u64,
}

const ROW_COLUMNS: &str = "id, schema, kind, at, level, routine, body, organ, target, who, verb,
                           outcome, signal, duration_ms, families, trouble";

fn row_json(row: &Row<'_>) -> StoreResult<Value> {
    let invalid = |_| "sqlite-deed-row-invalid";
    let text = |name| row.get::<_, Option<String>>(name).map_err(invalid);
    let integer = |name| row.get::<_, i64>(name).map_err(invalid);
    let duration = match row.get::<_, SqlValue>("duration_ms").map_err(invalid)? {
        SqlValue::Null => None,
        SqlValue::Integer(ms) if ms >= 0 => Some(ms as u64),
        SqlValue::Text(ms) => Some(ms.parse::<u64>().map_err(|_| "sqlite-deed-row-invalid")?),
        _ => return Err("sqlite-deed-row-invalid"),
    };
    let mut families = text("families")?
        .as_deref()
        .map(serde_json::from_str::<Map<String, Value>>)
        .transpose()
        .map_err(|_| "sqlite-deed-row-invalid")?;
    if let Some(arpeggio) = families.as_mut().and_then(|families| families.get_mut("arpeggio"))
        .and_then(Value::as_object_mut)
    {
        // Old SQLite rows remain unchanged; project their stage under the current wire name.
        let legacy = arpeggio.remove("failedStage");
        arpeggio.entry("failed_stage").or_insert_with(|| legacy
            .filter(|value| !matches!(value.as_str(), Some("" | "none")))
            .unwrap_or(Value::Null));
    }
    Ok(json!({
        "id": integer("id")?, "schema": text("schema")?, "kind": text("kind")?,
        "at": text("at")?, "level": integer("level")?, "routine": text("routine")?,
        "body": text("body")?, "organ": text("organ")?, "target": text("target")?,
        "who": text("who")?, "verb": text("verb")?, "outcome": text("outcome")?,
        "signal": text("signal")?, "duration_ms": duration, "families": families,
        "trouble": row.get::<_, bool>("trouble").map_err(invalid)?,
    }))
}

#[derive(Default)]
struct Selection {
    terms: Vec<String>,
    args: Vec<SqlValue>,
}

impl Selection {
    fn filter(&mut self, term: impl Into<String>, value: Option<impl Into<SqlValue>>) {
        if let Some(value) = value {
            self.terms.push(term.into());
            self.args.push(value.into());
        }
    }

    fn filter_level(&mut self, level: Option<i64>, invalid: &'static str) -> StoreResult<()> {
        if let Some(level) = level {
            if !policy()?.permits_level(level) {
                return Err(invalid);
            }
            self.filter("level <= ?", Some(level));
        }
        Ok(())
    }

    fn clause(&self) -> String {
        if self.terms.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.terms.join(" AND "))
        }
    }

    fn total(&self, connection: &Connection) -> StoreResult<i64> {
        connection
            .query_row(
                &format!("SELECT COUNT(*) FROM deeds{} LIMIT 1", self.clause()),
                params_from_iter(&self.args),
                |row| row.get(0),
            )
            .map_err(|_| "sqlite-deed-count-failed")
    }

    fn rows(&self, connection: &Connection, offset: usize, limit: usize) -> StoreResult<Vec<Value>> {
        let pagination = [limit as i64, i64::try_from(offset).unwrap_or(i64::MAX)];
        let mut stmt = connection
            .prepare(&format!("SELECT {ROW_COLUMNS} FROM deeds{} ORDER BY id DESC LIMIT ? OFFSET ?", self.clause()))
            .map_err(|_| "sqlite-deed-select-failed")?;
        let mut rows = stmt
            .query(params_from_iter(self.args.iter().cloned().chain(pagination.map(SqlValue::Integer))))
            .map_err(|_| "sqlite-deed-select-failed")?;
        let mut page = Vec::new();
        while let Some(row) = rows.next().map_err(|_| "sqlite-deed-select-failed")? {
            page.push(row_json(row)?);
        }
        Ok(page)
    }
}

fn read<T: Default>(mut query: impl FnMut(&Connection) -> StoreResult<T>) -> StoreResult<(T, u64)> {
    let result = with_cached_reader(|connection, has_deeds, file_size| {
        // The filtered total and page describe the same WAL snapshot.
        let tx = connection
            .transaction()
            .map_err(|_| "sqlite-read-begin-failed")?;
        let result = if has_deeds { query(&tx)? } else { T::default() };
        Ok((result, file_size))
    })?;
    Ok(result.unwrap_or_else(|| (T::default(), 0)))
}

pub(crate) fn read_page(offset: usize, limit: usize, filters: LogFilters) -> StoreResult<DeedPage> {
    let mut selection = Selection::default();
    selection.filter("kind = ?", filters.kind);
    selection.filter("organ = ?", filters.organ);
    selection.filter("verb = ?", filters.verb);
    selection.filter_level(filters.level, "caduceus-hyalos-read-level-invalid")?;
    selection.filter(format!("{AGE_KEY} >= julianday(?)"), filters.since);
    if !filters.include_routine_steps {
        selection.terms.push(format!("({ACTIVITY_DEEDS})"));
    }
    let ((rows, total), file_size) = read(|connection| {
        let total = selection.total(connection)?;
        if limit == 0 || i64::try_from(offset).unwrap_or(i64::MAX) >= total {
            return Ok((Vec::new(), total));
        }
        Ok((selection.rows(connection, offset, limit)?, total))
    })?;
    Ok(DeedPage { rows, total, file_size })
}

impl LogFilters {
    /// Read the newest successful NAS push and the newest recorded NAS push
    /// in the same read-only snapshot, without projecting the rest of the row.
    #[cfg(leaf_storage_backup_box_sync_last_copy)]
    pub(crate) fn read_box_sync_last_copy() -> StoreResult<(Option<Value>, Option<Value>)> {
        fn latest(connection: &Connection, sql: &str) -> StoreResult<Option<Value>> {
            const INVALID: &str = "sqlite-deed-row-invalid";
            let mut stmt = connection.prepare(sql)
                .map_err(|_| "sqlite-box-sync-last-copy-prepare-failed")?;
            let mut rows = stmt.query([]).map_err(|_| "sqlite-box-sync-last-copy-read-failed")?;
            let Some(row) = rows.next().map_err(|_| "sqlite-box-sync-last-copy-read-failed")? else {
                return Ok(None);
            };
            let text = |column| row.get::<_, String>(column).map_err(|_| INVALID);
            let at = chrono::DateTime::parse_from_rfc3339(&text("at")?)
                .map_err(|_| INVALID)?
                .with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let outcome = text("outcome")?;
            let signal = text("signal")?;
            // A UTC conversion outside the four-digit year range is not RFC 3339.
            if at.len() != 20
                || !matches!(outcome.as_str(), "ok" | "failed" | "refused")
                || !(1..=40).contains(&signal.len())
                || !signal.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(INVALID);
            }
            let duration = match row.get::<_, SqlValue>("duration_ms").map_err(|_| INVALID)? {
                SqlValue::Integer(ms) if ms >= 0 => ms as u64,
                SqlValue::Text(ms) => ms.parse::<u64>().map_err(|_| INVALID)?,
                _ => return Err(INVALID),
            };
            Ok(Some(json!({"at": at, "outcome": outcome, "signal": signal, "durationMs": duration})))
        }

        read(|connection| {
            let last_copy = latest(connection, "SELECT at, outcome, signal, duration_ms FROM deeds
                WHERE organ = 'box-sync' AND verb = 'push' AND target = 'nas' AND outcome = 'ok'
                ORDER BY id DESC LIMIT 1")?;
            let last_try = latest(connection, "SELECT at, outcome, signal, duration_ms FROM deeds
                WHERE organ = 'box-sync' AND verb = 'push' AND target = 'nas'
                ORDER BY id DESC LIMIT 1")?;
            Ok((last_copy, last_try))
        }).map(|(copies, _)| copies)
    }

    /// The backup door has its own fixed selector and projection. It does not
    /// take generic log filters or return generic Hyalos rows.
    pub(crate) fn read_backup_page(
        before: Option<u64>,
        limit: usize,
    ) -> StoreResult<(Vec<Value>, Option<i64>)> {
        if before == Some(0) {
            return Ok((Vec::new(), None));
        }
        // An older client can still send a plaintext-log offset. Treat it as
        // a numeric upper bound, not an offset into the new store.
        let upper = before.map_or(i64::MAX, |id| i64::try_from(id - 1).unwrap_or(i64::MAX));
        read(|connection| {
            // Backblaze and Forgejo send sbin deeds. A NAS verb must also
            // name nas-sync; a PID 2 fire must be an interrupted backup.
            // A 48-byte schedule target may have lost its suffix at ingest.
            let mut stmt = connection.prepare(&format!(
                "SELECT {ROW_COLUMNS} FROM deeds WHERE id <= ?1 AND (
                    (organ = 'sbin' AND verb IN (
                        'backblaze-bucket-add', 'backblaze-bucket-credentials',
                        'backblaze-bucket-items', 'backblaze-bucket-items-add',
                        'backblaze-bucket-items-remove', 'backblaze-bucket-remove',
                        'backblaze-bucket-run', 'backblaze-bucket-save',
                        'backblaze-restic-rekey', 'backblaze-restic-unlock', 'forgejo-backup-b2',
                        'forgejo-nas-export', 'nas-rekey', 'forgejo-nas-restore'
                    )) OR
                    (organ = 'sbin' AND target = 'nas-sync' AND verb IN (
                        'nas-sync-mirror', 'mirror-pull', 'sync-hold', 'sync-release',
                        'sync-schedule-disable'
                    )) OR
                    (organ = 'pid2' AND verb = 'schedule-fire'
                        AND signal = 'pid2-fire-interrupted-by-boot'
                        AND (target = 'nas-sync' OR (target GLOB 'backblaze-*'
                            AND length(target) BETWEEN 16 AND 47
                            AND substr(target, 11) NOT GLOB '*[^A-Za-z0-9-]*'
                            AND lower(substr(target, 11, 3)) <> 'b2-')))
                ) ORDER BY id DESC LIMIT ?2",
            )).map_err(|_| "sqlite-backup-page-select-failed")?;
            let mut rows = stmt.query(params![upper, limit as i64 + 1])
                .map_err(|_| "sqlite-backup-page-select-failed")?;
            let mut page = Vec::new();
            let mut last_id = None;
            while let Some(row) = rows.next().map_err(|_| "sqlite-backup-page-select-failed")? {
                if page.len() == limit {
                    return Ok((page, last_id));
                }
                last_id = Some(row.get::<_, i64>("id").map_err(|_| "sqlite-deed-row-invalid")?);
                let row = row_json(row)?;
                let source_verb = row["verb"].as_str().ok_or("sqlite-deed-row-invalid")?;
                let scheduled = row["organ"].as_str() == Some("pid2");
                let raw_target = row["target"].as_str();
                let offsite = source_verb.starts_with("backblaze-")
                    || source_verb == "forgejo-backup-b2"
                    || (scheduled && raw_target != Some("nas-sync"));
                let target = if scheduled && offsite {
                    raw_target.and_then(|target| target.strip_prefix("backblaze-"))
                } else if offsite {
                    raw_target.filter(|target| {
                        (6..=63).contains(&target.len())
                            && target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            && !target.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("b2-"))
                    })
                } else {
                    raw_target
                };
                let at = row["at"].as_str()
                    .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
                    .map(|at| at.with_timezone(&chrono::Utc).to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                let outcome = if scheduled { Some("interrupted") } else {
                    row["outcome"].as_str().filter(|outcome| matches!(*outcome, "ok" | "failed" | "refused" | "interrupted"))
                };
                let signal = row["signal"].as_str().filter(|signal| {
                    (1..=128).contains(&signal.len())
                        && signal.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                });
                let mut projected = json!({
                    "at": at, "job": if offsite { "offsite" } else { "drives" },
                    "verb": if scheduled { "pid2-fire-interrupted-by-boot" } else { source_verb },
                    "target": target, "outcome": outcome, "duration_ms": row["duration_ms"],
                    "signal": signal,
                });
                // The backup family carries bucket-run and Forgejo backup counts.
                // Project only seated numbers; never invent a count or echo a family.
                if let Some(families) = row["families"].as_object() {
                    for key in ["added_bytes", "total_bytes"] {
                        if let Some(count) = families.values().find_map(|family| family[key].as_u64()) {
                            projected[key] = json!(count);
                        }
                    }
                }
                page.push(projected);
            }
            Ok((page, None))
        }).map(|(page, _)| page)
    }
}

pub(super) fn read_tail(filters: &TailFilters, limit: usize) -> StoreResult<(Vec<Value>, u64)> {
    let level = filters.level.as_deref().map(str::parse::<i64>).transpose()
        .map_err(|_| "hyalos-tail-level-invalid")?;
    let mut selection = Selection::default();
    selection.filter("(kind = :kind OR verb = :kind)", filters.kind.clone());
    selection.filter("organ = ?", filters.organ.clone());
    selection.filter("routine = ?", filters.correlation_id.clone());
    selection.filter_level(level, "hyalos-tail-level-invalid")?;
    read(|connection| {
        if let Some(ok) = filters.ok {
            // A read-only CLI may run before the writer upgrades an old store.
            let key = if has_source_ok(connection)? { OK_KEY } else { "NOT trouble" };
            selection.filter(format!("({key}) = ?"), Some(i64::from(ok)));
        }
        selection.rows(connection, 0, limit)
    })
}

pub(crate) fn read_harmonia_runs() -> StoreResult<Vec<Value>> {
    let selection = Selection {
        // Filter on the sender's verb even for versioned rows from before the
        // kinds-seat change. Only the newest profile deed per run uses a slot.
        // A press refused before it ran (another press held the engine's run
        // lock) ran nothing: it is no update run and holds no slot.
        terms: vec![
            PROFILE_DEEDS.into(),
            "lower(outcome) IS NOT 'refused'".into(),
            format!(
                "NOT EXISTS (SELECT 1 FROM deeds AS newer WHERE {PROFILE_DEEDS}
                 AND newer.routine = deeds.routine AND newer.id > deeds.id LIMIT 1)"
            ),
        ],
        args: Vec::new(),
    };
    read(|connection| selection.rows(connection, 0, 10)).map(|(rows, _)| rows)
}
