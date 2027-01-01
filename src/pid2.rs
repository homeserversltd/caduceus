//! PID-2 registration and boot-scoped state live in the stats database.
use crate::shared::paths;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
pub(super) static ACTION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
// Where needed, take the swap lease before the walk lock, then ACTION_LOCK,
// the process action flock, and finally the stats connection and SQLite work.
// Schema initialization runs under the connection lock and takes no action lock.
// PID-2 coordination cannot open and close SQLite's inode directly: POSIX
// close would drop this process's SQLite record locks, allowing another
// connection to unlink its still-open WAL. This empty coordination inode lives
// beside the database, outside systemd's removable RuntimeDirectory, and must
// never be unlinked while any PID-2 process can hold it.
fn coordination_file() -> Result<std::fs::File, Pid2Error> {
    let path = crate::shared::config::path(paths::PID2_LOCK);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Pid2Error::hold(format!("pid2-lock-directory: {e}")))?;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Pid2Error::hold(format!("pid2-lock-open: {e}")))
}
pub(super) fn process_action_lock() -> Result<std::fs::File, Pid2Error> {
    use std::os::fd::AsRawFd;
    let file = coordination_file()?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(Pid2Error::runtime(format!(
            "pid2-action-lock: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(file)
}

/// Serialize an entire solver walk against routine and boot transitions.
/// OFD byte 1 is separate from the swap lease (byte 0).
pub(super) fn walk_lock() -> Result<std::fs::File, Pid2Error> {
    use std::os::fd::AsRawFd;
    let file = coordination_file()?;
    let lock = libc::flock {
        l_type: libc::F_WRLCK as _,
        l_whence: libc::SEEK_SET as _,
        l_start: 1,
        l_len: 1,
        l_pid: 0,
    };
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLKW, &lock) } != 0 {
        return Err(Pid2Error::runtime(format!(
            "pid2-walk-lock: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(file)
}
/// A non-blocking cross-process lease for the complete NAS swap chord.
/// OFD byte 0 is released by the kernel even if the owner dies.
fn swap_lease_typed() -> Result<std::fs::File, Pid2Error> {
    use std::os::fd::AsRawFd;
    let file = coordination_file()?;
    let lock = libc::flock {
        l_type: libc::F_WRLCK as _,
        l_whence: libc::SEEK_SET as _,
        l_start: 0,
        l_len: 1,
        l_pid: 0,
    };
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) } != 0 {
        return Err(Pid2Error::hold("pid2-swap-busy"));
    }
    Ok(file)
}
mod declared;
pub mod events;
mod error;
mod os;
pub use error::Pid2Error;
use error::SubscriptionReset;
pub mod schedule;
pub mod solver;


#[derive(Default)]
struct NasKeyWriteState {
    in_flight: usize,
    epoch: u64,
    pending_retries: HashSet<(String, String)>,
}

static NAS_KEY_WRITES: OnceLock<Mutex<NasKeyWriteState>> = OnceLock::new();

fn nas_key_writes() -> MutexGuard<'static, NasKeyWriteState> {
    NAS_KEY_WRITES.get_or_init(Mutex::default).lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Covers the local invocation, not a remote worker after transport failure.
pub(crate) struct NasKeyWriteGuard(());

pub(crate) fn begin_nas_key_write() -> NasKeyWriteGuard {
    let mut state = nas_key_writes();
    state.in_flight += 1;
    state.epoch = state.epoch.wrapping_add(1);
    NasKeyWriteGuard(())
}

impl Drop for NasKeyWriteGuard {
    fn drop(&mut self) {
        let (retries, has_latches) = {
            let mut state = nas_key_writes();
            state.epoch = state.epoch.wrapping_add(1);
            state.in_flight -= 1;
            if state.in_flight != 0 {
                return;
            }
            let has_latches = initialized_db().and_then(|db| {
                db.query_row("SELECT EXISTS(SELECT 1 FROM pid2_nas_key_latches)", [], |r| r.get::<_, bool>(0))
                    .map_err(Pid2Error::from)
            });
            (std::mem::take(&mut state.pending_retries), has_latches)
        };
        for (routine, line) in retries {
            if let Err(error) = events::notify_nas_retry(&routine, &line) {
                eprintln!("pid2-nas-retry-wake-failed: {error}");
            }
        }
        match has_latches {
            Ok(true) => {
                if let Err(error) = events::notify_keyman() {
                    eprintln!("pid2-keyman-wake-failed: {error}");
                }
            }
            Ok(false) => {}
            Err(error) => eprintln!("pid2-nas-latch-read-failed: {error}"),
        }
    }
}

fn clear_nas_retry_line(
    tx: &rusqlite::Transaction<'_>, routine: &str, line: &str,
) -> Result<(), Pid2Error> {
    tx.execute("DELETE FROM pid2_nas_key_latches WHERE routine_id=?1 AND line=?2", params![routine, line])
        .map_err(Pid2Error::from)?;
    tx.execute("DELETE FROM pid2_attempts WHERE routine_id=?1 AND line=?2", params![routine, line])
        .map_err(Pid2Error::from)?;
    Ok(())
}

fn queue_nas_operator_retries(tx: &rusqlite::Transaction<'_>, id: &str) -> Result<bool, Pid2Error> {
    let lines = {
        let mut statement = tx.prepare("SELECT line FROM pid2_nas_key_latches WHERE routine_id=?1 ORDER BY line")
            .map_err(Pid2Error::from)?;
        let lines = statement.query_map([id], |row| row.get::<_, String>(0))
            .map_err(Pid2Error::from)?.collect::<Result<Vec<_>, _>>().map_err(Pid2Error::from)?;
        lines
    };
    for line in &lines {
        clear_nas_retry_line(tx, id, line)?;
        events::queue_nas_retry(tx, id, line)?;
    }
    Ok(!lines.is_empty())
}

const SCHEMA: &str = "caduceus.pid2.routine.v1";
const STILLNESS_ROUTINE: &str = "hermes-stillness";
const STILLNESS_SCHEDULE: &str = "hermes-update-at-stillness";
const XENIA_GUESTS: &str = "xenia-guests";
static REMOVED_XENIA_UNITS: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn initialized_db() -> Result<MutexGuard<'static, rusqlite::Connection>, Pid2Error> {
    let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    // A scratch caller may select another root between operations. Follow the
    // new file under the same mutex used by the other stats/PID 2 clients.
    let path = crate::stats::db_path();
    let open_path = db
        .path()
        .map(Path::new)
        .ok_or_else(|| Pid2Error::storage("pid2-database-path-unavailable"))?;
    if open_path != path
        && open_path
            .canonicalize()
            .ok()
            .zip(path.canonicalize().ok())
            .is_none_or(|(open, requested)| open != requested)
    {
        *db = crate::stats::open_db_at(&path).map_err(|error| Pid2Error::storage(String::from(error)))?;
    }
    tables(&db)?;
    Ok(db)
}

fn tables(db: &rusqlite::Connection) -> Result<(), Pid2Error> {
    type FileIdentity = (PathBuf, u64, u64);
    static MIGRATED: OnceLock<Mutex<HashSet<FileIdentity>>> = OnceLock::new();

    let path = Path::new(
        db.path()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| Pid2Error::storage("pid2-database-path-unavailable"))?,
    )
    .canonicalize()
    .map_err(|e| Pid2Error::storage(format!("pid2-database-path: {e}")))?;
    let file = path
        .metadata()
        .map_err(|e| Pid2Error::storage(format!("pid2-database-identity: {e}")))?;
    let key = (path, file.dev(), file.ino());
    let mut migrated = MIGRATED
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-migration-lock-poisoned"))?;
    if migrated.contains(&key) {
        return Ok(());
    }

    // Do not record a replacement pathname's identity against an old SQLite
    // handle. Replacing a live WAL database is not an online operation.
    let mut moved: libc::c_int = 0;
    // SAFETY: both pointers live for the call; HAS_MOVED writes one C int.
    let code = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut libc::c_int).cast(),
        )
    };
    if code != rusqlite::ffi::SQLITE_OK || moved != 0 {
        return Err(Pid2Error::storage("pid2-database-file-identity-changed"));
    }
    migrate_tables(db)?;
    migrated.insert(key);
    Ok(())
}

fn migrate_tables(db: &rusqlite::Connection) -> Result<(), Pid2Error> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS pid2_boot (id INTEGER PRIMARY KEY CHECK(id=1), boot_id TEXT NOT NULL, began_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pid2_registrations (routine_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL, envelope BLOB NOT NULL, registered_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pid2_lines (routine_id TEXT NOT NULL, line TEXT NOT NULL, value TEXT, state TEXT NOT NULL, observed_at INTEGER NOT NULL, reason TEXT, PRIMARY KEY(routine_id,line));
        CREATE TABLE IF NOT EXISTS pid2_programs (unit TEXT NOT NULL, scope TEXT NOT NULL, routine_id TEXT NOT NULL, desired TEXT NOT NULL, life TEXT NOT NULL, last_receipt TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY(unit,scope,routine_id));
        CREATE TABLE IF NOT EXISTS pid2_holds (routine_id TEXT PRIMARY KEY, held_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pid2_completed (routine_id TEXT NOT NULL, line TEXT NOT NULL, PRIMARY KEY(routine_id,line));
        CREATE TABLE IF NOT EXISTS pid2_attempts (routine_id TEXT NOT NULL, line TEXT NOT NULL, attempted_at INTEGER NOT NULL, PRIMARY KEY(routine_id,line));
        CREATE TABLE IF NOT EXISTS pid2_nas_key_latches (routine_id TEXT NOT NULL, line TEXT NOT NULL, role TEXT NOT NULL, devpath TEXT NOT NULL, device_identity TEXT NOT NULL, key_generation_known INTEGER NOT NULL, key_generation TEXT, vault_mount_identity TEXT NOT NULL, latched_at INTEGER NOT NULL, PRIMARY KEY(routine_id,line));
        CREATE TABLE IF NOT EXISTS pid2_elections (routine_id TEXT NOT NULL, line TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(routine_id,line));
        CREATE TABLE IF NOT EXISTS pid2_crossings (routine_id TEXT NOT NULL, line TEXT NOT NULL, step_index INTEGER NOT NULL, PRIMARY KEY(routine_id,line,step_index));
        CREATE TABLE IF NOT EXISTS pid2_route_steps (routine_id TEXT NOT NULL, line TEXT NOT NULL, step_index INTEGER NOT NULL, route TEXT NOT NULL, response_status INTEGER, ok INTEGER, first_missing_signal TEXT, kept TEXT NOT NULL, needs_token TEXT NOT NULL, deadline INTEGER, recorded_at INTEGER NOT NULL, PRIMARY KEY(routine_id,line,step_index));
        CREATE TABLE IF NOT EXISTS pid2_block_removals (routine_id TEXT NOT NULL, line TEXT NOT NULL, need_index INTEGER NOT NULL, devpath TEXT NOT NULL, removal_seq INTEGER NOT NULL, PRIMARY KEY(routine_id,line,need_index));
        CREATE TABLE IF NOT EXISTS pid2_dirty_wakes (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, queued_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pid2_schedules (schedule_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL, envelope BLOB NOT NULL, frequency TEXT NOT NULL, time TEXT NOT NULL, weekday TEXT, band TEXT NOT NULL, action TEXT NOT NULL, max_seconds INTEGER NOT NULL, registered_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_fired_slot INTEGER);
        CREATE TABLE IF NOT EXISTS pid2_fires (schedule_id TEXT PRIMARY KEY, fire_id TEXT NOT NULL, trigger TEXT NOT NULL, state TEXT NOT NULL, queued_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER, duration_ms INTEGER, first_missing_signal TEXT, rsync_exit_code INTEGER, final_file_count INTEGER, final_total_bytes INTEGER);
        CREATE TABLE IF NOT EXISTS pid2_sync_baselines (schedule_id TEXT PRIMARY KEY, file_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL, updated_at INTEGER NOT NULL, fire_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS mirror_pull_baselines (schedule_id TEXT PRIMARY KEY, file_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL, written_at INTEGER NOT NULL);").map_err(Pid2Error::from)?;
    for (table, name) in [
        ("pid2_fires", "slot"),
        ("pid2_fires", "queue_order"),
        ("pid2_fires", "reheld"),
        ("pid2_schedules", "retry_slot"),
        ("pid2_schedules", "retry_queued_at"),
        ("pid2_schedules", "retry_order"),
        ("pid2_schedules", "interrupted_slot"),
    ] {
        let present = || {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
                params![table, name],
                |r| r.get::<_, bool>(0),
            )
            .map_err(Pid2Error::from)
        };
        if !present()? {
            if let Err(error) = db.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {name} INTEGER"),
                [],
            ) {
                // Another process may have completed this exact migration
                // between our schema read and ALTER. Other failures stand.
                if !present()? {
                    return Err(error.into());
                }
            }
        }
    }
    Ok(())
}

// Keep the entry and listener decision in the same transaction. An absent
// registration or one already disabled changes no row.
fn disable_idle_stillness(tx: &rusqlite::Transaction<'_>) -> Result<bool, Pid2Error> {
    tx.execute(
        "UPDATE pid2_registrations SET enabled=0 WHERE routine_id=?1 AND enabled<>0
         AND NOT EXISTS(SELECT 1 FROM pid2_fires WHERE schedule_id=?2 AND state='Waiting')",
        params![STILLNESS_ROUTINE, STILLNESS_SCHEDULE],
    )
    .map(|changed| changed != 0)
    .map_err(Pid2Error::from)
}

/// The boot id is compared and runtime rows are cleared atomically; registrations survive.
pub fn reset_gate() -> Result<bool, Pid2Error> {
    let boot = std::fs::read_to_string(crate::shared::config::path(
        "proc/sys/kernel/random/boot_id",
    ))
    .map_err(|e| Pid2Error::runtime(format!("pid2-boot-id-unavailable: {e}")))?;
    let boot = boot.trim();
    if boot.is_empty() {
        return Err(Pid2Error::runtime("pid2-boot-id-empty"));
    }
    let _walk = walk_lock()?;
    let mut db = initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let previous: Option<String> = tx
        .query_row("SELECT boot_id FROM pid2_boot WHERE id=1", [], |r| r.get(0))
        .optional()
        .map_err(Pid2Error::from)?;
    let changed = previous.as_deref() != Some(boot);
    let interrupted = {
        let mut query=tx.prepare("SELECT f.schedule_id,f.fire_id,f.slot,f.trigger,f.queued_at,COALESCE(f.queue_order,f.rowid),s.frequency,s.time,s.weekday,f.state FROM pid2_fires f LEFT JOIN pid2_schedules s ON s.schedule_id=f.schedule_id WHERE f.state IN ('Queued','Running','Interrupted') ORDER BY f.queued_at,COALESCE(f.queue_order,f.rowid),f.rowid").map_err(Pid2Error::from)?;
        let rows = query
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(Pid2Error::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Pid2Error::from)?;
        rows
    };
    if changed {
        tx.execute(
            "UPDATE pid2_schedules SET interrupted_slot=NULL WHERE interrupted_slot IS NOT NULL",
            [],
        )
        .map_err(Pid2Error::from)?;
    }
    // Keep only the unfinished slot and FIFO position on its schedule;
    // the boot still deletes every fire row. Legacy fires had no slot.
    for (id, _, slot, trigger, queued_at, order, frequency, time, weekday, _) in &interrupted {
        let retry = if trigger == "owner" {
            None
        } else {
            slot.or_else(|| {
                frequency
                    .as_ref()
                    .zip(time.as_ref())
                    .and_then(|(frequency, time)| {
                        schedule::slot_at(frequency, time, weekday.clone(), *queued_at)
                    })
            })
        };
        if let Some(slot) = retry {
            tx.execute("UPDATE pid2_schedules SET retry_slot=COALESCE(retry_slot,?2),retry_queued_at=COALESCE(retry_queued_at,?3),retry_order=COALESCE(retry_order,?4),interrupted_slot=CASE WHEN ?5 THEN interrupted_slot WHEN interrupted_slot IS NULL OR interrupted_slot<?2 THEN ?2 ELSE interrupted_slot END WHERE schedule_id=?1",params![id,slot,queued_at,order,changed]).map_err(Pid2Error::from)?;
        }
    }
    if changed {
        tx.execute("DELETE FROM pid2_lines", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_programs", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_holds", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_completed", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_attempts", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_nas_key_latches", []).map_err(Pid2Error::from)?;
        events::clear_nas_retry_wakes(&tx)?;
        tx.execute("DELETE FROM pid2_elections", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_crossings", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_route_steps", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_block_removals", [])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_fires", [])
            .map_err(Pid2Error::from)?;
        tx.execute("INSERT INTO pid2_boot(id,boot_id,began_at) VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET boot_id=excluded.boot_id,began_at=excluded.began_at", params![boot,now()]).map_err(Pid2Error::from)?;
    } else {
        tx.execute("UPDATE pid2_fires SET state='Interrupted',finished_at=?1,first_missing_signal='pid2-fire-interrupted' WHERE state IN ('Queued','Running')", [now()]).map_err(Pid2Error::from)?;
    }
    // This runs before subscriptions start, so no routine wake is needed.
    disable_idle_stillness(&tx)?;
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if changed {
        for (id, fire, _, _, _, _, _, _, _, state) in interrupted {
            if state != "Interrupted" {
                schedule::fire_deed(
                    &id,
                    &fire,
                    "Interrupted",
                    0,
                    Some("pid2-fire-interrupted-by-boot"),
                );
            }
        }
    }
    Ok(changed)
}

pub(crate) fn enable_typed(raw: &[u8]) -> Result<Value, Pid2Error> {
    register_envelope(raw, true)
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) mod xenia_guests {
    use super::*;

    // The HTTP worker reports removal even if the later register snapshot
    // already includes a re-admission of that same name.
    pub(crate) fn note_removed(unit: String) -> Result<(), String> {
        note_removed_typed(unit).map_err(String::from)
    }

    fn note_removed_typed(unit: String) -> Result<(), Pid2Error> {
        REMOVED_XENIA_UNITS
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-xenia-removals-lock-poisoned"))?
            .insert(unit);
        Ok(())
    }

    pub(crate) fn report_failure(error: &str) {
        let signal: String = error
            .split(':')
            .next()
            .unwrap_or_default()
            .chars()
            .take(80)
            .collect();
        solver::deed("reconcile", XENIA_GUESTS, "held", Some(&signal));
    }
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
fn sync_xenia_guests_routine_typed() -> Result<(), Pid2Error> {
    static RECONCILE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _reconcile = RECONCILE
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-xenia-reconcile-lock-poisoned"))?;
    let (written_at, units) = xenia_reads::blob_guest_units()
        .map_err(|error| Pid2Error::storage(format!("pid2-xenia-register: {error}")))?;
    if units.is_empty() {
        // An absent registration is already disabled.
        return disable_typed(XENIA_GUESTS).map(|_| ());
    }
    // The snapshot's timestamp is stable when multiple jobs see the same input.
    let timestamp = chrono::DateTime::from_timestamp(written_at, 0)
        .ok_or_else(|| Pid2Error::hold("pid2-xenia-register-timestamp-invalid"))?
        .to_rfc3339();
    let actions: Vec<_> = units
        .into_iter()
        .map(|unit| json!({"unit": unit}))
        .collect();
    let envelope = json!({
        "schema": SCHEMA,
        "intent_id": "homeserver-xenia-guests",
        "transition": "enable",
        "version": "1.0.0",
        "timestamp": timestamp,
        "routine": {"routine_id": XENIA_GUESTS, "stages": [
            {"line": "vault-opened", "needs": [{"kind": "await-mount", "path": "/vault"}]},
            {"line": "guests-released", "needs": [{"kind": "await-line", "line": "vault-opened", "value": "true"}],
             "actions": actions}
        ]}
    });
    let bytes = serde_json::to_vec(&envelope).map_err(|error| Pid2Error::runtime(error.to_string()))?;
    enable_typed(&bytes).map(|_| ())
}

/// Save the declared envelope without enabling a paused or new routine.
fn save_envelope_preserving_enabled_typed(raw: &[u8]) -> Result<Value, Pid2Error> {
    register_envelope(raw, false)
}

fn register_envelope(raw: &[u8], activate: bool) -> Result<Value, Pid2Error> {
    let envelope: Value =
        serde_json::from_slice(raw).map_err(|e| Pid2Error::hold(format!("pid2-invalid-json: {e}")))?;
    if envelope.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(Pid2Error::hold(format!(
            "pid2-schema-desync: expected {SCHEMA}, observed {}",
            envelope.get("schema").unwrap_or(&Value::Null)
        )));
    }
    let seat = declared::routine_seat().map_err(Pid2Error::runtime)?;
    let envelope = declared::project(envelope, seat);
    let kernel = seat
        .get("required")
        .and_then(Value::as_array)
        .ok_or_else(|| Pid2Error::hold("pid2-schema-kernel-missing"))?;
    for field in kernel {
        let key = field.as_str().ok_or_else(|| Pid2Error::hold("pid2-schema-kernel-invalid"))?;
        if envelope.get(key).is_none() {
            return Err(Pid2Error::hold(format!("pid2-kernel-missing: {key}")));
        }
    }
    let id = envelope
        .pointer("/routine/routine_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Pid2Error::hold("pid2-routine-id-unavailable"))?;
    let projected = envelope.to_string();
    let _swap_guard = if matches!(id, "nas" | "nas-backup") {
        Some(swap_lease_typed()?)
    } else {
        None
    };
    let _walk = walk_lock()?;
    let action_guard = ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let process_guard = process_action_lock()?;
    let mut db = initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let previous: Option<(bool, Vec<u8>)> = tx
        .query_row(
            "SELECT enabled=1,envelope FROM pid2_registrations WHERE routine_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(Pid2Error::from)?;
    let previous_raw = previous.as_ref().map(|(_, raw)| raw.as_slice());
    let prior = previous_raw
        .map(|raw| declared::stored(raw, seat).map_err(Pid2Error::storage))
        .transpose()?;
    let enabled = activate || previous.as_ref().is_some_and(|(enabled, _)| *enabled);
    let declared_changed = prior.as_ref().is_some_and(|prior| prior != &envelope);
    let changed = if activate {
        tx.execute("INSERT INTO pid2_registrations(routine_id,enabled,envelope,registered_at) VALUES(?1,1,?2,?3) ON CONFLICT(routine_id) DO UPDATE SET enabled=1,envelope=excluded.envelope,registered_at=excluded.registered_at WHERE enabled<>1 OR ?4", params![id, projected.as_bytes(), now(), declared_changed]).map_err(Pid2Error::from)?
    } else {
        tx.execute(
            "INSERT INTO pid2_registrations(routine_id,enabled,envelope,registered_at) VALUES(?1,0,?2,?3)
             ON CONFLICT(routine_id) DO UPDATE SET envelope=excluded.envelope
             WHERE pid2_registrations.envelope<>excluded.envelope",
            params![id, projected.as_bytes(), now()],
        ).map_err(Pid2Error::from)?
    };
    let mut removed_routes = 0;
    if declared_changed {
        tx.execute(
            "DELETE FROM pid2_lines WHERE routine_id=?1 AND state<>'Observed'",
            [id],
        )
        .map_err(Pid2Error::from)?;
        // A formerly observation-only line may now also execute a crossing
        // or action; its old value must not masquerade as completion.
        for stage in envelope
            .pointer("/routine/stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mixed = stage.get("do").is_some_and(Value::is_array)
                || stage.get("until").is_some_and(Value::is_array)
                || stage
                    .get("actions")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            if mixed {
                if let Some(line) = stage.get("line").and_then(Value::as_str) {
                    tx.execute("DELETE FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Observed'",params![id,line]).map_err(Pid2Error::from)?;
                }
            }
        }
        tx.execute("DELETE FROM pid2_attempts WHERE routine_id=?1", [id])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_crossings WHERE routine_id=?1", [id])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_nas_key_latches WHERE routine_id=?1", [id]).map_err(Pid2Error::from)?;
        removed_routes = tx
            .execute("DELETE FROM pid2_route_steps WHERE routine_id=?1", [id])
            .map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_block_removals WHERE routine_id=?1", [id])
            .map_err(Pid2Error::from)?;
    }
    // A remove and re-admit can leave the same envelope. Retire that unit's
    // old program state even then, without rearming other guests' attempts.
    let mut removed_units = if activate && id == XENIA_GUESTS {
        Some(
            REMOVED_XENIA_UNITS
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-xenia-removals-lock-poisoned"))?,
        )
    } else {
        None
    };
    let mut retired_programs = 0;
    if let Some(units) = &removed_units {
        for unit in units.iter() {
            retired_programs += tx
                .execute(
                    "DELETE FROM pid2_programs WHERE routine_id=?1 AND unit=?2 AND scope='system'",
                    params![id, unit],
                )
                .map_err(Pid2Error::from)?;
        }
    }
    let nas_retry = activate && !declared_changed && queue_nas_operator_retries(&tx, id)?;
    tx.commit().map_err(Pid2Error::from)?;
    if let Some(units) = removed_units.as_mut() {
        units.clear();
    }
    drop(removed_units);
    drop(db);
    drop(process_guard);
    drop(action_guard);
    if removed_routes != 0 {
        let _ = crate::stats::poke(crate::stats::IndicatorBlock::Vpn);
    }
    if (activate && changed != 0) || (enabled && declared_changed) || retired_programs != 0 {
        events::notify_routine(id)?;
    }
    if nas_retry {
        events::signal_durable_wakes()?;
    }
    if activate && (changed != 0 || nas_retry) {
        solver::deed("enable", id, "success", None);
    }
    Ok(
        json!({"ok":true,"routine_id":id,"enabled":enabled,"changed":changed!=0 || nas_retry,"readback":status_typed(id)?}),
    )
}

pub(crate) fn disable_typed(id: &str) -> Result<Value, Pid2Error> {
    let _swap_guard = if matches!(id, "nas" | "nas-backup") {
        Some(swap_lease_typed()?)
    } else {
        None
    };
    let _walk = walk_lock()?;
    let action_guard = ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let process_guard = process_action_lock()?;
    let mut db = initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let changed = tx
        .execute(
            "UPDATE pid2_registrations SET enabled=0 WHERE routine_id=?1 AND enabled<>0",
            [id],
        )
        .map_err(Pid2Error::from)?;
    let removed = tx
        .execute("DELETE FROM pid2_route_steps WHERE routine_id=?1", [id])
        .map_err(Pid2Error::from)?;
    tx.execute("DELETE FROM pid2_block_removals WHERE routine_id=?1", [id])
        .map_err(Pid2Error::from)?;
    let mut removed_units = if id == XENIA_GUESTS {
        let units = REMOVED_XENIA_UNITS
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-xenia-removals-lock-poisoned"))?;
        tx.execute("DELETE FROM pid2_programs WHERE routine_id=?1", [id])
            .map_err(Pid2Error::from)?;
        Some(units)
    } else {
        None
    };
    tx.commit().map_err(Pid2Error::from)?;
    if let Some(units) = removed_units.as_mut() {
        units.clear();
    }
    drop(removed_units);
    drop(db);
    drop(process_guard);
    drop(action_guard);
    if removed != 0 {
        let _ = crate::stats::poke(crate::stats::IndicatorBlock::Vpn);
    }
    if changed != 0 {
        events::notify_routine(id)?;
        solver::deed("disable", id, "success", None);
    }
    Ok(json!({"ok":true,"routine_id":id,"changed":changed != 0,"readback":status_typed(id)?}))
}

fn set_routine_program_intent(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    envelope: &Value,
    hold: bool,
) -> Result<usize, Pid2Error> {
    let opted_in: Vec<_> = solver::latching_units(envelope).collect();
    let opted_in = json!(opted_in).to_string();
    let (desired, life) = if hold {
        ("Stop", "Queued")
    } else {
        ("Run", "Waiting")
    };
    // Change intent on both edges, but keep the fall and its transition mark.
    tx.execute("WITH latched AS MATERIALIZED (
            SELECT unit,scope FROM pid2_programs WHERE routine_id=?1 AND life='Failed'
            AND unit IN (SELECT value FROM json_each(?5))
            AND (CASE WHEN json_valid(last_receipt) THEN json_extract(last_receipt,'$.cause') ELSE last_receipt END)=?6
        ) UPDATE pid2_programs SET desired=?2,
            life=CASE WHEN (unit,scope) IN latched THEN life ELSE ?3 END,
            last_receipt=CASE WHEN (unit,scope) IN latched THEN last_receipt ELSE NULL END,
            updated_at=?4 WHERE routine_id=?1 AND (?2='Run' OR desired<>'Stop')",
        params![id,desired,life,now(),opted_in,solver::UNEXPECTED_STOP]).map_err(Pid2Error::from)
}

/// Hold and release serialize with the solver's staff actions.
fn change_hold(id: &str, hold: bool, operator: bool) -> Result<Value, Pid2Error> {
    if id.is_empty() {
        return Err(Pid2Error::bad_request("pid2-routine-id-unavailable"));
    }
    let _walk = walk_lock()?;
    let guard = ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let process_guard = process_action_lock()?;
    let mut db = initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let envelope: Option<Vec<u8>> = tx
        .query_row(
            "SELECT envelope FROM pid2_registrations WHERE routine_id=?1",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Pid2Error::from)?;
    let registered = envelope.is_some();
    let was_held: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",
            [id],
            |r| r.get(0),
        )
        .map_err(Pid2Error::from)?;
    let changed = match (envelope, hold) {
        (None, _) => false,
        (Some(raw), true) => {
            let mut n = tx
                .execute(
                    "INSERT OR IGNORE INTO pid2_holds(routine_id,held_at) VALUES(?1,?2)",
                    params![id, now()],
                )
                .map_err(Pid2Error::from)?;
            let envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
            for action in envelope
                .pointer("/routine/stages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .flat_map(|s| {
                    s.get("actions")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                })
            {
                let Some(unit) = action.get("unit").and_then(Value::as_str) else {
                    continue;
                };
                let scope = solver::unit_scope(unit)?;
                n+=tx.execute("INSERT OR IGNORE INTO pid2_programs(unit,scope,routine_id,desired,life,updated_at) VALUES(?1,?2,?3,'Stop','Queued',?4)",params![unit,scope,id,now()]).map_err(Pid2Error::from)?;
            }
            n += set_routine_program_intent(&tx, id, &envelope, true)?;
            n != 0
        }
        (Some(raw), false) => {
            let n = tx
                .execute("DELETE FROM pid2_holds WHERE routine_id=?1", [id])
                .map_err(Pid2Error::from)?;
            if n != 0 {
                let envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
                tx.execute("DELETE FROM pid2_lines WHERE routine_id=?1", [id])
                    .map_err(Pid2Error::from)?;
                tx.execute("DELETE FROM pid2_completed WHERE routine_id=?1", [id])
                    .map_err(Pid2Error::from)?;
                tx.execute("DELETE FROM pid2_attempts WHERE routine_id=?1", [id])
                    .map_err(Pid2Error::from)?;
                tx.execute("DELETE FROM pid2_nas_key_latches WHERE routine_id=?1", [id]).map_err(Pid2Error::from)?;
                tx.execute("DELETE FROM pid2_elections WHERE routine_id=?1", [id])
                    .map_err(Pid2Error::from)?;
                tx.execute("DELETE FROM pid2_crossings WHERE routine_id=?1", [id])
                    .map_err(Pid2Error::from)?;
                set_routine_program_intent(&tx, id, &envelope, false)?;
            }
            n != 0
        }
    };
    let nas_retry = operator && !hold && registered && !was_held && queue_nas_operator_retries(&tx, id)?;
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    drop(process_guard);
    drop(guard);
    if changed {
        events::notify_routine(id)?;
    }
    if nas_retry {
        events::signal_durable_wakes()?;
    }
    if changed || nas_retry {
        solver::deed(if hold { "hold" } else { "release" }, id, "success", None);
    }
    Ok(
        json!({"ok":true,"routine_id":id,"held":hold && registered,"changed":changed || nas_retry,"acquired":hold && registered && !was_held}),
    )
}
pub(crate) fn hold_typed(id: &str) -> Result<Value, Pid2Error> {
    let _swap_guard = if matches!(id, "nas" | "nas-backup") {
        Some(swap_lease_typed()?)
    } else {
        None
    };
    change_hold(id, true, true)
}
fn hold_from_swap_typed(id: &str) -> Result<Value, Pid2Error> {
    change_hold(id, true, false)
}
pub(crate) fn release_typed(id: &str) -> Result<Value, Pid2Error> {
    let _swap_guard = if matches!(id, "nas" | "nas-backup") {
        Some(swap_lease_typed()?)
    } else {
        None
    };
    change_hold(id, false, true)
}
fn release_from_swap_typed(id: &str) -> Result<Value, Pid2Error> {
    change_hold(id, false, false)
}
fn held_at(db: &rusqlite::Connection, id: &str) -> Result<Option<i64>, Pid2Error> {
    if !table_exists(db, "pid2_holds")? {
        return Ok(None);
    }
    db.query_row(
        "SELECT held_at FROM pid2_holds WHERE routine_id=?1",
        [id],
        |r| r.get(0),
    )
    .optional()
    .map_err(Pid2Error::from)
}

pub fn list() -> Result<Value, Pid2Error> {
    let Some(db) = read_db()? else {
        return Ok(json!({"registrations":[],"programs":[]}));
    };
    if !table_exists(&db, "pid2_registrations")? {
        return Ok(json!({"registrations":[],"programs":[]}));
    }
    let mut q = db.prepare("SELECT routine_id,enabled,envelope,registered_at FROM pid2_registrations ORDER BY routine_id").map_err(Pid2Error::from)?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, bool>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(Pid2Error::from)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, enabled, raw, at) = row.map_err(Pid2Error::from)?;
        let (envelope, raw_envelope) = declared::echo(&raw).map_err(Pid2Error::storage)?;
        let hold = held_at(&db, &id)?;
        out.push(json!({"routine_id":id,"enabled":enabled,"registered_at":at,"held":hold.is_some(),"held_at":hold,"envelope":envelope,"raw_envelope":raw_envelope}));
    }
    drop(q);
    let mut programs = Vec::new();
    if table_exists(&db, "pid2_programs")? {
        let mut query=db.prepare("SELECT unit,scope,routine_id,desired,life,last_receipt,updated_at FROM pid2_programs ORDER BY unit,scope,routine_id").map_err(Pid2Error::from)?;
        let rows=query.query_map([],|r|Ok(json!({"unit":r.get::<_,String>(0)?,"scope":r.get::<_,String>(1)?,"routine_id":r.get::<_,String>(2)?,"desired":r.get::<_,String>(3)?,"life":r.get::<_,String>(4)?,"last_receipt":r.get::<_,Option<String>>(5)?,"updated_at":r.get::<_,i64>(6)?}))).map_err(Pid2Error::from)?;
        for row in rows {
            programs.push(row.map_err(Pid2Error::from)?);
        }
    }
    drop(db);
    observe_programs(&mut programs);
    Ok(json!({"registrations":out,"programs":programs}))
}

fn read_db() -> Result<Option<rusqlite::Connection>, Pid2Error> {
    let path = crate::stats::db_path();
    if !path.exists() {
        return Ok(None);
    }
    rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map(Some)
        .map_err(Pid2Error::from)
}

fn table_exists(db: &rusqlite::Connection, name: &str) -> Result<bool, Pid2Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |row| row.get(0),
    )
    .map_err(Pid2Error::from)
}

pub(crate) fn status_typed(id: &str) -> Result<Value, Pid2Error> {
    let Some(db) = read_db()? else {
        return Ok(json!({"registration":null,"lines":[],"programs":[]}));
    };
    if !table_exists(&db, "pid2_registrations")? {
        return Ok(json!({"registration":null,"lines":[],"programs":[]}));
    }
    let stored: Option<(String,bool,Vec<u8>,i64)> = db.query_row("SELECT routine_id,enabled,envelope,registered_at FROM pid2_registrations WHERE routine_id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(Pid2Error::from)?;
    let registration = match stored {
        None => None,
        Some((name, enabled, raw, registered_at)) => {
            let (envelope, raw_envelope) = declared::echo(&raw).map_err(Pid2Error::storage)?;
            Some(
                json!({"routine_id":name,"enabled":enabled,"registered_at":registered_at,"envelope":envelope,"raw_envelope":raw_envelope}),
            )
        }
    };
    let hold = held_at(&db, id)?;
    if !table_exists(&db, "pid2_lines")? || !table_exists(&db, "pid2_programs")? {
        return Ok(
            json!({"registration":registration,"held":hold.is_some(),"held_at":hold,"lines":[],"programs":[]}),
        );
    }
    let mut lines = Vec::new();
    let mut statement = db.prepare("SELECT routine_id,line,value,state,observed_at,reason FROM pid2_lines WHERE routine_id=?1 ORDER BY line").map_err(Pid2Error::from)?;
    let rows = statement.query_map([id], |r| Ok(json!({"routine_id":r.get::<_,String>(0)?, "line":r.get::<_,String>(1)?, "value":r.get::<_,Option<String>>(2)?, "state":r.get::<_,String>(3)?, "observed_at":r.get::<_,i64>(4)?, "reason":r.get::<_,Option<String>>(5)?}))).map_err(Pid2Error::from)?;
    for row in rows {
        lines.push(row.map_err(Pid2Error::from)?);
    }
    drop(statement);
    let mut programs = Vec::new();
    let mut statement = db.prepare("SELECT unit,scope,routine_id,desired,life,last_receipt,updated_at FROM pid2_programs WHERE routine_id=?1 ORDER BY unit,scope,routine_id").map_err(Pid2Error::from)?;
    let rows = statement.query_map([id], |r| Ok(json!({"unit":r.get::<_,String>(0)?, "scope":r.get::<_,String>(1)?, "routine_id":r.get::<_,String>(2)?, "desired":r.get::<_,String>(3)?, "life":r.get::<_,String>(4)?, "last_receipt":r.get::<_,Option<String>>(5)?, "updated_at":r.get::<_,i64>(6)?}))).map_err(Pid2Error::from)?;
    for row in rows {
        programs.push(row.map_err(Pid2Error::from)?);
    }
    drop(statement);
    drop(db);
    observe_programs(&mut programs);
    Ok(
        json!({"registration":registration,"held":hold.is_some(),"held_at":hold,"lines":lines,"programs":programs}),
    )
}

fn observe_programs(programs: &mut [Value]) {
    for entry in programs {
        let unit = entry["unit"].as_str().unwrap_or("");
        let scope = entry["scope"].as_str().unwrap_or("");
        let observed = match solver::unit_status(unit, scope) {
            Ok(value) => json!({"observed":true,"readback":value.get("readback").cloned()}),
            Err(signal) => json!({"observed":false,"firstMissingSignal":signal.as_str()}),
        };
        entry["systemd"] = observed;
    }
}

pub fn request_unit(action: &str, unit: &str) -> Result<Value, Pid2Error> {
    let seat = crate::protocol::schema::declaration(SCHEMA).ok_or_else(|| Pid2Error::runtime("pid2-schema-seat-missing"))?;
    let entry = seat
        .get("unit_enum")
        .and_then(Value::as_array)
        .and_then(|units| {
            units
                .iter()
                .find(|entry| entry.get("unit").and_then(Value::as_str) == Some(unit))
        })
        .ok_or_else(|| Pid2Error::hold("pid2-unit-not-declared"))?;
    if entry.get("observe_only").and_then(Value::as_bool) == Some(true) {
        return Err(Pid2Error::hold("pid2-unit-observe-only"));
    }
    let scope = entry
        .get("scope")
        .and_then(Value::as_str)
        .ok_or_else(|| Pid2Error::hold("pid2-unit-scope-missing"))?;
    let (desired, life) = match action {
        "start" => ("Run", "Queued"),
        "stop" => ("Stop", "Queued"),
        "restart" => ("Run", "Stopping"),
        _ => return Err(Pid2Error::hold("pid2-action-unknown")),
    };
    let _walk = walk_lock()?;
    let action_guard = ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let process_guard = process_action_lock()?;
    let db = initialized_db()?;
    let mut after = String::new();
    let mut owner: Option<String> = None;
    loop {
        let row: Option<(String,Vec<u8>)> = db.query_row("SELECT routine_id,envelope FROM pid2_registrations WHERE routine_id>?1 ORDER BY routine_id LIMIT 1", [&after], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(Pid2Error::from)?;
        let Some((id, raw)) = row else {
            break;
        };
        after = id.clone();
        let value: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        let contains = value
            .pointer("/routine/stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|s| {
                s.get("actions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .any(|a| a.get("unit").and_then(Value::as_str) == Some(unit));
        if contains {
            if owner.is_some() {
                return Err(Pid2Error::hold("pid2-unit-registration-ambiguous"));
            }
            owner = Some(id);
        }
    }
    let routine_id = owner.ok_or_else(|| Pid2Error::hold("pid2-unit-not-registered"))?;
    let is_held: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",
            [&routine_id],
            |r| r.get(0),
        )
        .map_err(Pid2Error::from)?;
    // Release is contractually a re-walk with Run intent; do not acknowledge
    // a Stop during the hold only to silently overwrite it on release.
    if is_held {
        return Err(Pid2Error::hold("pid2-routine-held"));
    }
    let changed=db.execute("INSERT INTO pid2_programs(unit,scope,routine_id,desired,life,updated_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(unit,scope,routine_id) DO UPDATE SET desired=excluded.desired,life=excluded.life,last_receipt=NULL,updated_at=excluded.updated_at WHERE pid2_programs.desired IS NOT excluded.desired OR pid2_programs.life IS NOT excluded.life OR pid2_programs.last_receipt IS NOT NULL", params![unit,scope,routine_id,desired,life,now()]).map_err(Pid2Error::from)?;
    drop(db);
    drop(process_guard);
    drop(action_guard);
    if changed != 0 {
        events::notify_unit(scope, unit)?;
        solver::deed(action, unit, "queued", None);
    }
    Ok(
        json!({"ok":true,"unit":unit,"scope":scope,"desired":desired,"life":life,"readback":status_typed(unit)?}),
    )
}

// Compatibility for callers outside PID 2. Internal and PID 2 HTTP callers use the typed seats.
pub fn enable(raw: &[u8]) -> Result<Value, String> {
    enable_typed(raw).map_err(String::from)
}

pub fn status(id: &str) -> Result<Value, String> {
    status_typed(id).map_err(String::from)
}

pub fn disable(id: &str) -> Result<Value, String> {
    disable_typed(id).map_err(String::from)
}

pub fn hold(id: &str) -> Result<Value, String> {
    hold_typed(id).map_err(String::from)
}

pub fn release(id: &str) -> Result<Value, String> {
    release_typed(id).map_err(String::from)
}

pub(crate) fn hold_from_swap(id: &str) -> Result<Value, String> {
    hold_from_swap_typed(id).map_err(String::from)
}

pub(crate) fn release_from_swap(id: &str) -> Result<Value, String> {
    release_from_swap_typed(id).map_err(String::from)
}

pub fn save_envelope_preserving_enabled(raw: &[u8]) -> Result<Value, String> {
    save_envelope_preserving_enabled_typed(raw).map_err(String::from)
}

#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub fn sync_xenia_guests_routine() -> Result<(), String> {
    sync_xenia_guests_routine_typed().map_err(String::from)
}

pub(crate) fn swap_lease() -> Result<std::fs::File, String> {
    swap_lease_typed().map_err(String::from)
}

mod unit_control;

#[cfg(all(leaf_pid2, any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
)))]
pub(crate) mod xenia_reads;