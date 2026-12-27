//! One disk collector beside CPU telemetry; HTTP only clones held state.
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

const BACKSTOP: Duration = Duration::from_secs(60);
const RETRY_MIN: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(30);
const UNAVAILABLE: &str = "caduceus-disk-census-unavailable";

struct State {
    latest: Option<Value>,
    generation: u64,
    // A hydrated snapshot or a failed pass has no fresh generation.
    fresh_generation: Option<u64>,
    degraded: bool,
}
static STATE: Mutex<State> = Mutex::new(State {
    latest: None,
    generation: 0,
    fresh_generation: None,
    degraded: false,
});

struct EventFdState {
    fd: Option<OwnedFd>,
    retry_at: Option<Instant>,
    backoff: Duration,
}
static EVENT_FD: Mutex<EventFdState> = Mutex::new(EventFdState {
    fd: None,
    retry_at: None,
    backoff: RETRY_MIN,
});
static START: Once = Once::new();

pub(crate) fn current() -> Result<Value, String> {
    let state = STATE.lock().map_err(|_| UNAVAILABLE.to_owned())?;
    let mut value = state.latest.clone().ok_or(UNAVAILABLE)?;
    value["stale"] = Value::Bool(
        state.degraded || state.fresh_generation != Some(state.generation),
    );
    Ok(value)
}

/// Called only after a dispatched disk action succeeds. No I/O or lazy startup.
pub(crate) fn request_refresh() {
    // Lock order is STATE, then EVENT_FD. The collector never holds EVENT_FD
    // while acquiring STATE, and poll owns a duplicate rather than this fd.
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    state.generation = state.generation.wrapping_add(1);
    let mut event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    match event.fd.as_ref() {
        Some(fd) => {
            if let Err(error) = signal_event_fd(fd.as_raw_fd()) {
                event.fd = None;
                schedule_eventfd_retry(&mut event, Instant::now());
                state.degraded = true;
                eprintln!("{UNAVAILABLE}: refresh wake: {error}");
            }
        }
        None => state.degraded = true,
    }
}

pub(super) fn start() {
    START.call_once(|| {
        // Eventfd creation belongs to the persistent collector loop so a
        // startup failure cannot permanently disable collection.
        if let Err(error) = std::thread::Builder::new()
            .name("caduceus-disk-census".into())
            .spawn(collect_loop)
        {
            eprintln!("{UNAVAILABLE}: {error}");
        }
    });
}

fn open() -> Result<&'static Mutex<Connection>, String> {
    let database = super::open_db()?;
    let connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS disk_census_devices (
            device TEXT NOT NULL, mount TEXT NOT NULL, position INTEGER NOT NULL,
            row TEXT NOT NULL, PRIMARY KEY(device,mount));
         CREATE TABLE IF NOT EXISTS disk_census_block_devices (
            major INTEGER NOT NULL, minor INTEGER NOT NULL, row TEXT NOT NULL,
            PRIMARY KEY(major,minor));
         CREATE TABLE IF NOT EXISTS disk_census_mounts (
            mount_ns TEXT NOT NULL, mount_id INTEGER NOT NULL, row TEXT NOT NULL,
            PRIMARY KEY(mount_ns,mount_id));
         CREATE TABLE IF NOT EXISTS disk_census_relationships (
            parent_major INTEGER NOT NULL, parent_minor INTEGER NOT NULL,
            child_major INTEGER NOT NULL, child_minor INTEGER NOT NULL, kind TEXT NOT NULL,
            PRIMARY KEY(parent_major,parent_minor,child_major,child_minor));
         CREATE TABLE IF NOT EXISTS disk_census_snapshot (
            id INTEGER PRIMARY KEY CHECK(id=1), envelope TEXT NOT NULL);",
        )
        .map_err(|error| error.to_string())?;
    drop(connection);
    Ok(database)
}

fn hydrate(database: &Mutex<Connection>) -> Result<Option<Value>, String> {
    let mut connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = connection
        .transaction()
        .map_err(|error| error.to_string())?;
    let envelope: Option<String> = tx
        .query_row(
            "SELECT envelope FROM disk_census_snapshot WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let Some(envelope) = envelope else {
        return Ok(None);
    };
    let value = hydrate_envelope(&tx, &envelope)?;
    tx.commit().map_err(|error| error.to_string())?;
    Ok(Some(value))
}

fn hydrate_envelope(tx: &rusqlite::Transaction<'_>, envelope: &str) -> Result<Value, String> {
    let mut value: Value = serde_json::from_str(envelope).map_err(|error| error.to_string())?;
    if !value.is_object() {
        return Err(UNAVAILABLE.to_owned());
    }
    // Older snapshots kept devices only in disk_census_devices and omitted
    // the normalized arrays introduced by this format.
    if value.get("devices").and_then(Value::as_array).is_none() {
        value["devices"] = Value::Array(read_legacy_devices(tx)?);
    }
    if value.get("blockDevices").and_then(Value::as_array).is_none() {
        value["blockDevices"] = Value::Array(read_block_device_rows(tx)?);
    }
    if value.get("mounts").and_then(Value::as_array).is_none() {
        value["mounts"] = Value::Array(read_mount_rows(tx)?);
    }
    if value.get("relationships").and_then(Value::as_array).is_none() {
        value["relationships"] = Value::Array(read_relationship_rows(tx)?);
    }
    value
        .as_object_mut()
        .ok_or(UNAVAILABLE)?
        .entry("observedAt")
        .or_insert(Value::Null);
    Ok(value)
}

fn read_legacy_devices(tx: &rusqlite::Transaction<'_>) -> Result<Vec<Value>, String> {
    let mut statement = tx
        .prepare("SELECT row FROM disk_census_devices ORDER BY position")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.map(|row| {
        let row = row.map_err(|error| error.to_string())?;
        serde_json::from_str::<Value>(&row).map_err(|error| error.to_string())
    })
    .collect()
}

fn read_block_device_rows(tx: &rusqlite::Transaction<'_>) -> Result<Vec<Value>, String> {
    let mut statement = tx
        .prepare("SELECT row FROM disk_census_block_devices ORDER BY major,minor")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.map(|row| {
        let row = row.map_err(|error| error.to_string())?;
        serde_json::from_str::<Value>(&row).map_err(|error| error.to_string())
    })
    .collect()
}

fn read_mount_rows(tx: &rusqlite::Transaction<'_>) -> Result<Vec<Value>, String> {
    let mut statement = tx
        .prepare("SELECT row FROM disk_census_mounts ORDER BY mount_ns,mount_id")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.map(|row| {
        let row = row.map_err(|error| error.to_string())?;
        serde_json::from_str::<Value>(&row).map_err(|error| error.to_string())
    })
    .collect()
}

fn read_relationship_rows(tx: &rusqlite::Transaction<'_>) -> Result<Vec<Value>, String> {
    let mut statement = tx
        .prepare(
            "SELECT parent_major,parent_minor,child_major,child_minor,kind
             FROM disk_census_relationships
             ORDER BY parent_major,parent_minor,child_major,child_minor",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|error| error.to_string())?;
    rows.map(|row| {
        let (parent_major, parent_minor, child_major, child_minor, kind) =
            row.map_err(|error| error.to_string())?;
        Ok(serde_json::json!({
            "parentMajor": parent_major,
            "parentMinor": parent_minor,
            "childMajor": child_major,
            "childMinor": child_minor,
            "kind": kind
        }))
    })
    .collect()
}

type BlockDeviceMap = BTreeMap<(i64, i64), String>;
type MountMap = BTreeMap<(String, i64), String>;
type RelationshipKey = (i64, i64, i64, i64);
type RelationshipMap = BTreeMap<RelationshipKey, String>;

fn required_i64(row: &Value, field: &str) -> Result<i64, String> {
    row.get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("{UNAVAILABLE}: invalid {field}"))
}

fn required_string(row: &Value, field: &str) -> Result<String, String> {
    row.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{UNAVAILABLE}: invalid {field}"))
}

fn array_field<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], String> {
    match value.get(field) {
        Some(Value::Array(rows)) => Ok(rows),
        None => Ok(&[]),
        _ => Err(format!("{UNAVAILABLE}: invalid {field}")),
    }
}

fn complete_envelope(value: &Value) -> Result<Value, String> {
    let mut value = value.clone();
    let fields = value.as_object_mut().ok_or(UNAVAILABLE)?;
    if !fields.get("devices").is_some_and(Value::is_array) {
        return Err(format!("{UNAVAILABLE}: invalid devices"));
    }
    for field in ["blockDevices", "mounts", "relationships"] {
        if !fields.contains_key(field) {
            fields.insert(field.into(), Value::Array(Vec::new()));
        } else if !fields.get(field).is_some_and(Value::is_array) {
            return Err(format!("{UNAVAILABLE}: invalid {field}"));
        }
    }
    Ok(value)
}

fn desired_block_devices(value: &Value) -> Result<BlockDeviceMap, String> {
    let mut desired = BlockDeviceMap::new();
    for row in array_field(value, "blockDevices")? {
        let key = (required_i64(row, "major")?, required_i64(row, "minor")?);
        if desired.insert(key, row.to_string()).is_some() {
            return Err("caduceus-disk-census-duplicate-block-device-identity".into());
        }
    }
    Ok(desired)
}

fn desired_mounts(value: &Value) -> Result<MountMap, String> {
    let mut desired = MountMap::new();
    for row in array_field(value, "mounts")? {
        let key = (
            required_string(row, "mountNs")?,
            required_i64(row, "mountId")?,
        );
        if desired.insert(key, row.to_string()).is_some() {
            return Err("caduceus-disk-census-duplicate-mount-identity".into());
        }
    }
    Ok(desired)
}

fn desired_relationships(value: &Value) -> Result<RelationshipMap, String> {
    let mut desired = RelationshipMap::new();
    for row in array_field(value, "relationships")? {
        let key = (
            required_i64(row, "parentMajor")?,
            required_i64(row, "parentMinor")?,
            required_i64(row, "childMajor")?,
            required_i64(row, "childMinor")?,
        );
        if desired.insert(key, required_string(row, "kind")?).is_some() {
            return Err("caduceus-disk-census-duplicate-relationship-identity".into());
        }
    }
    Ok(desired)
}

fn read_block_device_map(tx: &rusqlite::Transaction<'_>) -> Result<BlockDeviceMap, String> {
    let mut statement = tx
        .prepare("SELECT major,minor,row FROM disk_census_block_devices")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                (row.get::<_, i64>(0)?, row.get::<_, i64>(1)?),
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<_, _>>()
        .map_err(|error| error.to_string())
}

fn read_mount_map(tx: &rusqlite::Transaction<'_>) -> Result<MountMap, String> {
    let mut statement = tx
        .prepare("SELECT mount_ns,mount_id,row FROM disk_census_mounts")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                (row.get::<_, String>(0)?, row.get::<_, i64>(1)?),
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<_, _>>()
        .map_err(|error| error.to_string())
}

fn read_relationship_map(tx: &rusqlite::Transaction<'_>) -> Result<RelationshipMap, String> {
    let mut statement = tx
        .prepare(
            "SELECT parent_major,parent_minor,child_major,child_minor,kind
             FROM disk_census_relationships",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                (
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ),
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<_, _>>()
        .map_err(|error| error.to_string())
}

fn without_observed_at(value: &Value) -> Result<Value, String> {
    let mut value = value.clone();
    value
        .as_object_mut()
        .ok_or(UNAVAILABLE)?
        .remove("observedAt");
    Ok(value)
}

fn schedule_eventfd_retry(event: &mut EventFdState, now: Instant) {
    event.retry_at = Some(now + event.backoff);
    event.backoff = event.backoff.saturating_mul(2).min(RETRY_MAX);
}

fn persist(database: &Mutex<Connection>, value: &Value) -> Result<(), String> {
    let value = complete_envelope(value)?;
    let desired_block_devices = desired_block_devices(&value)?;
    let desired_mounts = desired_mounts(&value)?;
    let desired_relationships = desired_relationships(&value)?;
    let comparable = without_observed_at(&value)?;
    let mut connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = connection
        .transaction()
        .map_err(|error| error.to_string())?;

    let previous_envelope: Option<String> = tx
        .query_row(
            "SELECT envelope FROM disk_census_snapshot WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let previous_value = previous_envelope
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
        .map_err(|error| error.to_string())?;
    let snapshot_unchanged = previous_value
        .as_ref()
        .map(without_observed_at)
        .transpose()?
        .as_ref()
        == Some(&comparable);

    let previous_block_devices = read_block_device_map(&tx)?;
    let previous_mounts = read_mount_map(&tx)?;
    let previous_relationships = read_relationship_map(&tx)?;
    let rows_unchanged = previous_block_devices == desired_block_devices
        && previous_mounts == desired_mounts
        && previous_relationships == desired_relationships;

    // observedAt changes on every collection; all four arrays and the rest of
    // the envelope must remain equal before a pass can avoid database writes.
    if snapshot_unchanged && rows_unchanged {
        return tx.commit().map_err(|error| error.to_string());
    }

    for (key, _) in &previous_block_devices {
        if !desired_block_devices.contains_key(key) {
            tx.execute(
                "DELETE FROM disk_census_block_devices WHERE major=?1 AND minor=?2",
                params![key.0, key.1],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, row) in &desired_block_devices {
        if previous_block_devices.get(key) != Some(row) {
            tx.execute(
                "INSERT INTO disk_census_block_devices(major,minor,row) VALUES(?1,?2,?3)
                 ON CONFLICT(major,minor) DO UPDATE SET row=excluded.row",
                params![key.0, key.1, row],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, _) in &previous_mounts {
        if !desired_mounts.contains_key(key) {
            tx.execute(
                "DELETE FROM disk_census_mounts WHERE mount_ns=?1 AND mount_id=?2",
                params![key.0, key.1],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, row) in &desired_mounts {
        if previous_mounts.get(key) != Some(row) {
            tx.execute(
                "INSERT INTO disk_census_mounts(mount_ns,mount_id,row) VALUES(?1,?2,?3)
                 ON CONFLICT(mount_ns,mount_id) DO UPDATE SET row=excluded.row",
                params![key.0, key.1, row],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, _) in &previous_relationships {
        if !desired_relationships.contains_key(key) {
            tx.execute(
                "DELETE FROM disk_census_relationships
                 WHERE parent_major=?1 AND parent_minor=?2 AND child_major=?3 AND child_minor=?4",
                params![key.0, key.1, key.2, key.3],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, kind) in &desired_relationships {
        if previous_relationships.get(key) != Some(kind) {
            tx.execute(
                "INSERT INTO disk_census_relationships
                 (parent_major,parent_minor,child_major,child_minor,kind) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(parent_major,parent_minor,child_major,child_minor)
                 DO UPDATE SET kind=excluded.kind",
                params![key.0, key.1, key.2, key.3, kind],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    if !snapshot_unchanged {
        tx.execute(
            "INSERT INTO disk_census_snapshot(id,envelope) VALUES(1,?1)
             ON CONFLICT(id) DO UPDATE SET envelope=excluded.envelope",
            [value.to_string()],
        )
        .map_err(|error| error.to_string())?;
    }
    tx.commit().map_err(|error| error.to_string())
}

fn persist_if_changed(
    database: &Mutex<Connection>,
    value: &Value,
    last_persisted: &mut Option<Value>,
) -> Result<(), String> {
    let comparable = without_observed_at(value)?;
    if last_persisted.as_ref() == Some(&comparable) {
        return Ok(());
    }

    // The marker describes committed database state, never just collected state.
    persist(database, value)?;
    *last_persisted = Some(comparable);
    Ok(())
}

fn collect_loop() {
    let mut watchers = Watchers::new();
    let mut database = None;
    let mut hydrated = false;
    // Starts empty so the first pass reconciles the database, including cold start.
    let mut last_persisted = None;

    loop {
        watchers.ensure();
        ensure_eventfd();
        sync_degraded(watchers.healthy());
        let generation = generation_snapshot();

        if database.is_none() {
            match open() {
                Ok(db) => database = Some(db),
                Err(error) => eprintln!("{UNAVAILABLE}: database: {error}"),
            }
        }
        if !hydrated {
            if let Some(db) = database {
                hydrated = true;
                match hydrate(db) {
                    Ok(Some(snapshot)) => {
                        let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
                        // Hydration never satisfies a refresh, even one requested during startup.
                        state.latest = Some(snapshot);
                    }
                    Ok(None) => {}
                    Err(error) => eprintln!("{UNAVAILABLE}: hydration: {error}"),
                }
            }
        }
        let result = crate::routes::leaf_storage_disk_census::collect_json().and_then(|mut value| {
            value["observedAt"] = Value::String(
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            );
            complete_envelope(&value)
        });
        let result = match result {
            Ok(value) => {
                if let Some(db) = database {
                    if let Err(error) = persist_if_changed(db, &value, &mut last_persisted) {
                        eprintln!("{UNAVAILABLE}: persistence: {error}");
                    }
                }
                Ok(value)
            }
            Err(error) => Err(error),
        };
        let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
        match result {
            Ok(value) => {
                state.latest = Some(value);
                state.fresh_generation = Some(generation);
            }
            Err(error) => {
                state.fresh_generation = None;
                eprintln!("{UNAVAILABLE}: {error}");
            }
        }
        let refresh_during_collection = state.generation != generation;
        drop(state);
        if refresh_during_collection {
            continue;
        }

        let backstop = Instant::now() + BACKSTOP;
        match wait_for_activity(&mut watchers, backstop, generation) {
            WaitOutcome::Refresh | WaitOutcome::Backstop => {}
        }
    }
}

fn create_eventfd() -> io::Result<OwnedFd> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn ensure_eventfd() {
    let now = Instant::now();
    let mut event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    if event.fd.is_some() || event.retry_at.is_some_and(|retry_at| now < retry_at) {
        return;
    }
    match create_eventfd() {
        Ok(fd) => {
            event.fd = Some(fd);
            event.retry_at = None;
        }
        Err(error) => {
            schedule_eventfd_retry(&mut event, now);
            eprintln!("{UNAVAILABLE}: eventfd create: {error}");
        }
    }
}

fn eventfd_retry_at() -> Option<Instant> {
    EVENT_FD
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .retry_at
}

fn sync_degraded(watchers_ready: bool) {
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    let event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    let degraded = event.fd.is_none() || !watchers_ready;
    if state.degraded != degraded {
        state.degraded = degraded;
        state.generation = state.generation.wrapping_add(1);
    }
}

fn generation_snapshot() -> u64 {
    // request_refresh increments the generation and writes under STATE then
    // EVENT_FD. Draining under those same locks cannot lose a concurrent wake.
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    let mut event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(fd) = event.fd.as_ref() {
        if let Err(error) = drain_eventfd(fd.as_raw_fd()) {
            event.fd = None;
            schedule_eventfd_retry(&mut event, Instant::now());
            state.degraded = true;
            eprintln!("{UNAVAILABLE}: eventfd read: {error}");
        }
    }
    state.generation
}

fn duplicate_eventfd() -> io::Result<Option<OwnedFd>> {
    let event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    let Some(fd) = event.fd.as_ref() else {
        return Ok(None);
    };
    let duplicate = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(duplicate) }))
}

fn fail_eventfd(error: io::Error) {
    // Keep the global lock order used by request_refresh and generation_snapshot.
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    let mut event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
    if event.fd.take().is_some() {
        schedule_eventfd_retry(&mut event, Instant::now());
    }
    if !state.degraded {
        state.degraded = true;
        state.generation = state.generation.wrapping_add(1);
    }
    eprintln!("{UNAVAILABLE}: eventfd failure: {error}");
}

fn signal_event_fd(event_fd: RawFd) -> io::Result<()> {
    let value = 1u64.to_ne_bytes();
    loop {
        let written = unsafe { libc::write(event_fd, value.as_ptr().cast(), value.len()) };
        if written == value.len() as isize {
            return Ok(());
        }
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // A saturated eventfd is already readable, so the wake is pending.
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short eventfd write",
        ));
    }
}

fn drain_eventfd(event_fd: RawFd) -> io::Result<()> {
    let mut value = [0u8; std::mem::size_of::<u64>()];
    loop {
        let count = unsafe { libc::read(event_fd, value.as_mut_ptr().cast(), value.len()) };
        if count == value.len() as isize {
            continue;
        }
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short eventfd read",
        ));
    }
}

struct Watchers {
    uevent: Option<OwnedFd>,
    mountinfo: Option<File>,
    uevent_retry_at: Instant,
    mountinfo_retry_at: Instant,
    uevent_backoff: Duration,
    mountinfo_backoff: Duration,
}

impl Watchers {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            uevent: None,
            mountinfo: None,
            uevent_retry_at: now,
            mountinfo_retry_at: now,
            uevent_backoff: RETRY_MIN,
            mountinfo_backoff: RETRY_MIN,
        }
    }

    fn ensure(&mut self) {
        let now = Instant::now();
        if self.uevent.is_none() && now >= self.uevent_retry_at {
            match uevent_socket() {
                Ok(socket) => {
                    self.uevent = Some(socket);
                }
                Err(error) => self.fail_uevent(error),
            }
        }
        if self.mountinfo.is_none() && now >= self.mountinfo_retry_at {
            match open_mountinfo() {
                Ok(file) => {
                    self.mountinfo = Some(file);
                }
                Err(error) => self.fail_mountinfo(error),
            }
        }
    }

    fn fail_uevent(&mut self, error: io::Error) {
        self.uevent = None;
        eprintln!("{UNAVAILABLE}: block uevent watch: {error}");
        self.uevent_retry_at = Instant::now() + self.uevent_backoff;
        self.uevent_backoff = self.uevent_backoff.saturating_mul(2).min(RETRY_MAX);
    }

    fn fail_mountinfo(&mut self, error: io::Error) {
        self.mountinfo = None;
        eprintln!("{UNAVAILABLE}: mountinfo watch: {error}");
        self.mountinfo_retry_at = Instant::now() + self.mountinfo_backoff;
        self.mountinfo_backoff = self.mountinfo_backoff.saturating_mul(2).min(RETRY_MAX);
    }

    fn healthy(&self) -> bool {
        self.uevent.is_some() && self.mountinfo.is_some()
    }

    fn next_retry_at(&self) -> Option<Instant> {
        match (self.uevent.is_none(), self.mountinfo.is_none()) {
            (true, true) => Some(self.uevent_retry_at.min(self.mountinfo_retry_at)),
            (true, false) => Some(self.uevent_retry_at),
            (false, true) => Some(self.mountinfo_retry_at),
            (false, false) => None,
        }
    }
}

fn uevent_socket() -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    // Group 2 is the libudev monitor multicast group used by PID 2.
    address.nl_groups = 2;
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn open_mountinfo() -> io::Result<File> {
    let mut file = File::open("/proc/self/mountinfo")?;
    drain_mountinfo(&mut file)?;
    Ok(file)
}

fn drain_mountinfo(file: &mut File) -> io::Result<()> {
    if unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = [0u8; 8192];
    loop {
        let count = unsafe {
            libc::read(
                file.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if count > 0 {
            continue;
        }
        if count == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

#[derive(Clone, Copy)]
enum WaitOutcome {
    Refresh,
    Backstop,
}

fn generation_changed(generation: u64) -> bool {
    STATE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .generation
        != generation
}

fn wait_for_activity(
    watchers: &mut Watchers,
    backstop: Instant,
    generation: u64,
) -> WaitOutcome {
    loop {
        watchers.ensure();
        ensure_eventfd();
        sync_degraded(watchers.healthy());
        if generation_changed(generation) {
            return WaitOutcome::Refresh;
        }

        let now = Instant::now();
        if now >= backstop {
            return WaitOutcome::Backstop;
        }
        let mut deadline = watchers.next_retry_at().map_or(backstop, |retry| retry.min(backstop));
        if let Some(retry) = eventfd_retry_at() {
            deadline = deadline.min(retry);
        }
        let remaining = deadline.saturating_duration_since(now);
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;

        let event_poll_fd = match duplicate_eventfd() {
            Ok(fd) => fd,
            Err(error) => {
                fail_eventfd(error);
                return WaitOutcome::Refresh;
            }
        };
        let mut descriptors = Vec::with_capacity(3);
        let event_index = event_poll_fd.as_ref().map(|fd| {
            descriptors.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            descriptors.len() - 1
        });
        let uevent_index = watchers.uevent.as_ref().map(|socket| {
            descriptors.push(libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            descriptors.len() - 1
        });
        let mountinfo_index = watchers.mountinfo.as_ref().map(|file| {
            descriptors.push(libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            });
            descriptors.len() - 1
        });
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            fail_eventfd(error);
            return WaitOutcome::Refresh;
        }
        if ready == 0 {
            if event_poll_fd.is_some() {
                let mut event = EVENT_FD.lock().unwrap_or_else(|error| error.into_inner());
                if event.fd.is_some() { event.backoff = RETRY_MIN; }
            }
            if watchers.uevent.is_some() { watchers.uevent_backoff = RETRY_MIN; }
            if watchers.mountinfo.is_some() { watchers.mountinfo_backoff = RETRY_MIN; }
            continue;
        }

        let mut refresh = false;
        let mut kernel_change = false;
        if let Some(index) = event_index {
            let revents = descriptors[index].revents;
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                fail_eventfd(io::Error::other("eventfd poll reported failure"));
                refresh = true;
            } else if revents & libc::POLLIN != 0 {
                let drained = event_poll_fd.as_ref()
                    .ok_or_else(|| io::Error::other("event poll descriptor unavailable"))
                    .and_then(|fd| drain_eventfd(fd.as_raw_fd()));
                match drained {
                    Ok(()) => refresh = true,
                    Err(error) => {
                        fail_eventfd(error);
                        refresh = true;
                    }
                }
            }
        }

        if let Some(index) = uevent_index {
            let revents = descriptors[index].revents;
            if revents & (libc::POLLIN | libc::POLLPRI) != 0 {
                let result = watchers
                    .uevent
                    .as_ref()
                    .map(|socket| drain_uevents(socket.as_raw_fd()));
                if let Some(result) = result {
                    match result {
                        Ok(changed) => kernel_change |= changed,
                        Err(error) => {
                            kernel_change = true;
                            watchers.fail_uevent(error);
                        }
                    }
                }
            }
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                && watchers.uevent.is_some()
            {
                kernel_change = true;
                watchers.fail_uevent(io::Error::other("netlink poll reported failure"));
            }
        }
        if let Some(index) = mountinfo_index {
            let revents = descriptors[index].revents;
            let has_pri = revents & libc::POLLPRI != 0;
            let invalid = revents & (libc::POLLHUP | libc::POLLNVAL) != 0;
            let standalone_error = revents & libc::POLLERR != 0 && !has_pri;

            // procfs reports POLLERR with POLLPRI for a mount change. Drain
            // the notification first; only standalone ERR is a watch failure.
            if has_pri {
                kernel_change = true;
                if let Some(Err(error)) = watchers.mountinfo.as_mut().map(drain_mountinfo) {
                    watchers.fail_mountinfo(error);
                }
            }
            if (standalone_error || invalid) && watchers.mountinfo.is_some() {
                kernel_change = true;
                let reason = if invalid {
                    "mountinfo poll reported HUP/NVAL"
                } else {
                    "mountinfo poll reported standalone ERR"
                };
                watchers.fail_mountinfo(io::Error::other(reason));
            }
        }
        if kernel_change {
            // A kernel event makes the held generation stale before collection.
            note_refresh_generation();
            refresh = true;
        }
        sync_degraded(watchers.healthy());
        if refresh || generation_changed(generation) {
            return WaitOutcome::Refresh;
        }
    }
}

fn note_refresh_generation() {
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    state.generation = state.generation.wrapping_add(1);
}

fn drain_uevents(fd: RawFd) -> io::Result<bool> {
    let mut buffer = [0u8; 16 * 1024];
    let mut changed = false;
    loop {
        let count = unsafe {
            libc::recv(
                fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if count > 0 {
            if count as usize > buffer.len() {
                // A truncated frame cannot be filtered safely; refresh conservatively.
                changed = true;
            } else {
                match uevent_is_block(&buffer[..count as usize]) {
                    Ok(is_block) => changed |= is_block,
                    Err(()) => changed = true,
                }
            }
            continue;
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty uevent datagram",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(changed);
        }
        if error.raw_os_error() == Some(libc::ENOBUFS) {
            // Some events were lost; the current scan repairs the cache.
            return Ok(true);
        }
        return Err(error);
    }
}

fn uevent_is_block(data: &[u8]) -> Result<bool, ()> {
    // Match PID 2's group-2 libudev monitor framing and property validation.
    if data.len() < 40 || &data[..8] != b"libudev\0" || &data[8..12] != [0xfe, 0xed, 0xca, 0xfe] {
        return Err(());
    }
    let word = |offset: usize| -> Result<usize, ()> {
        let end = offset.checked_add(4).ok_or(())?;
        let bytes = data.get(offset..end).ok_or(())?.try_into().map_err(|_| ())?;
        Ok(u32::from_ne_bytes(bytes) as usize)
    };
    let header = word(12)?;
    let offset = word(16)?;
    let length = word(20)?;
    let end = offset.checked_add(length).ok_or(())?;
    if header < 40 || offset < header || end > data.len() {
        return Err(());
    }

    let mut subsystem = None;
    let mut device = None;
    let mut action = None;
    for field in data[offset..end]
        .split(|byte| *byte == 0)
        .filter(|field| !field.is_empty())
    {
        let value = std::str::from_utf8(field).map_err(|_| ())?;
        let (key, value) = value.split_once('=').ok_or(())?;
        let slot = match key {
            "SUBSYSTEM" => Some(&mut subsystem),
            "DEVPATH" => Some(&mut device),
            "ACTION" => Some(&mut action),
            _ => None,
        };
        if let Some(slot) = slot {
            if let Some(old) = *slot {
                if old != value {
                    return Err(());
                }
            }
            *slot = Some(value);
        }
    }
    let subsystem = subsystem.ok_or(())?;
    if subsystem != "block" {
        return Ok(false);
    }
    let device = device.filter(|value| value.starts_with('/') && value.len() <= 4096).ok_or(())?;
    let _action = action.ok_or(())?;
    let _ = device;
    Ok(true)
}
