//! Product state shares Caduceus's existing database; replies are never stored.
use super::KnownProductEntry;
use crate::{
    error::CaduceusError,
    protocol::schema,
    shared::hyalos,
    stats,
};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use std::{io::Write, time::Instant};

const SCHEMA: &str = "caduceus.pjlink.known_product.v1";

fn unavailable(signal: &'static str) -> CaduceusError {
    CaduceusError::unavailable(signal)
}

fn operation_failed(error: impl std::error::Error + Send + Sync + 'static) -> CaduceusError {
    let message = error.to_string();
    CaduceusError::unavailable("caduceus-pjlink-catalog-operation-failed")
        .with_wire_message(message)
        .caused_by(error)
}

pub(super) fn schema() -> Result<String, CaduceusError> {
    schema::declaration(SCHEMA)
        .and_then(|seat| seat.get("schema"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| unavailable("caduceus-pjlink-catalog-schema-desync"))
}

fn initialize(connection: &Connection) -> Result<(), CaduceusError> {
    schema()?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS pjlink_known_products (
        id TEXT PRIMARY KEY, device_id TEXT, host TEXT, port INTEGER,
        manufacturer TEXT, product_name TEXT, other_info TEXT, class TEXT,
        source TEXT, first_seen_epoch INTEGER, last_seen_epoch INTEGER
    );",
        )
        .map_err(operation_failed)
}

fn put(connection: &Connection, entry: &KnownProductEntry) -> Result<(), CaduceusError> {
    connection
        .execute(
            "INSERT INTO pjlink_known_products VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(id) DO UPDATE SET device_id=excluded.device_id, host=excluded.host,
             port=excluded.port, manufacturer=excluded.manufacturer, product_name=excluded.product_name,
             other_info=excluded.other_info, class=excluded.class, source=excluded.source,
             first_seen_epoch=excluded.first_seen_epoch, last_seen_epoch=excluded.last_seen_epoch",
            params![
                entry.id,
                entry.device_id,
                entry.host,
                entry.port,
                entry.manufacturer,
                entry.product_name,
                entry.other_info,
                entry.class,
                entry.source,
                entry.first_seen_epoch,
                entry.last_seen_epoch
            ],
        )
        .map(|_| ())
        .map_err(operation_failed)
}

fn deed_event(verb: &str, target: &str, started: Instant, ok: bool, signal: &str) -> Value {
    json!({
        "organ": "caduceus", "kind": "pjlink-catalog", "message": "catalog deed", "ok": ok,
        "attributes_redacted": {"who": "caduceus", "verb": verb, "target": target.chars().take(64).collect::<String>(),
            "outcome": if ok { "success" } else { "failure" },
            "duration_ms": started.elapsed().as_millis() as u64, "signal": signal,
            "first_missing_field": if ok { Value::Null } else { json!("catalog") }}
    })
}

fn deed(verb: &str, target: &str, started: Instant, ok: bool, signal: &str) {
    if let Err(error) =
        hyalos::reflect_json_with_stderr_fallback(deed_event(verb, target, started, ok, signal))
    {
        let signal = error.signal();
        let _ = writeln!(std::io::stderr().lock(), "hyalos-deed-failed {verb}: {signal}");
    }
}

pub(super) fn list() -> Result<Vec<KnownProductEntry>, CaduceusError> {
    // A query on an uninitialized body creates no database, directory or log.
    if !stats::db_path()
        .try_exists()
        .map_err(operation_failed)?
    {
        return Ok(Vec::new());
    }
    let connection =
        Connection::open_with_flags(stats::db_path(), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(operation_failed)?;
    let exists: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='pjlink_known_products')", [], |row| row.get(0))
        .map_err(operation_failed)?;
    if !exists {
        return Ok(Vec::new());
    }
    let schema = schema()?;
    let mut statement = connection.prepare("SELECT id,device_id,host,port,manufacturer,product_name,other_info,class,source,first_seen_epoch,last_seen_epoch FROM pjlink_known_products ORDER BY id")
        .map_err(operation_failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok(KnownProductEntry {
                schema: schema.clone(),
                id: row.get(0)?,
                device_id: row.get(1)?,
                host: row.get(2)?,
                port: row.get(3)?,
                manufacturer: row.get(4)?,
                product_name: row.get(5)?,
                other_info: row.get(6)?,
                class: row.get(7)?,
                source: row.get(8)?,
                first_seen_epoch: row.get(9)?,
                last_seen_epoch: row.get(10)?,
            })
        })
        .map_err(operation_failed)?;
    rows.map(|row| row.map_err(operation_failed)).collect()
}

pub(super) fn add(entry: &KnownProductEntry) -> Result<usize, CaduceusError> {
    let started = Instant::now();
    let result = (|| {
        let mut connection = stats::open_db()?
            .lock()
            .map_err(|_| unavailable("caduceus-pjlink-catalog-lock-poisoned"))?;
        initialize(&connection)?;
        let transaction = connection
            .transaction()
            .map_err(operation_failed)?;
        put(&transaction, entry)?;
        let count = transaction
            .query_row("SELECT count(*) FROM pjlink_known_products", [], |row| {
                row.get(0)
            })
            .map_err(operation_failed)?;
        transaction.commit().map_err(operation_failed)?;
        Ok(count)
    })();
    deed(
        "pjlink-known-add",
        &entry.id,
        started,
        result.is_ok(),
        if result.is_ok() {
            "none"
        } else {
            "caduceus-pjlink-catalog-write-failed"
        },
    );
    result
}

pub(super) fn remove(id: &str) -> Result<(usize, usize), CaduceusError> {
    let started = Instant::now();
    let result = (|| {
        if !stats::db_path()
            .try_exists()
            .map_err(operation_failed)?
        {
            return Ok((0, 0));
        }
        let reader =
            Connection::open_with_flags(stats::db_path(), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(operation_failed)?;
        let exists: bool = reader.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='pjlink_known_products')", [], |row| row.get(0))
            .map_err(operation_failed)?;
        if !exists {
            return Ok((0, 0));
        }
        let (count, present): (usize, bool) = reader.query_row(
            "SELECT count(*), EXISTS(SELECT 1 FROM pjlink_known_products WHERE id=?1) FROM pjlink_known_products",
            [id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(operation_failed)?;
        drop(reader);
        if !present {
            return Ok((0, count));
        }
        let mut connection = stats::open_db()?
            .lock()
            .map_err(|_| unavailable("caduceus-pjlink-catalog-lock-poisoned"))?;
        let transaction = connection
            .transaction()
            .map_err(operation_failed)?;
        let removed = transaction
            .execute("DELETE FROM pjlink_known_products WHERE id=?1", [id])
            .map_err(operation_failed)?;
        let count = transaction
            .query_row("SELECT count(*) FROM pjlink_known_products", [], |row| {
                row.get(0)
            })
            .map_err(operation_failed)?;
        transaction.commit().map_err(operation_failed)?;
        Ok((removed, count))
    })();
    match &result {
        Ok((removed, _)) if *removed > 0 => deed("pjlink-known-remove", id, started, true, "none"),
        Err(_) => deed(
            "pjlink-known-remove",
            id,
            started,
            false,
            "caduceus-pjlink-catalog-write-failed",
        ),
        _ => (),
    }
    result
}
