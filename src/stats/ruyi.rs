use super::store::{open_db, stats_store_error, stats_unavailable};
use crate::error::CaduceusError;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

pub fn ruyi_upsert(mac: &str, row_json: &str, last_seen: i64) -> Result<(), CaduceusError> {
    ruyi_put(mac, row_json, last_seen, None)
}

pub fn ruyi_put(
    mac: &str,
    row_json: &str,
    received_at: i64,
    perspective: Option<&str>,
) -> Result<(), CaduceusError> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| stats_unavailable("stats database lock poisoned"))?;
    let tx = c.transaction().map_err(stats_store_error)?;
    tx.execute(
        "INSERT INTO ruyi(mac,row,last_seen) VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET row=excluded.row,last_seen=excluded.last_seen",
        params![mac, row_json, received_at],
    ).map_err(stats_store_error)?;
    match perspective {
        Some(json) => {
            tx.execute(
            "INSERT INTO ruyi_perspective(mac,json,received_at) VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET json=excluded.json,received_at=excluded.received_at",
            params![mac, json, received_at],
        ).map_err(stats_store_error)?;
        }
        None => {
            tx.execute("DELETE FROM ruyi_perspective WHERE mac=?1", [mac])
                .map_err(stats_store_error)?;
        }
    }
    tx.commit().map_err(stats_store_error)
}

pub struct RuyiSnapshot {
    pub rows: Vec<(String, String, i64)>,
    pub perspectives: Vec<(String, String, i64)>,
}

/// Both halves of a GET observe the same SQLite snapshot, even during PUT/DELETE.
pub fn ruyi_snapshot() -> Result<RuyiSnapshot, CaduceusError> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| stats_unavailable("stats database lock poisoned"))?;
    let tx = c.transaction().map_err(stats_store_error)?;
    let read = |sql: &str| -> Result<Vec<(String, String, i64)>, CaduceusError> {
        let mut statement = tx.prepare(sql).map_err(stats_store_error)?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(stats_store_error)?;
        rows.map(|row| row.map_err(stats_store_error)).collect()
    };
    let rows = read("SELECT mac,row,last_seen FROM ruyi ORDER BY mac")?;
    let perspectives = read("SELECT mac,json,received_at FROM ruyi_perspective ORDER BY mac")?;
    tx.commit().map_err(stats_store_error)?;
    Ok(RuyiSnapshot { rows, perspectives })
}

pub fn ruyi_row(mac: &str) -> Result<Option<String>, CaduceusError> {
    open_db()?
        .lock()
        .map_err(|_| stats_unavailable("stats database lock poisoned"))?
        .query_row("SELECT row FROM ruyi WHERE mac=?1", [mac], |row| row.get(0))
        .optional()
        .map_err(stats_store_error)
}

/// Remove only the registered row and its author's perspective, never peer evidence.
pub fn ruyi_delete(mac: &str) -> Result<Option<String>, CaduceusError> {
    let mut c = open_db()?
        .lock()
        .map_err(|_| stats_unavailable("stats database lock poisoned"))?;
    let tx = c
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(stats_store_error)?;
    let row: Option<String> = tx
        .query_row("SELECT row FROM ruyi WHERE mac=?1", [mac], |row| row.get(0))
        .optional()
        .map_err(stats_store_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&row).map_err(stats_store_error)?;
    let hostname = value
        .get("hostname")
        .and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-ruyi-row-invalid"))?
        .to_owned();
    tx.execute("DELETE FROM ruyi WHERE mac=?1", [mac])
        .map_err(stats_store_error)?;
    tx.execute("DELETE FROM ruyi_perspective WHERE mac=?1", [mac])
        .map_err(stats_store_error)?;
    tx.commit().map_err(stats_store_error)?;
    Ok(Some(hostname))
}

fn ruyi_list_result() -> Result<Vec<(String, String, i64)>, CaduceusError> {
    let c = open_db()?
        .lock()
        .map_err(|_| stats_unavailable("stats database lock poisoned"))?;
    let mut statement = c
        .prepare("SELECT mac,row,last_seen FROM ruyi ORDER BY mac")
        .map_err(stats_store_error)?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(stats_store_error)?;
    rows.map(|row| row.map_err(stats_store_error))
        .collect::<Result<Vec<_>, _>>()
}

pub fn ruyi_list() -> Result<Vec<(String, String, i64)>, CaduceusError> {
    ruyi_list_result()
}
