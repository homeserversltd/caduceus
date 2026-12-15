//! Last explicit SMART observation. Reads never initialize the statistics store.
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn key(serial: Option<&str>, whole_disk: Option<&str>) -> Option<String> {
    serial.map(str::trim).filter(|s| !s.is_empty()).map(|s| format!("serial:{s}"))
        .or_else(|| whole_disk.filter(|s| !s.is_empty()).map(|s| format!("dev:{s}")))
}

pub(crate) fn record(receipt: &Value) -> Option<String> {
    if receipt.get("ok").and_then(Value::as_bool) != Some(true) { return None; }
    let disk = receipt.get("wholeDisk").and_then(Value::as_str)?;
    let name = disk.strip_prefix("/dev/")?;
    if name.is_empty() || name.len() > 128 || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return None; }
    let serial = receipt.get("serial").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let drive_key = key(serial, Some(disk))?;
    let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let write = || -> Result<(), String> {
        let db = super::open_db()?.lock().map_err(|e| e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS disk_health_last (
            drive_key TEXT PRIMARY KEY, whole_disk TEXT NOT NULL, serial TEXT, model TEXT,
            transport TEXT, status TEXT NOT NULL, smart_supported INTEGER NOT NULL,
            smart_passed INTEGER, temperature_c INTEGER, power_on_hours INTEGER,
            reallocated_sectors INTEGER, io_error_count INTEGER, summary TEXT NOT NULL,
            checked_at TEXT NOT NULL);").map_err(|e| e.to_string())?;
        db.execute("INSERT INTO disk_health_last (drive_key,whole_disk,serial,model,transport,status,smart_supported,smart_passed,temperature_c,power_on_hours,reallocated_sectors,io_error_count,summary,checked_at)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
            ON CONFLICT(drive_key) DO UPDATE SET whole_disk=excluded.whole_disk,serial=excluded.serial,model=excluded.model,transport=excluded.transport,status=excluded.status,smart_supported=excluded.smart_supported,smart_passed=excluded.smart_passed,temperature_c=excluded.temperature_c,power_on_hours=excluded.power_on_hours,reallocated_sectors=excluded.reallocated_sectors,io_error_count=excluded.io_error_count,summary=excluded.summary,checked_at=excluded.checked_at",
            params![drive_key, disk, serial, receipt["model"].as_str(), receipt["transport"].as_str(),
                receipt["status"].as_str().unwrap_or("unavailable"), receipt["smartSupported"].as_bool().unwrap_or(false),
                receipt["smartPassed"].as_bool(), receipt["temperatureC"].as_i64(), receipt["powerOnHours"].as_i64(),
                receipt["reallocatedSectors"].as_i64(), receipt["ioErrorCount"].as_i64(),
                receipt["summary"].as_str().unwrap_or(""), checked_at]).map_err(|e| e.to_string())?;
        Ok(())
    };
    match write() { Ok(()) => Some(checked_at), Err(e) => { eprintln!("disk health cache outcome=failed signal={e}"); None } }
}

pub(crate) fn lookup_all() -> BTreeMap<String, Value> {
    // Never lazily open a WAL database on a read: even a SQLite read-only
    // connection can create a missing -shm file during recovery. The sampler
    // opens the shared connection outside the request path.
    let Some(database) = super::existing_db() else { return BTreeMap::new(); };
    let Ok(db) = database.lock() else { return BTreeMap::new(); };
    let read = || -> rusqlite::Result<BTreeMap<String, Value>> {
        let mut stmt = db.prepare("SELECT drive_key,status,smart_supported,smart_passed,temperature_c,power_on_hours,reallocated_sectors,io_error_count,summary,checked_at,whole_disk FROM disk_health_last ORDER BY checked_at, drive_key")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(10)?, json!({
            "status": row.get::<_, String>(1)?, "smartSupported": row.get::<_, bool>(2)?,
            "smartPassed": row.get::<_, Option<bool>>(3)?, "temperatureC": row.get::<_, Option<i64>>(4)?,
            "powerOnHours": row.get::<_, Option<i64>>(5)?, "reallocatedSectors": row.get::<_, Option<i64>>(6)?,
            "ioErrorCount": row.get::<_, Option<i64>>(7)?, "summary": row.get::<_, String>(8)?,
            "checkedAt": row.get::<_, String>(9)?
        }))))?;
        let mut by_key = BTreeMap::new();
        let mut by_disk = BTreeMap::new();
        for row in rows {
            let (drive_key, disk, value) = row?;
            by_disk.insert(format!("disk:{disk}"), value.clone());
            by_key.insert(drive_key, value);
        }
        for (disk, value) in by_disk {
            by_key.entry(disk).or_insert(value);
        }
        Ok(by_key)
    };
    read().unwrap_or_default()
}

pub(crate) fn from_map<'a>(rows: &'a BTreeMap<String, Value>, serial: Option<&str>, whole_disk: Option<&str>) -> Option<&'a Value> {
    let serial_key = key(serial, None);
    serial_key.as_ref().and_then(|k| rows.get(k))
        .or_else(|| key(None, whole_disk).and_then(|k| rows.get(&k)))
        .or_else(|| serial_key.is_none().then(|| whole_disk.and_then(|d| rows.get(&format!("disk:{d}")))).flatten())
}

pub(crate) fn lookup(serial: Option<&str>, whole_disk: Option<&str>) -> Option<Value> {
    from_map(&lookup_all(), serial, whole_disk).cloned()
}
