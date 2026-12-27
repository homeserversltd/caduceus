use super::now;
use super::store::{existing_db, open_db, stats_store_error, stats_unavailable};
use crate::error::CaduceusError;
use rusqlite::{params, OptionalExtension};

pub(crate) fn tab_visibility_lkg_read(tab_id: &str) -> Result<Option<Vec<String>>, CaduceusError> {
    // A query must not initialize the store or run its startup migrations.
    let db = existing_db().ok_or_else(|| CaduceusError::unavailable("caduceus-stats-store-unavailable"))?
        .lock().map_err(|e| stats_unavailable(e.to_string()))?;
    let row: Option<String> = db.query_row(
        "SELECT elements_json FROM tab_visibility_lkg WHERE tab_id = ?1",
        [tab_id], |row| row.get(0),
    ).optional().map_err(stats_store_error)?;
    row.map(|value| serde_json::from_str(&value).map_err(stats_store_error)).transpose()
}

pub(crate) fn tab_visibility_lkg_set(tab_id: &str, elements: &[String]) -> Result<(), CaduceusError> {
    let elements_json = serde_json::to_string(elements).map_err(stats_store_error)?;
    open_db()?.lock().map_err(|e| stats_unavailable(e.to_string()))?
        .execute(
            "INSERT OR REPLACE INTO tab_visibility_lkg (tab_id, elements_json, updated_at) VALUES (?1, ?2, ?3)",
            params![tab_id, elements_json, now()],
        ).map(|_| ()).map_err(stats_store_error)
}

pub(crate) fn tab_visibility_lkg_clear(tab_id: &str) -> Result<bool, CaduceusError> {
    open_db()?.lock().map_err(|e| stats_unavailable(e.to_string()))?
        .execute("DELETE FROM tab_visibility_lkg WHERE tab_id = ?1", [tab_id])
        .map(|count| count > 0).map_err(stats_store_error)
}

pub(crate) fn power_calibration_override_read() -> Result<Option<f64>, CaduceusError> {
    read_calibration_override("SELECT factor FROM power_calibration WHERE id = 1")
}

pub(crate) fn gpu_power_calibration_override_read() -> Result<Option<f64>, CaduceusError> {
    read_calibration_override("SELECT factor FROM gpu_power_calibration WHERE id = 1")
}

fn read_calibration_override(sql: &str) -> Result<Option<f64>, CaduceusError> {
    use rusqlite::types::ValueRef;

    let db = open_db()?.lock().map_err(|e| stats_unavailable(e.to_string()))?;
    let mut query = db
        .prepare_cached(sql)
        .map_err(stats_store_error)?;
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
        .map_err(stats_store_error)
}

pub(crate) fn power_calibration_override_set(factor: f64) -> Result<(), CaduceusError> {
    write_calibration_override(
        "INSERT OR REPLACE INTO power_calibration (id, factor, updated_at) VALUES (1, ?1, ?2)",
        params![factor, now()],
    )
}

pub(crate) fn gpu_power_calibration_override_set(factor: f64) -> Result<(), CaduceusError> {
    write_calibration_override(
        "INSERT OR REPLACE INTO gpu_power_calibration (id, factor, updated_at) VALUES (1, ?1, ?2)",
        params![factor, now()],
    )
}

pub(crate) fn power_calibration_override_reset() -> Result<(), CaduceusError> {
    write_calibration_override("DELETE FROM power_calibration WHERE id = 1", [])
}

pub(crate) fn gpu_power_calibration_override_reset() -> Result<(), CaduceusError> {
    write_calibration_override("DELETE FROM gpu_power_calibration WHERE id = 1", [])
}

fn write_calibration_override(sql: &str, params: impl rusqlite::Params) -> Result<(), CaduceusError> {
    open_db()?
        .lock()
        .map_err(|e| stats_unavailable(e.to_string()))?
        .execute(sql, params)
        .map(|_| ())
        .map_err(stats_store_error)
}
