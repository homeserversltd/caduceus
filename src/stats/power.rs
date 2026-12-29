use super::now;
use super::store::{existing_db, open_db, stats_store_error, stats_unavailable};
use crate::error::CaduceusError;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

pub(crate) const POWER_CALIBRATION_MIN: f64 = 0.1;
pub(crate) const POWER_CALIBRATION_MAX: f64 = 10.0;

mod power_calibration_table {
    include!(concat!(env!("OUT_DIR"), "/power_calibration_table.rs"));
}

pub(crate) fn processor_power_calibration_default() -> (&'static str, f64, bool) {
    use std::sync::OnceLock;

    use power_calibration_table::{CPU_POWER_DEFAULT, CPU_POWER_FACTORS};
    static PROCESSOR: OnceLock<String> = OnceLock::new();
    let processor = PROCESSOR.get_or_init(|| {
        std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|data| {
                data.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key.trim() == "model name").then(|| value.trim().to_owned())
                })
            })
            .unwrap_or_default()
    });
    let factor = calibration_factor(CPU_POWER_FACTORS, processor);
    (processor, factor.unwrap_or(CPU_POWER_DEFAULT), factor.is_some())
}

fn calibration_factor(entries: &[(&str, f64)], name: &str) -> Option<f64> {
    entries.iter().find_map(|&(key, factor)| (key == name).then_some(factor))
}

#[derive(serde::Serialize)]
pub(crate) struct PowerCalibrationSnapshot {
    pub(crate) factor: f64,
    pub(crate) default: f64,
    pub(crate) processor: &'static str,
    pub(crate) known: bool,
    pub(crate) overridden: bool,
    minimum: f64,
    maximum: f64,
}

pub(crate) fn compose_power_calibration(override_factor: Option<f64>) -> PowerCalibrationSnapshot {
    let (processor, default, known) = super::processor_power_calibration_default();
    let override_factor = override_factor.filter(|factor| {
        factor.is_finite() && (POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(factor)
    });
    PowerCalibrationSnapshot {
        factor: override_factor.unwrap_or(default),
        default,
        processor,
        known,
        overridden: override_factor.is_some(),
        minimum: POWER_CALIBRATION_MIN,
        maximum: POWER_CALIBRATION_MAX,
    }
}

pub(crate) fn declared_gpu_power_source(spec: &Value) -> Option<&str> {
    // Explicit machine Revs return before the maker fallback's appliance gate.
    // Keep those Revs' other metrics, but enforce the same policy for power.
    if !power_calibration_table::GPU_POWER_ENABLED {
        return None;
    }
    spec.get("power_source")?.as_str()
}

fn gpu_power_calibration_default(hardware: Option<&Value>) -> (&str, f64, bool, bool) {
    use power_calibration_table::{GPU_POWER_DEFAULT, GPU_POWER_FACTORS};
    let rev = hardware.and_then(|hardware| hardware["rev"].as_str()).unwrap_or_default();
    let active = hardware
        .and_then(|hardware| hardware["gpus"].as_array())
        .is_some_and(|gpus| gpus.iter().any(|gpu| declared_gpu_power_source(gpu).is_some()));
    let factor = calibration_factor(GPU_POWER_FACTORS, rev).or_else(|| {
        let (_, cards) = rev.split_once('.')?;
        calibration_factor(GPU_POWER_FACTORS, cards)
    });
    (rev, factor.unwrap_or(GPU_POWER_DEFAULT), factor.is_some(), active)
}

#[derive(serde::Serialize)]
pub(crate) struct GpuPowerCalibrationSnapshot<'a> {
    pub(crate) factor: f64,
    pub(crate) default: f64,
    pub(crate) rev: &'a str,
    pub(crate) known: bool,
    pub(crate) overridden: bool,
    minimum: f64,
    maximum: f64,
    active: bool,
}

pub(crate) fn compose_gpu_power_calibration(
    hardware: Option<&Value>,
    override_factor: Option<f64>,
) -> GpuPowerCalibrationSnapshot<'_> {
    let (rev, default, known, active) = gpu_power_calibration_default(hardware);
    let override_factor = override_factor.filter(|factor| {
        factor.is_finite() && (POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(factor)
    });
    GpuPowerCalibrationSnapshot {
        factor: override_factor.unwrap_or(default),
        default,
        rev,
        known,
        overridden: override_factor.is_some(),
        minimum: POWER_CALIBRATION_MIN,
        maximum: POWER_CALIBRATION_MAX,
        active,
    }
}

pub(crate) fn gpu_power_calibration_snapshot(hardware: Option<&Value>) -> GpuPowerCalibrationSnapshot<'_> {
    let factor = gpu_power_calibration_override_read().ok().flatten();
    compose_gpu_power_calibration(hardware, factor)
}

pub(crate) fn power_calibration_snapshot() -> (PowerCalibrationSnapshot, bool) {
    match power_calibration_override_read() {
        Ok(factor) => (compose_power_calibration(factor), true),
        Err(_) => (compose_power_calibration(None), false),
    }
}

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
