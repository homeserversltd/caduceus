//! Native per-host appliance telemetry with volatile raw samples and durable rollups.
use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::Command,
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc, Mutex, OnceLock, RwLock},
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(leaf_storage_disk_census)]
pub(crate) mod disk_census;
pub(crate) mod nas_drives;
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
static COLLECTOR: OnceLock<Mutex<Option<(Arc<AtomicBool>, JoinHandle<Result<(), String>>)>>> =
    OnceLock::new();
static INDICATOR_POKE_MASK: AtomicU64 = AtomicU64::new(0);
// 0 = not yet classified, 1 = gateway, 2 = satellite.
static INTERNET_ROLE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
const MODEL_LANE_PULSE_INTERVAL: u64 = 86_400;
const MODEL_LANE_TIMEOUT: Duration = Duration::from_millis(400);

mod store;
mod power;
mod updates;
mod ruyi;
mod sampling;
#[cfg(leaf_storage_disk_census)]
pub(crate) use sampling::statvfs_mount_allowed;
mod hardware;
pub(crate) mod indicators;

use store::stats_unavailable;
use sampling::{
    clean_optional_text, indexed_input, input_identity, nvidia_gpu_output, read_numeric,
    read_temperature_sources, temperature_reading_value, temperature_unit_is_milli_celsius,
    unavailable_reading_value, NvidiaGpuCache, SensorMetadata, TemperatureSource,
};

pub(crate) use store::{db_path, existing_db, open_db, open_db_at};
pub(crate) use power::{
    compose_gpu_power_calibration, compose_power_calibration, declared_gpu_power_source,
    gpu_power_calibration_override_reset, gpu_power_calibration_override_set,
    gpu_power_calibration_snapshot, power_calibration_override_reset, power_calibration_override_set,
    power_calibration_snapshot, processor_power_calibration_default, tab_visibility_lkg_clear,
    tab_visibility_lkg_read, tab_visibility_lkg_set, GpuPowerCalibrationSnapshot,
    PowerCalibrationSnapshot, POWER_CALIBRATION_MAX, POWER_CALIBRATION_MIN,
};
pub(crate) use updates::run_update_check;
pub use ruyi::{ruyi_delete, ruyi_list, ruyi_put, ruyi_row, ruyi_snapshot, ruyi_upsert, RuyiSnapshot};
pub use sampling::collection::{start, stop};
pub use sampling::history::{
    current, current_admin, history, history_with_query, request_model_lane_pulse, snapshot, HistoryQuery,
};

#[derive(Clone, Copy, Debug)]
pub enum IndicatorBlock {
    Power,
    Tailscale,
    Internet,
    Services,
    Vpn,
}

/// Request a block refresh; the stats collector consumes it on its next tick.
pub fn poke(block: IndicatorBlock) -> Result<(), CaduceusError> {
    let name = match block {
        IndicatorBlock::Power => "power",
        IndicatorBlock::Tailscale => "tailscale",
        IndicatorBlock::Internet => "internet",
        IndicatorBlock::Services => "services",
        IndicatorBlock::Vpn => "vpn",
    };
    let mask = indicators::poke_mask(name).map_err(stats_unavailable)?;
    if STATE.get().is_none() {
        return Err(stats_unavailable(format!("{UNAVAILABLE}: not started")));
    }
    INDICATOR_POKE_MASK.fetch_or(u64::from(mask), Ordering::Release);
    Ok(())
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
