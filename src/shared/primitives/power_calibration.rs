use crate::error::CaduceusError;
use super::registry::NativeCommand;

const POWER_CALIBRATION_MIN: f64 = 0.1;
const POWER_CALIBRATION_MAX: f64 = 10.0;

mod power_calibration_table {
    include!(concat!(env!("OUT_DIR"), "/power_calibration_table.rs"));
}

pub(crate) fn processor_power_calibration_default() -> (&'static str, f64, bool) {
    use std::sync::OnceLock;

    static TABLE: OnceLock<serde_json::Value> = OnceLock::new();
    static PROCESSOR: OnceLock<String> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        serde_json::from_str(power_calibration_table::POWER_CALIBRATION_TABLE_JSON)
            .expect("build validated the power calibration table")
    });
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
    match table["processors"][processor.as_str()].as_f64() {
        Some(factor) => (processor, factor, true),
        None => (
            processor,
            table["default"]
                .as_f64()
                .expect("build validated the power calibration default"),
            false,
        ),
    }
}

#[derive(serde::Serialize)]
pub(crate) struct PowerCalibrationSnapshot {
    pub(crate) factor: f64,
    default: f64,
    processor: &'static str,
    known: bool,
    overridden: bool,
    minimum: f64,
    maximum: f64,
}

fn compose_power_calibration(override_factor: Option<f64>) -> PowerCalibrationSnapshot {
    let (processor, default, known) =
        crate::shared::primitives::processor_power_calibration_default();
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

pub(crate) fn declared_gpu_power_source(spec: &serde_json::Value) -> Option<&str> {
    // Explicit machine Revs return before the maker fallback's appliance gate.
    // Keep those Revs' other metrics, but enforce the same policy for power.
    if !power_calibration_table::GPU_POWER_ENABLED {
        return None;
    }
    spec.get("power_source")?.as_str()
}

fn gpu_power_calibration_default(hardware: Option<&serde_json::Value>) -> (&str, f64, bool, bool) {
    use serde_json::Value;
    static TABLE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        serde_json::from_str(power_calibration_table::GPU_POWER_CALIBRATION_TABLE_JSON)
            .expect("build validated the GPU power calibration table")
    });
    let rev = hardware.and_then(|hardware| hardware["rev"].as_str()).unwrap_or_default();
    let active = hardware
        .and_then(|hardware| hardware["gpus"].as_array())
        .is_some_and(|gpus| gpus.iter().any(|gpu| declared_gpu_power_source(gpu).is_some()));
    let factors = &table["gpus"];
    let factor = factors[rev].as_f64().or_else(|| {
        let (_, cards) = rev.split_once('.')?;
        factors[cards].as_f64()
    });
    let default = factor.unwrap_or_else(|| {
        table["default"].as_f64().expect("build validated the GPU power calibration default")
    });
    (rev, default, factor.is_some(), active)
}

#[derive(serde::Serialize)]
pub(crate) struct GpuPowerCalibrationSnapshot<'a> {
    pub(crate) factor: f64,
    default: f64,
    rev: &'a str,
    known: bool,
    overridden: bool,
    minimum: f64,
    maximum: f64,
    active: bool,
}

fn compose_gpu_power_calibration(
    hardware: Option<&serde_json::Value>,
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

pub(crate) fn gpu_power_calibration_snapshot(
    hardware: Option<&serde_json::Value>,
) -> super::GpuPowerCalibrationSnapshot<'_> {
    let factor = crate::stats::gpu_power_calibration_override_read().ok().flatten();
    compose_gpu_power_calibration(hardware, factor)
}

pub(crate) fn power_calibration_snapshot() -> (super::PowerCalibrationSnapshot, bool) {
    match crate::stats::power_calibration_override_read() {
        Ok(factor) => (compose_power_calibration(factor), true),
        Err(_) => (compose_power_calibration(None), false),
    }
}

fn power_calibration_read() -> serde_json::Value {
    use serde_json::json;

    let (snapshot, store_readable) = power_calibration_snapshot();
    let hardware = crate::shared::config::hardware_for_profile();
    let mut answer = json!(snapshot);
    answer["gpu"] = json!(gpu_power_calibration_snapshot(hardware.as_ref()));
    answer["ok"] = json!(store_readable);
    if store_readable {
        answer["firstMissingSignal"] = json!("none");
    } else {
        answer["firstMissingSignal"] = json!("caduceus-stats-store-unavailable");
        answer["outcome"] = json!("failed");
    }
    answer
}

pub(super) fn power_calibration_store_unavailable() -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "firstMissingSignal": "caduceus-stats-store-unavailable",
        "outcome": "failed"
    })
}

fn power_calibration_write_answer(
    write: Result<(), CaduceusError>,
    override_factor: Option<f64>,
) -> serde_json::Value {
    use serde_json::json;

    if write.is_err() {
        return power_calibration_store_unavailable();
    }
    let snapshot = compose_power_calibration(override_factor);
    json!({
        "ok": true,
        "factor": snapshot.factor,
        "default": snapshot.default,
        "processor": snapshot.processor,
        "known": snapshot.known,
        "overridden": snapshot.overridden,
        "firstMissingSignal": "none"
    })
}

fn gpu_power_calibration_write_answer(
    write: Result<(), CaduceusError>,
    override_factor: Option<f64>,
) -> serde_json::Value {
    use serde_json::json;
    if write.is_err() {
        return power_calibration_store_unavailable();
    }
    let hardware = crate::shared::config::hardware_for_profile();
    let snapshot = compose_gpu_power_calibration(hardware.as_ref(), override_factor);
    json!({
        "ok": true,
        "target": "gpu",
        "factor": snapshot.factor,
        "default": snapshot.default,
        "rev": snapshot.rev,
        "known": snapshot.known,
        "overridden": snapshot.overridden,
        "gpu": snapshot,
        "firstMissingSignal": "none"
    })
}

enum PowerCalibrationTarget {
    Cpu,
    Gpu,
}

fn power_calibration_target(envelope: &serde_json::Value) -> Option<PowerCalibrationTarget> {
    use serde_json::Value;
    match envelope.pointer("/payload/target") {
        None | Some(Value::Null) => Some(PowerCalibrationTarget::Cpu),
        Some(Value::String(target)) if target == "cpu" => Some(PowerCalibrationTarget::Cpu),
        Some(Value::String(target)) if target == "gpu" => Some(PowerCalibrationTarget::Gpu),
        _ => None,
    }
}

fn power_calibration_payload_invalid() -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": "power-calibration-payload-invalid", "outcome": "request-invalid"})
}

fn power_calibration_set(envelope: &serde_json::Value) -> serde_json::Value {
    let Some(target) = power_calibration_target(envelope) else {
        return power_calibration_payload_invalid();
    };
    let value = envelope.pointer("/payload/factor");
    let Some(number) = value.and_then(serde_json::Value::as_f64).filter(|n| n.is_finite()) else {
        return power_calibration_payload_invalid();
    };
    if !(POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(&number) {
        return serde_json::json!({"ok": false, "firstMissingSignal": "power-calibration-factor-out-of-range", "outcome": "request-invalid"});
    }
    match target {
        PowerCalibrationTarget::Cpu => power_calibration_write_answer(
            crate::stats::power_calibration_override_set(number),
            Some(number),
        ),
        PowerCalibrationTarget::Gpu => gpu_power_calibration_write_answer(
            crate::stats::gpu_power_calibration_override_set(number),
            Some(number),
        ),
    }
}

fn power_calibration_reset(envelope: &serde_json::Value) -> serde_json::Value {
    match power_calibration_target(envelope) {
        Some(PowerCalibrationTarget::Cpu) => {
            power_calibration_write_answer(crate::stats::power_calibration_override_reset(), None)
        }
        Some(PowerCalibrationTarget::Gpu) => {
            gpu_power_calibration_write_answer(crate::stats::gpu_power_calibration_override_reset(), None)
        }
        None => power_calibration_payload_invalid(),
    }
}


pub(super) fn execute(command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::PowerCalibrationRead => Ok(power_calibration_read()),
        NativeCommand::PowerCalibrationSet => Ok(power_calibration_set(envelope)),
        NativeCommand::PowerCalibrationReset => Ok(power_calibration_reset(envelope)),
        _ => unreachable!(),
    }
}
