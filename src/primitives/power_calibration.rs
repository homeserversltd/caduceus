use super::registry::NativeCommand;
use crate::error::CaduceusError;
use crate::stats::{
    compose_gpu_power_calibration, compose_power_calibration, gpu_power_calibration_snapshot,
    power_calibration_snapshot, GpuPowerCalibrationSnapshot, PowerCalibrationSnapshot,
    POWER_CALIBRATION_MAX, POWER_CALIBRATION_MIN,
};

fn power_calibration_read() -> serde_json::Value {
    use serde_json::json;

    let (snapshot, store_readable): (PowerCalibrationSnapshot, bool) = power_calibration_snapshot();
    let hardware = crate::shared::config::hardware_for_profile();
    let mut answer = json!(snapshot);
    answer["gpu"] = json!(gpu_power_calibration_snapshot(hardware.as_ref()));
    answer["ok"] = json!(store_readable);
    if store_readable {
        answer["first_missing_signal"] = serde_json::Value::Null;
    } else {
        answer["first_missing_signal"] = json!("caduceus-stats-store-unavailable");
        answer["outcome"] = json!("failed");
    }
    answer
}

pub(super) fn power_calibration_store_unavailable() -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "first_missing_signal": "caduceus-stats-store-unavailable",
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
        "first_missing_signal": null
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
    let snapshot: GpuPowerCalibrationSnapshot<'_> =
        compose_gpu_power_calibration(hardware.as_ref(), override_factor);
    json!({
        "ok": true,
        "target": "gpu",
        "factor": snapshot.factor,
        "default": snapshot.default,
        "rev": snapshot.rev,
        "known": snapshot.known,
        "overridden": snapshot.overridden,
        "gpu": snapshot,
        "first_missing_signal": null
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
    serde_json::json!({"ok": false, "first_missing_signal": "power-calibration-payload-invalid", "outcome": "request-invalid"})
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
        return serde_json::json!({"ok": false, "first_missing_signal": "power-calibration-factor-out-of-range", "outcome": "request-invalid"});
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
