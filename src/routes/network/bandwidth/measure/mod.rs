// Caduceus speedtest band — runs the speedtest-cli package installed into
// the Caduceus staff venv and returns a typed Mbps/ms projection.

use crate::{error::CaduceusError, shared::paths};
use serde_json::{json, Value};
use std::{env, process::Command};

fn speedtest_python() -> String {
    env::var("CADUCEUS_SPEEDTEST_PYTHON")
        .unwrap_or_else(|_| paths::BANDWIDTH_PYTHON.to_string())
}

pub fn run_json() -> Result<Value, CaduceusError> {
    let program = speedtest_python();
    let output = Command::new(&program)
        .args(["-m", "speedtest", "--json"])
        .output()
        .map_err(|error| CaduceusError::unavailable("caduceus-network-speedtest-unavailable").caused_by(error))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || stdout.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-network-speedtest-failed"));
    }
    let raw: Value = serde_json::from_str(&stdout)
        .map_err(|error| CaduceusError::unavailable("caduceus-network-speedtest-invalid-json").caused_by(error))?;
    let download_bps = raw
        .get("download")
        .and_then(Value::as_f64)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-network-speedtest-download-missing"))?;
    let upload_bps = raw
        .get("upload")
        .and_then(Value::as_f64)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-network-speedtest-upload-missing"))?;
    let ping_ms = raw
        .get("ping")
        .and_then(Value::as_f64)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-network-speedtest-ping-missing"))?;
    Ok(json!({
        "schema": "caduceus.network.speedtest.v1",
        "ok": true,
        "download": (download_bps / 1_000_000.0 * 10.0).round() / 10.0,
        "upload": (upload_bps / 1_000_000.0 * 10.0).round() / 10.0,
        "latency": (ping_ms * 10.0).round() / 10.0,
        "mutation_performed": false,
        "first_missing_signal": null
    }))
}
