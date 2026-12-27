use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use serde_json::{json, Value};
use std::{process::Command, time::{Duration, Instant}};

const LIMIT: usize = 64 * 1024;

async fn invoke() -> Result<Value, &'static str> {
    let cli = crate::gate::snake::cli_path();
    let mut command = if std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_some() {
        Command::new(&cli)
    } else {
        let mut command = Command::new("/usr/bin/sudo");
        command.arg("-n").arg(&cli);
        command
    };
    use crate::shared::command::{run_async, RunError, Stream};
    command.args(["woodpecker", "agent"]);
    let output = run_async(command, None, Instant::now() + Duration::from_secs(60),
        Stream::Capture(LIMIT), Stream::Discard, None).await.map_err(|error| match error {
            RunError::Spawn(_) => "woodpecker-agent-staff-unavailable",
            _ => "woodpecker-agent-staff-timeout",
        })?;
    let status = output.status;
    let bytes = output.stdout.map_err(|_| "woodpecker-agent-staff-output-invalid")?;
    if !status.success() { return Err("woodpecker-agent-staff-refused"); }
    if bytes.truncated() { return Err("woodpecker-agent-staff-output-too-large"); }
    let value: Value = serde_json::from_slice(bytes.as_bytes()).map_err(|_| "woodpecker-agent-staff-receipt-invalid")?;
    let token_present = value.get("token_present").and_then(Value::as_bool)
        .ok_or("woodpecker-agent-staff-receipt-invalid")?;
    let unit_active = value.get("unit_active").and_then(Value::as_bool)
        .ok_or("woodpecker-agent-staff-receipt-invalid")?;
    Ok(json!({"token_present": token_present, "unit_active": unit_active}))
}

async fn posture() -> Response {
    match tokio::spawn(invoke()).await {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(signal)) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok": false, "firstMissingSignal": signal}))).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok": false, "firstMissingSignal": "woodpecker-agent-staff-task-failed"}))).into_response(),
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/woodpecker/agent", axum::routing::get(posture))
}
