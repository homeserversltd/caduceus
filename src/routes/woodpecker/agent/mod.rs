use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use serde_json::{json, Value};
use std::time::Duration;

const LIMIT: usize = 64 * 1024;

fn invoke() -> Result<Value, &'static str> {
    let crossed = crate::gate::snake::crossing_path_with_timeout("woodpecker/agent", &json!({}), Duration::from_secs(60))
        .map_err(|error| match error.signal() {
            "caduceus-agathodaimon-timeout" => "woodpecker-agent-staff-timeout",
            "caduceus-agathodaimon-cli-stdout-read-failed" => "woodpecker-agent-staff-output-invalid",
            "caduceus-agathodaimon-output-too-large" | "caduceus-staff-socket-output-too-large" => "woodpecker-agent-staff-output-too-large",
            _ => "woodpecker-agent-staff-unavailable",
        })?;
    if crossed["ok"] != true { return Err("woodpecker-agent-staff-refused"); }
    if crossed["rawChildStdout"].as_str().is_some_and(|stdout| stdout.len() > LIMIT) {
        return Err("woodpecker-agent-staff-output-too-large");
    }
    let receipt = crossed.get("receiptPayload")
        .filter(|receipt| crate::protocol::schema::bound(receipt, "woodpecker/agent"))
        .ok_or("woodpecker-agent-staff-receipt-invalid")?;
    if receipt["ok"] != true { return Err("woodpecker-agent-staff-refused"); }
    let token_present = receipt.get("token_present").and_then(Value::as_bool)
        .ok_or("woodpecker-agent-staff-receipt-invalid")?;
    let unit_active = receipt.get("unit_active").and_then(Value::as_bool)
        .ok_or("woodpecker-agent-staff-receipt-invalid")?;
    Ok(json!({"token_present": token_present, "unit_active": unit_active}))
}

async fn posture() -> Response {
    match crate::shared::policy::allows_command("woodpecker agent") {
        Ok(true) => {}
        Ok(false) => return refusal(StatusCode::FORBIDDEN, "caduceus-public-action-not-allowed"),
        Err(_) => return refusal(StatusCode::SERVICE_UNAVAILABLE, "caduceus-carapace-desync"),
    }
    match crate::gate::blocking_task("woodpecker agent", invoke).await {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(signal)) => refusal(StatusCode::SERVICE_UNAVAILABLE, signal),
        Err(_) => refusal(StatusCode::SERVICE_UNAVAILABLE, "woodpecker-agent-staff-task-failed"),
    }
}

fn refusal(status: StatusCode, signal: &'static str) -> Response {
    (status, Json(json!({"ok": false, "first_missing_signal": signal}))).into_response()
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/woodpecker/agent", axum::routing::get(posture))
}
