use axum::{
    body::Bytes,
    extract::rejection::BytesRejection,
    extract::Json,
    http::StatusCode,
    Router,
};
use serde_json::{json, Map, Value};
use std::time::Duration;

const COMMAND: &str = "transmission keys rotate";
const SCHEMA: &str = "caduceus.transmission.keys.v1";
const TIMEOUT: Duration = Duration::from_secs(600);

fn bad_request(
    signal: &'static str,
) -> (StatusCode, Json<crate::gate::ApiErrorBody>) {
    (
        StatusCode::BAD_REQUEST,
        Json(crate::gate::ApiErrorBody {
            ok: false,
            command: COMMAND.to_string(),
            first_missing_signal: signal.to_string(),
        }),
    )
}

fn rotation_payload(body: Value) -> Result<Value, &'static str> {
    let Some(object) = body.as_object() else {
        return Err("caduceus-transmission-keys-request-invalid");
    };
    if object.contains_key("action") {
        return Err("caduceus-transmission-keys-client-action-forbidden");
    }
    if object.contains_key("username") || object.contains_key("password") {
        return Err("caduceus-transmission-keys-request-invalid");
    }
    let mut payload = body;
    payload["action"] = Value::String("rotate".to_string());
    payload["service"] = Value::String("transmission".to_string());
    Ok(payload)
}

fn safe_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
        })
}

fn project_keys(value: &Value) -> Option<Value> {
    if value.is_null() {
        return Some(Value::Null);
    }
    let entries = value.as_object()?;
    let mut projected = Map::new();
    for (name, state) in entries.iter().take(64) {
        if !safe_service_name(name) {
            continue;
        }
        if matches!(state.as_str(), Some("present" | "absent")) {
            projected.insert(name.clone(), state.clone());
        }
    }
    Some(Value::Object(projected))
}

fn project_lengths(value: &Value) -> Option<Value> {
    if value.is_null() {
        return Some(Value::Null);
    }
    let entries = value.as_object()?;
    let mut projected = Map::new();
    for field in ["username", "password"] {
        if let Some(length) = entries.get(field) {
            if length.is_null()
                || length
                    .as_u64()
                    .is_some_and(|length| length <= 2 * 1024 * 1024)
            {
                projected.insert(field.to_string(), length.clone());
            }
        }
    }
    Some(Value::Object(projected))
}

fn safe_signal(value: Option<&Value>, ok: bool) -> String {
    if ok {
        return "none".to_string();
    }
    value
        .and_then(Value::as_str)
        .filter(|signal| {
            !signal.is_empty()
                && signal.len() <= 160
                && *signal != "none"
                && signal.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                })
        })
        .unwrap_or("caduceus-transmission-keys-operation-refused")
        .to_string()
}

fn safe_receipt(crossing: &Value) -> Option<Value> {
    let receipt = crossing.get("receiptPayload")?;
    if !crate::routes::leaf_schema::bound(receipt, "transmission/keys") {
        return None;
    }
    let crossing_ok = crossing.get("ok").and_then(Value::as_bool) == Some(true);
    let staff_ok = match receipt.get("ok") {
        Some(Value::Bool(ok)) => *ok,
        Some(Value::Null) | None => crossing_ok,
        Some(_) => false,
    };
    let ok = crossing_ok && staff_ok;
    let mut result = json!({
        "schema": SCHEMA,
        "ok": ok,
        "firstMissingSignal": safe_signal(receipt.get("firstMissingSignal"), ok),
    });
    if let Some(keys) = receipt.get("keys").and_then(project_keys) {
        result["keys"] = keys;
    }
    if let Some(lengths) = receipt.get("lengths").and_then(project_lengths) {
        result["lengths"] = lengths;
    }
    Some(result)
}

async fn rotate_route(
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let body = match body {
        Ok(bytes) if bytes.is_empty() => json!({}),
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Bool(false)),
        Err(_) => Value::Bool(false),
    };
    rotate_named(body).await
}

pub(crate) async fn rotate_named(
    body: Value,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    if crate::routes::profile_routes::ACTIVE_PROFILE != "homeserver" {
        return Err(crate::gate::api_error(COMMAND));
    }
    match crate::shared::policy::allows_command(COMMAND) {
        Ok(true) => {}
        Ok(false) => return Err(crate::gate::api_error(COMMAND)),
        Err(_) => {
            return Err(crate::gate::api_error_signal(
                COMMAND,
                "caduceus-carapace-desync",
            ));
        }
    }

    let body = if body.is_null() { json!({}) } else { body };
    let payload = rotation_payload(body).map_err(bad_request)?;
    let crossed = crate::gate::blocking_task(COMMAND, move || {
        crate::gate::snake::crossing_path_with_timeout("transmission/keys", &payload, TIMEOUT)
    })
    .await?;
    let crossing = crossed.map_err(|_| {
        crate::gate::service_unavailable(
            COMMAND,
            "caduceus-transmission-keys-crossing-failed",
        )
    })?;
    let receipt = safe_receipt(&crossing).ok_or_else(|| {
        crate::gate::service_unavailable(
            COMMAND,
            "caduceus-transmission-keys-receipt-invalid",
        )
    })?;

    Ok((crate::gate::mutation_status(&receipt), Json(receipt)))
}

pub fn register(router: Router) -> Router {
    router.route(
        "/api/v1/transmission/keys/rotate",
        axum::routing::post(rotate_route),
    )
}
