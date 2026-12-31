use crate::error::CaduceusError;
use crate::gate::{
    access_attendance_admits, api_error_from, blocking_task, mutation_status,
    strip_administrative_flags, ApiErrorBody,
};
use crate::shared::config;
use axum::{
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::Mutex;

pub const NAMESPACE: &str = "access/sudo/mode";
const PATH: &str = crate::routes::LEAF_ACCESS_SUDO_MODE_CANONICAL;
const SCHEMA: &str = "caduceus.access.sudo.mode.v1";
const COMMAND: &str = "access sudo mode";
const KEY: &str = "global.admin.passwordless_sudo";
static MUTATION: Mutex<()> = Mutex::new(());

type ApiError = (StatusCode, Json<ApiErrorBody>);

pub fn register(router: Router) -> Router {
    router.route(PATH, get(read).post(write))
}

async fn read() -> Result<Json<Value>, ApiError> {
    blocking_task(COMMAND, read_mode)
        .await?
        .map(Json)
        .map_err(|error| api_error_from(COMMAND, error))
}

fn read_mode() -> Result<Value, CaduceusError> {
    let passwordless_sudo = match config::get_json(KEY) {
        Ok(value) => value["value"]
            .as_bool()
            .ok_or_else(|| CaduceusError::unavailable("caduceus-access-sudo-mode-unreadable"))?,
        Err(error) if error.signal() == "caduceus-household-config-key-missing" => false,
        Err(error) => return Err(error),
    };
    let output = json!({
        "schema": SCHEMA,
        "ok": true,
        "passwordless_sudo": passwordless_sudo,
        "first_missing_signal": null,
    });
    if !crate::protocol::schema::accepts(SCHEMA, &output) {
        return Err(CaduceusError::internal("caduceus-schema-desync"));
    }
    Ok(output)
}

async fn write(
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    access_attendance_admits(&headers, &body, "POST", PATH)?;
    strip_administrative_flags(&mut body);
    let desired = body
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("passwordless_sudo"))
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            api_error_from(
                COMMAND,
                CaduceusError::bad_request("caduceus-access-sudo-mode-invalid"),
            )
        })?;
    let receipt = blocking_task(COMMAND, move || converge(desired))
        .await?
        .map_err(|error| api_error_from(COMMAND, error))?;
    Ok((mutation_status(&receipt), Json(receipt)))
}

fn converge(desired: bool) -> Result<Value, CaduceusError> {
    let missing_serve = || CaduceusError::internal("caduceus-access-sudo-mode-serve-invalid");
    let source = crate::protocol::selected::selected_declaration(NAMESPACE).ok_or_else(missing_serve)?;
    let declaration: Value = serde_json::from_str(source).map_err(|_| missing_serve())?;
    let Some([step]) = declaration["serve"].as_array().map(Vec::as_slice) else {
        return Err(missing_serve());
    };
    let band = step["snake"].as_str().ok_or_else(missing_serve)?;

    // Keep two concurrent requests from applying the fragment out of config order.
    let _mutation = MUTATION.try_lock().map_err(|error| match error {
        std::sync::TryLockError::WouldBlock => {
            CaduceusError::unavailable("caduceus-access-sudo-mode-busy")
        }
        std::sync::TryLockError::Poisoned(_) => {
            CaduceusError::internal("caduceus-access-sudo-mode-lock-poisoned")
        }
    })?;
    config::patch_json(json!({"global": {"admin": {"passwordless_sudo": desired}}}))?;
    // The configured intent survives a staff refusal; repeating the POST retries convergence.
    let mut receipt =
        crate::gate::snake::crossing_path_receipt(band, &json!({"passwordless": desired}))?;
    if mutation_status(&receipt) != StatusCode::OK {
        return Ok(receipt);
    }
    let binding_ok = crate::protocol::schema::bound(&receipt, band);
    let object = receipt
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_gateway("caduceus-staff-invalid-receipt"))?;
    let changed = object.get("changed").and_then(Value::as_bool);
    let signal = if !binding_ok {
        Some("caduceus-schema-desync")
    } else if object.contains_key("sudoMode") {
        Some("caduceus-sudo-mode-projection-collision")
    } else if object.get("passwordless").and_then(Value::as_bool) != Some(desired) {
        Some("caduceus-sudo-passwordless-switch-mismatch")
    } else if object.get("fragment_present").and_then(Value::as_bool) != Some(desired) {
        Some("caduceus-sudo-passwordless-fragment-presence-mismatch")
    } else if changed.is_none() {
        Some("caduceus-sudo-passwordless-change-unobserved")
    } else {
        None
    };
    if let Some(signal) = signal {
        crate::protocol::receipt_fields::set_door_refusal(object, signal);
    } else {
        object.insert(
            "sudoMode".into(),
            json!({"passwordless_sudo": desired, "fragment_present": desired, "changed": changed}),
        );
    }
    Ok(receipt)
}
