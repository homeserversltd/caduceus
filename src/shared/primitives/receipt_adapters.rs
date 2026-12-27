use crate::error::CaduceusError;

pub(super) fn native_error(signal: &str, outcome: &str) -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome})
}

pub(super) fn package_index_receipt(
    mut value: serde_json::Value,
    name: &str,
) -> Result<serde_json::Value, CaduceusError> {
    let object = value.as_object_mut().ok_or_else(|| CaduceusError::bad_gateway("caduceus-native-response-invalid"))?;
    if object.get("ok").and_then(serde_json::Value::as_bool).is_none()
        || object.get("firstMissingSignal").and_then(serde_json::Value::as_str).is_none()
    {
        return Err(CaduceusError::bad_gateway("caduceus-native-response-invalid"));
    }
    let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
    crate::shared::load_trace::stamp_receipt_fields(object, false, (noun, verb));
    Ok(value)
}

#[cfg(any(leaf_keyman_key_status, leaf_network_devices, leaf_transmission_status_look))]
pub(super) fn stamp_own_stop(mut value: serde_json::Value, noun: &str, verb: &str) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        object.insert("stop".into(), serde_json::json!({"noun": noun, "verb": verb}));
    }
    value
}

#[cfg(any(
    leaf_portals, leaf_log_clear, leaf_keyman_secret, leaf_network_cert_trust,
    leaf_transmission_status_look, leaf_portals_deploy, leaf_notifications,
    leaf_storage_backup_pair, leaf_beam, leaf_ruyi, leaf_cartridges_admit,
    leaf_cartridges_list, leaf_cartridges_remove, leaf_network_tailscale_authkey,
    leaf_transmission_keys, leaf_transmission_keys_replace, leaf_transmission_keys_rotate
))]
pub(super) fn value_with_status_outcome(
    status: axum::http::StatusCode,
    mut value: serde_json::Value,
) -> Result<serde_json::Value, CaduceusError> {
    let outcome = match status.as_u16() {
        200..=299 if value.get("outcome").is_some() => return Ok(value),
        200..=299 => "ok",
        400 => "request-invalid",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not-found",
        409 => "conflict",
        502 => "bad-gateway",
        _ => "failed",
    };
    let object = value.as_object_mut().ok_or_else(|| CaduceusError::bad_gateway("caduceus-native-response-invalid"))?;
    object.insert("outcome".into(), serde_json::json!(outcome));
    Ok(value)
}

#[cfg(any(
    leaf_beam, leaf_ruyi, leaf_portals, leaf_network_cert_trust, leaf_transmission_keys,
    leaf_transmission_keys_replace, leaf_transmission_keys_rotate
))]
pub(super) fn json_value(body: impl serde::Serialize) -> Result<serde_json::Value, CaduceusError> {
    serde_json::to_value(body).map_err(|error| CaduceusError::bad_gateway("caduceus-native-response-invalid").caused_by(error))
}

#[cfg(any(
    leaf_portals, leaf_network_cert_trust, leaf_transmission_keys,
    leaf_transmission_keys_replace, leaf_transmission_keys_rotate
))]
pub(super) fn api_answer_parts(
    answer: Result<
        (axum::http::StatusCode, serde_json::Value),
        (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>),
    >,
) -> Result<(axum::http::StatusCode, serde_json::Value), CaduceusError> {
    match answer {
        Ok(parts) => Ok(parts),
        Err((status, axum::Json(error))) => Ok((status, json_value(error)?)),
    }
}

#[cfg(any(leaf_beam, leaf_ruyi))]
pub(super) fn ruyi_error_parts(
    (status, axum::Json(error)): (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>),
    name: &str,
) -> (axum::http::StatusCode, serde_json::Value) {
    let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
    (status, serde_json::json!({
        "ok": error.ok,
        "command": error.command,
        "firstMissingSignal": error.first_missing_signal,
        "stop": {"noun": noun, "verb": verb}
    }))
}

pub(super) fn native_api_error((status, axum::Json(error)): (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>)) -> serde_json::Value {
    let outcome = match status.as_u16() { 400 => "request-invalid", 403 => "forbidden", _ => "failed" };
    serde_json::json!({"ok": error.ok, "command": error.command, "firstMissingSignal": error.first_missing_signal, "outcome": outcome})
}

pub(super) fn native_read_failure(error: &str) -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": crate::gate::missing_signal(error), "outcome": "failed"})
}

pub(super) fn kea_read_answer(mut value: serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        value["outcome"] = serde_json::json!(if crate::routes::network_read::is_not_the_gateway_refusal(&value) {
            "not-the-gateway"
        } else {
            "failed"
        });
    }
    crate::shared::load_trace::enrich_json(&mut value);
    Ok(value)
}

#[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
pub(super) fn xenia_answer((status, axum::Json(mut value)): (axum::http::StatusCode, axum::Json<serde_json::Value>)) -> Result<serde_json::Value, CaduceusError> {
    if status != axum::http::StatusCode::OK {
        value["outcome"] = serde_json::json!(match status.as_u16() {
            403 => "forbidden",
            422 => "unprocessable",
            _ => "failed",
        });
    }
    Ok(value)
}
