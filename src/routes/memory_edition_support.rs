//! The owner chooses an edition; the staff owns the eligibility observation.
use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use serde_json::{json, Value};
use std::{sync::Mutex, time::{Duration, Instant}};

use crate::shared::config;

type Failure = (StatusCode, Value);
static EDITION: Mutex<()> = Mutex::new(());

// Registers the HomeSI memory nap routine with the appliance scheduler.
const NAP_ROUTINE_ENVELOPE: &str = r#"{"schema":"caduceus.pid2.routine.v1","intent_id":"homesi-nap","transition":"enable","version":"1.0.0","timestamp":"2026-11-02T00:00:00Z","routine":{"routine_id":"nap","stages":[{"line":"nap-rested","needs":[{"kind":"observe-file","path":"/var/opt/hermes/mem0/qdrant/storage/collections/mem0/0/newest_clocks.json"}],"do":[{"route":"local-ai/nap","keep":["ok","judged","folded","stale","filtered","gist","first_missing_signal"],"payload":{}}]}]}}"#;

fn unavailable(signal: &str) -> Failure {
    (StatusCode::SERVICE_UNAVAILABLE, json!({"ok": false, "signal": signal}))
}

fn invalid_nap(signal: &str) -> Failure {
    (StatusCode::UNPROCESSABLE_ENTITY, json!({"ok": false, "signal": signal}))
}

fn nap_failure(signal: &str, error: impl std::fmt::Display) -> Failure {
    (StatusCode::SERVICE_UNAVAILABLE, json!({"ok": false, "signal": signal, "error": error.to_string()}))
}

fn extract_nap_filter(status: &Value) -> Value {
    status.pointer("/registration/envelope/routine/stages/0/do/0/payload/filter")
        .filter(|filter| filter.is_object()).cloned().unwrap_or(Value::Null)
}

fn normalize_nap_filter(raw: &Value) -> Result<Option<Value>, Failure> {
    if raw.is_null() {
        return Ok(None);
    }
    let invalid = || invalid_nap("invalid-nap-filter");
    let fields = raw.as_object().ok_or_else(invalid)?;
    let mut normalized = serde_json::Map::new();
    for key in ["keep_patterns", "drop_sources", "drop_patterns"] {
        if let Some(value) = fields.get(key).filter(|value| !value.is_null()) {
            value.as_array().filter(|items| {
                items.iter().all(|item| item.as_str().is_some_and(|text| !text.is_empty()))
            }).ok_or_else(invalid)?;
            normalized.insert(key.into(), value.clone());
        }
    }
    if let Some(value) = fields.get("max_batch").filter(|value| !value.is_null()) {
        let max_batch = value.as_u64().filter(|cap| *cap >= 1).ok_or_else(invalid)?;
        normalized.insert("max_batch".into(), json!(max_batch));
    }
    Ok((!normalized.is_empty()).then_some(Value::Object(normalized)))
}

fn build_nap_routine_envelope(filter: Option<&Value>) -> Result<Vec<u8>, Failure> {
    let mut envelope: Value = serde_json::from_str(NAP_ROUTINE_ENVELOPE)
        .map_err(|error| nap_failure("nap-routine-envelope-invalid", error))?;
    let payload = envelope.pointer_mut("/routine/stages/0/do/0/payload")
        .ok_or_else(|| unavailable("nap-routine-envelope-invalid"))?;
    *payload = filter.map_or_else(|| json!({}), |filter| json!({"filter": filter}));
    serde_json::to_vec(&envelope)
        .map_err(|error| nap_failure("nap-routine-envelope-invalid", error))
}

fn read_nap_status() -> Result<Value, Failure> {
    crate::pid2::status_typed("nap").map_err(|error| nap_failure("nap-status-readback-failed", error))
}

fn nap_status() -> Result<Value, Failure> {
    let mut status = read_nap_status()?;
    status["filter"] = extract_nap_filter(&status);
    status["ok"] = Value::Bool(true);
    Ok(status)
}

// Keep the staff document intact: a successful memory document has no `ok`.
fn crossing(verb: &str, args: Value) -> Result<(bool, Value), Failure> {
    let reply = crate::gate::snake::crossing_path_with_timeout(
        &format!("local-ai/{verb}"), &json!({"args": args}), Duration::from_secs(30),
    ).map_err(|signal| unavailable(signal.wire_message()))?;
    let payload = reply.get("receiptPayload").cloned()
        .ok_or_else(|| unavailable("local-ai-staff-reply-missing"))?;
    Ok((reply.get("ok").and_then(Value::as_bool) == Some(true), payload))
}

fn memory() -> Result<Value, Failure> {
    let (transport_ok, payload) = crossing("memory", json!([]))?;
    if !transport_ok || !payload.is_object()
        || payload.get("ok").and_then(Value::as_bool) == Some(false)
        || payload.get("converged").and_then(Value::as_bool) == Some(false)
    {
        return Err((StatusCode::SERVICE_UNAVAILABLE, payload));
    }
    Ok(payload)
}

fn choose(body: &Value) -> Result<Value, Failure> {
    let wanted = match body.get("edition") {
        Some(Value::Null) => Value::Null,
        Some(Value::String(value)) if value == "memory" => json!("memory"),
        _ => return Err((StatusCode::UNPROCESSABLE_ENTITY,
            json!({"ok": false, "signal": "invalid-edition"}))),
    };
    let _guard = EDITION.try_lock().map_err(|_| (StatusCode::CONFLICT,
        json!({"ok": false, "signal": "edition-change-in-progress"})))?;
    let enable_nap = !wanted.is_null();
    let argument = if enable_nap { "memory" } else { "none" };
    let (transport_ok, check) = crossing("edition", json!(["check", argument]))?;
    if check.get("ok").and_then(Value::as_bool) == Some(false) {
        let signal = check.get("signal").and_then(Value::as_str);
        if matches!(signal, Some("drive_required" | "card-too-small")) {
            return Err((StatusCode::CONFLICT, check));
        }
        return Err((StatusCode::SERVICE_UNAVAILABLE, check));
    }
    if !transport_ok || check.get("ok").and_then(Value::as_bool) != Some(true)
        || check.get("converged").and_then(Value::as_bool) == Some(false)
    {
        return Err((StatusCode::SERVICE_UNAVAILABLE, check));
    }
    let nap_envelope = if enable_nap {
        let filter = extract_nap_filter(&read_nap_status()?);
        Some(build_nap_routine_envelope(filter.is_object().then_some(&filter))?)
    } else {
        None
    };
    // Update only the named leaf under the sole writer's lock, preserving the
    // entire existing declaration and every unknown sibling field.
    let (_, changed) = config::update_block_json("local_ai", |current| {
        let mut local_ai = current.cloned().ok_or_else(|| crate::error::CaduceusError::bad_request("local-ai-declaration-missing"))?;
        let fields = local_ai.as_object_mut().ok_or_else(|| crate::error::CaduceusError::bad_request("local-ai-declaration-invalid"))?;
        fields.insert("edition".into(), wanted);
        Ok(Some(local_ai))
    }).map_err(|signal| unavailable(signal.wire_message()))?;
    let (nap, signal) = if let Some(envelope) = nap_envelope {
        (crate::pid2::enable_typed(&envelope), "nap-routine-enable-failed")
    } else {
        // Disabling an unregistered routine already succeeds as a no-op.
        (crate::pid2::disable_typed("nap"), "nap-routine-disable-failed")
    };
    nap.map_err(|error| (StatusCode::SERVICE_UNAVAILABLE, json!({
        "ok": false, "signal": signal, "error": error.as_str(), "edition_written": changed
    })))?;
    match memory() {
        Ok(value) => Ok(value),
        Err((status, readback)) => Err((status, json!({
            "ok": false, "signal": "edition-readback-failed",
            "edition_written": changed, "readback": readback
        }))),
    }
}

pub async fn memory_http() -> Response {
    if !crate::gate::roster_allows("GET", "local-ai/memory").unwrap_or(false) {
        return crate::gate::api_error("local-ai/memory").into_response();
    }
    match crate::gate::blocking_task("local-ai/memory", memory).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}

pub async fn edition_http(body: Value) -> Response {
    if !crate::gate::roster_allows("PUT", "local-ai/edition").unwrap_or(false) {
        return crate::gate::api_error("local-ai/edition").into_response();
    }
    match crate::gate::blocking_task("local-ai/edition", move || {
        let started = Instant::now();
        let choice = match body.get("edition") {
            Some(Value::String(value)) if value == "memory" => "memory",
            Some(Value::Null) => "none",
            _ => "invalid",
        };
        let result = choose(&body);
        let signal = match result.as_ref().err().and_then(|(_, value)| value.get("signal"))
            .and_then(Value::as_str) {
            Some("drive_required") => "drive_required",
            Some("card-too-small") => "card-too-small",
            Some("invalid-edition") => "invalid-edition",
            Some("edition-change-in-progress") => "edition-change-in-progress",
            Some("nap-routine-enable-failed") => "nap-routine-enable-failed",
            Some("nap-routine-disable-failed") => "nap-routine-disable-failed",
            Some("edition-readback-failed") => "edition-readback-failed",
            Some(_) => "staff-or-config-failure",
            None if result.is_err() => "staff-or-config-failure",
            None => "none",
        };
        eprintln!("who=owner verb=edition target={} outcome={} duration_ms={} signal={}",
            choice, if result.is_ok() { "success" } else if signal == "edition-readback-failed" { "readback-failed" } else { "refused" },
            started.elapsed().as_millis(), signal);
        result
    }).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}

fn toggle_nap(body: &Value) -> Result<Value, Failure> {
    let body = body.as_object()
        .filter(|fields| fields.contains_key("enabled") || fields.contains_key("filter"))
        .ok_or_else(|| invalid_nap("invalid-nap-request"))?;
    let enabled = body.get("enabled")
        .map(|value| value.as_bool().ok_or_else(|| invalid_nap("invalid-nap-enabled")))
        .transpose()?;
    let filter = body.get("filter").map(normalize_nap_filter).transpose()?;
    let _guard = EDITION.try_lock().map_err(|_| {
        (
            StatusCode::CONFLICT,
            json!({"ok": false, "signal": "edition-change-in-progress"}),
        )
    })?;
    let status = read_nap_status()?;
    let currently_enabled = status.pointer("/registration/enabled").and_then(Value::as_bool) == Some(true);
    let filter_provided = filter.is_some();
    let target_filter = filter.unwrap_or_else(|| {
        let filter = extract_nap_filter(&status);
        filter.is_object().then_some(filter)
    });

    if enabled == Some(false) {
        if filter_provided {
            let envelope = build_nap_routine_envelope(target_filter.as_ref())?;
            crate::pid2::save_envelope_preserving_enabled_typed(&envelope)
                .map_err(|error| nap_failure("nap-routine-save-failed", error))?;
        }
        crate::pid2::disable_typed("nap").map_err(|error| nap_failure("nap-routine-disable-failed", error))?;
    } else {
        let current = memory()?;
        if current["state"].as_str() != Some("on") {
            let signal = if current["reason"].as_str() == Some("drive_required") {
                "drive_required"
            } else {
                "memory-edition-off"
            };
            return Err((StatusCode::CONFLICT, json!({"ok": false, "signal": signal})));
        }
        let envelope = build_nap_routine_envelope(target_filter.as_ref())?;
        if enabled == Some(true) || currently_enabled {
            crate::pid2::enable_typed(&envelope).map_err(|error| nap_failure("nap-routine-enable-failed", error))?;
        } else {
            crate::pid2::save_envelope_preserving_enabled_typed(&envelope)
                .map_err(|error| nap_failure("nap-routine-save-failed", error))?;
        }
    }

    nap_status()
}

pub async fn nap_status_http() -> Response {
    if !crate::gate::roster_allows("GET", "local-ai/nap").unwrap_or(false) {
        return crate::gate::api_error("local-ai/nap").into_response();
    }
    match crate::gate::blocking_task("local-ai/nap", nap_status).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}

pub async fn nap_toggle_http(body: Value) -> Response {
    if !crate::gate::roster_allows("PUT", "local-ai/nap").unwrap_or(false) {
        return crate::gate::api_error("local-ai/nap").into_response();
    }
    match crate::gate::blocking_task("local-ai/nap", move || toggle_nap(&body)).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}
