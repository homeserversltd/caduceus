//! One bounded slot transaction; the staff owns inventory and runtime.
use crate::shared::config;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Map, Value};
use std::{
    net::Ipv4Addr,
    sync::Mutex,
    time::{Duration, Instant},
};

type Failure = (StatusCode, Value);
static SWAP: Mutex<()> = Mutex::new(());
const LOCAL_AI_SCHEMA: &str = "appliance.local_ai.v1";
const MAX_REQUEST_CTX: u64 = 16_777_216;
const GIB: u128 = 1 << 30;
const SLOT_SETTINGS: &[&str] = &[
    "ctx",
    "flash_attn",
    "cache_type_k",
    "cache_type_v",
    "batch",
    "ubatch",
    "parallel",
    "alias",
    "pooling",
    "reasoning",
    "reasoning_budget",
    "cache_ram",
    "ui",
    "host",
];

fn failure(status: StatusCode, words: &str) -> Failure {
    (status, json!({"ok":false,"error":words}))
}
fn unavailable(words: &str) -> Failure {
    failure(StatusCode::SERVICE_UNAVAILABLE, words)
}
fn valid_file(value: &Value) -> bool {
    value.as_str().is_some_and(|file| {
        !file.is_empty()
            && file.len() <= 255
            && file.ends_with(".gguf")
            && !file.contains(['/', '\\'])
            && !file.chars().any(char::is_control)
            && file != "."
            && file != ".."
    })
}
fn role(slot: &str) -> Option<&'static str> {
    match slot {
        "brain" => Some("text-to-text"),
        "embed" => Some("embedding"),
        "ear" => Some("speech-to-text"),
        "rerank" => Some("reranking"),
        "eye" => Some("vision"),
        "mouth" => Some("text-to-speech"),
        _ => None,
    }
}

fn invalid_setting(words: impl Into<String>) -> Failure {
    (StatusCode::UNPROCESSABLE_ENTITY, Value::String(words.into()))
}

fn valid_engine_flag(key: &str, value: &Value, field: &Value) -> bool {
    let has_type = |kind: &str| {
        field["type"]
            .as_array()
            .is_some_and(|types| types.iter().any(|ty| ty.as_str() == Some(kind)))
    };
    let valid_type = match value {
        Value::Null => has_type("null"),
        Value::Bool(_) => has_type("boolean"),
        Value::Number(number) => {
            has_type("integer")
                && field["minimum"].as_i64().is_some_and(|min| {
                    // Positive integers beyond i64 still satisfy the seated minima.
                    number.as_i64().map_or_else(
                        || number.as_str().bytes().all(|byte| byte.is_ascii_digit()),
                        |integer| integer >= min,
                    )
                })
        }
        Value::String(text) => {
            has_type("string")
                && field["maxLength"]
                    .as_u64()
                    .is_none_or(|max| text.chars().count() as u64 <= max)
                && match key {
                    "alias" => {
                        !text.is_empty()
                            && !text.starts_with('-')
                            && !matches!(text.as_str(), "." | "..")
                            && text
                                .chars()
                                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    }
                    "host" => text.parse::<Ipv4Addr>().is_ok(),
                    _ => true,
                }
        }
        _ => false,
    };
    valid_type
        && field.get("enum").is_none_or(|choices| {
            choices
                .as_array()
                .is_some_and(|choices| choices.contains(value))
        })
}

fn slot_settings<'a>(
    slot: &str,
    body: &'a Map<String, Value>,
) -> Result<Vec<(&'a str, &'a Value)>, Failure> {
    let seat = crate::routes::leaf_schema::declaration(LOCAL_AI_SCHEMA)
        .ok_or_else(|| unavailable("local-ai-declaration-schema-desync"))?;
    let fields = &seat["fields"]["slots"]["fields"][slot]["fields"];
    let mut settings = Vec::new();
    for (key, value) in body {
        let key = key.as_str();
        // Admission has already consumed its PIN carrier. An empty flags room
        // is not a slot setting; nested settings are not a second input form.
        if key == "model"
            || (key == "flags"
                && (value.is_null() || value.as_object().is_some_and(Map::is_empty)))
        {
            continue;
        }
        if !SLOT_SETTINGS.contains(&key) {
            return Err(invalid_setting("Unsupported slot setting"));
        }
        let role_allows = match key {
            "pooling" => matches!(slot, "embed" | "rerank"),
            "reasoning" | "reasoning_budget" => slot == "brain",
            _ => true,
        };
        if !role_allows {
            return Err(invalid_setting(format!(
                "{key} is not available for this slot role"
            )));
        }
        if key == "ctx" {
            if !value
                .as_u64()
                .is_some_and(|ctx| (1..=MAX_REQUEST_CTX).contains(&ctx))
            {
                return Err(invalid_setting(format!(
                    "ctx must be an integer from 1 to {MAX_REQUEST_CTX}"
                )));
            }
        } else if !valid_engine_flag(key, value, &fields[key]) {
            return Err(invalid_setting(format!("Invalid value for {key}")));
        }
        settings.push((key, value));
    }
    Ok(settings)
}

fn cache_sixteenths(value: Option<&Value>) -> Result<u128, Failure> {
    match value {
        None | Some(Value::Null) => Ok(32),
        Some(value) => match value.as_str() {
            Some("f16") => Ok(32),
            Some("q8_0") => Ok(17),
            Some("q4_0") => Ok(9),
            _ => Err(unavailable("local-ai-slot-cache-type-invalid")),
        },
    }
}

fn candidate_blocks(
    save: &Value,
    current: &Value,
    body: &Map<String, Value>,
) -> Result<u128, Failure> {
    if !["ctx", "cache_type_k", "cache_type_v"]
        .iter()
        .any(|&key| body.contains_key(key))
    {
        return save["blocks"]
            .as_u64()
            .filter(|blocks| *blocks > 0)
            .map(u128::from)
            .ok_or_else(|| unavailable("local-ai-library-blocks-missing"));
    }
    let effective = |key| body.get(key).or_else(|| current.get(key));
    let ctx = effective("ctx")
        .and_then(Value::as_u64)
        .filter(|ctx| *ctx > 0)
        .ok_or_else(|| unavailable("local-ai-slot-ctx-invalid"))?;
    let file_bytes = save["file_bytes"]
        .as_u64()
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| unavailable("local-ai-library-file-bytes-missing"))?;
    let base_kv = save["kv_bytes_per_ctx"]
        .as_u64()
        .ok_or_else(|| unavailable("local-ai-library-kv-bytes-missing"))?;
    let k = cache_sixteenths(effective("cache_type_k"))?;
    let v = cache_sixteenths(effective("cache_type_v"))?;
    // Scale the f16 K+V baseline (64 sixteenths per pair). Split off
    // the remainder so multiplying by k + v cannot overflow.
    let f16_bytes = u128::from(ctx) * u128::from(base_kv);
    let kv_bytes = (f16_bytes / 64) * (k + v) + ((f16_bytes % 64) * (k + v)).div_ceil(64);
    Ok((u128::from(file_bytes) + kv_bytes).div_ceil(GIB))
}

// Shared executor bounds output and deadline. Parsed staff refusal bytes ride home;
// The library read holds one row in stats.sqlite3; other reads keep no inventory cache.
fn staff(verb: &str, args: Value) -> Result<Value, Failure> {
    let crossing = crate::gate::snake::crossing_path_with_timeout(
        &format!("local-ai/{verb}"),
        &json!({"args":args}),
        Duration::from_secs(30),
    )
    .map_err(|signal| unavailable(signal.wire_message()))?;
    let payload = crossing
        .get("receiptPayload")
        .cloned()
        .ok_or_else(|| unavailable("local-ai-staff-reply-missing"))?;
    if crossing.get("ok").and_then(Value::as_bool) != Some(true)
        || payload.get("ok").and_then(Value::as_bool) != Some(true)
        || payload.get("converged").and_then(Value::as_bool) == Some(false)
    {
        return Err((StatusCode::SERVICE_UNAVAILABLE, payload));
    }
    Ok(payload)
}

pub async fn read_http(verb: &'static str) -> Response {
    let namespace = format!("local-ai/{verb}");
    if !crate::gate::roster_allows("GET", &namespace).unwrap_or(false) {
        return crate::gate::api_error(&namespace).into_response();
    }
    #[cfg(leaf_local_ai_library)]
    if verb == "library" {
        return match crate::gate::blocking_task(&namespace, crate::shared::local_ai_library::read).await {
            Ok(Ok(value)) => Json(value).into_response(),
            Ok(Err(value)) => (StatusCode::SERVICE_UNAVAILABLE, Json(value)).into_response(),
            Err(error) => error.into_response(),
        };
    }
    match crate::gate::blocking_task(&namespace, move || staff(verb, json!([]))).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}

fn restore(
    tokens: Vec<config::JsonSetRollback>,
    original: Failure,
    reapply: Option<&str>,
) -> Failure {
    let mut failures = Vec::new();
    for token in tokens.into_iter().rev() {
        if let Err(signal) = config::restore_json_set(token) {
            failures.push(signal);
        }
    }
    if !failures.is_empty() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({
                "ok":false, "error":"local-ai-slot-restore-failed",
                "refusal":original.1, "restore_errors":failures.iter().map(crate::error::CaduceusError::wire_message).collect::<Vec<_>>()
            }),
        );
    }
    if let Some(slot) = reapply {
        if let Err(refusal) = staff("slot", json!(["apply", slot])) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "ok":false, "error":"local-ai-slot-runtime-restore-failed",
                    "config_restored":true, "runtime_restored":false,
                    "refusal":original.1, "restore_refusal":refusal.1
                }),
            );
        }
    }
    original
}

fn swap(slot: &str, body: &Value) -> Result<Value, Failure> {
    let wanted_role = role(slot).ok_or_else(|| failure(StatusCode::NOT_FOUND, "Unknown slot"))?;
    let choose_model = || failure(StatusCode::UNPROCESSABLE_ENTITY, "Choose a shelf file or null");
    let body = body.as_object().ok_or_else(choose_model)?;
    let model = body
        .get("model")
        .filter(|value| value.is_null() || valid_file(value))
        .ok_or_else(choose_model)?;
    let settings = slot_settings(slot, body)?;

    // Refuse concurrent producers rather than keeping a queue of swaps. This lock
    // spans inventory/fit, the leaf writes, apply, rollback and final card read.
    let _guard = SWAP
        .try_lock()
        .map_err(|_| failure(StatusCode::CONFLICT, "A slot change is already in progress"))?;
    let local_ai =
        config::get_json("local_ai").map_err(|error| unavailable(error.wire_message()))?["value"].clone();
    if !crate::routes::leaf_schema::accepts(LOCAL_AI_SCHEMA, &local_ai) {
        return Err(unavailable("local-ai-declaration-schema-desync"));
    }
    let current = &local_ai["slots"][slot];
    if current["role"].as_str() != Some(wanted_role) {
        return Err(unavailable("local-ai-slot-role-desync"));
    }
    let mut mmproj = Value::Null;
    if !model.is_null() {
        let library = staff("library", json!([]))?;
        let saves = library
            .get("saves")
            .and_then(Value::as_array)
            .ok_or_else(|| unavailable("local-ai-library-saves-missing"))?;
        let save = saves
            .iter()
            .find(|save| save.get("file") == Some(model))
            .ok_or_else(|| {
                failure(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Model is not on the shelf",
                )
            })?;
        if save["role"].as_str() != Some(wanted_role) {
            return Err(failure(
                StatusCode::UNPROCESSABLE_ENTITY,
                "This save belongs in a different role slot",
            ));
        }
        let blocks = candidate_blocks(save, current, body)?;
        if matches!(slot, "ear" | "eye") {
            mmproj = save.get("mmproj").cloned().unwrap_or(Value::Null);
            if !valid_file(&mmproj) {
                return Err(failure(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    if slot == "eye" {
                        "Vision save has no paired projector on the shelf"
                    } else {
                        "Speech save has no paired projector on the shelf"
                    },
                ));
            }
        }
        let card = staff("card", json!([]))?;
        let total = card["total_blocks"]
            .as_u64()
            .ok_or_else(|| unavailable("local-ai-card-total-missing"))?;
        let free = card["free_blocks"]
            .as_u64()
            .filter(|free| *free <= total)
            .ok_or_else(|| unavailable("local-ai-card-free-missing"))?;
        let held = &card["slots"][slot];
        let old_blocks = held["blocks"]
            .as_u64()
            .filter(|blocks| *blocks <= total)
            .ok_or_else(|| unavailable("local-ai-card-slot-blocks-missing"))?;
        if held["model"] != current["model"] || held["role"].as_str() != Some(wanted_role) {
            return Err(unavailable("local-ai-card-config-desync"));
        }
        if blocks > u128::from(free.saturating_add(old_blocks).min(total)) {
            return Err(failure(StatusCode::CONFLICT, "Not enough free blocks"));
        }
    }

    // Only the selected leaves change. Omitted settings and unrelated fields survive.
    // The lever's compare-before-restore token also preserves outside changes.
    let mut tokens = Vec::new();
    let mut updates = vec![(format!("local_ai.slots.{slot}.model"), model.clone())];
    if matches!(slot, "ear" | "eye") {
        updates.push((format!("local_ai.slots.{slot}.mmproj"), mmproj));
    }
    updates.extend(
        settings
            .into_iter()
            .map(|(key, value)| (format!("local_ai.slots.{slot}.{key}"), value.clone())),
    );
    for (path, value) in updates {
        let mut rollback = None;
        // The writer captures a token before its atomic write. A failed write
        // did not change that leaf; only earlier successful writes need undoing.
        if let Err(signal) = config::set_json_with_rollback(&path, value, &mut rollback) {
            return Err(restore(tokens, unavailable(signal.wire_message()), None));
        }
        if let Some(token) = rollback {
            tokens.push(token);
        }
    }
    if let Err(refusal) = staff("slot", json!(["apply", slot])) {
        return Err(restore(tokens, refusal, None));
    }
    match staff("card", json!([])) {
        Ok(card) => Ok(card),
        Err(refusal) => {
            // A swap is not accepted without its new card. Restore the narrow
            // config leaves and re-apply the old slot before returning refusal.
            Err(restore(tokens, refusal, Some(slot)))
        }
    }
}

pub async fn slot_http(slot: &'static str, mut body: Value) -> Response {
    let namespace = format!("local-ai/slot/{slot}");
    if !crate::gate::roster_allows("PUT", &namespace).unwrap_or(false) {
        return crate::gate::api_error(&namespace).into_response();
    }
    crate::gate::strip_administrative_flags(&mut body);
    match crate::gate::blocking_task(&namespace, move || {
        let started = Instant::now();
        let result = swap(slot, &body);
        // One bounded Canonical Log Line: filename is an identifier, never model
        // content or the request/response body. Invalid input is not echoed.
        let model = body.get("model").filter(|value| valid_file(value));
        eprintln!(
            "who=caduceus verb=slot target={} model={} outcome={} duration_ms={} signal={}",
            slot,
            model.unwrap_or(&Value::Null),
            if result.is_ok() { "success" } else { "refused" },
            started.elapsed().as_millis(),
            result
                .as_ref()
                .err()
                .map(|error| error.0.as_u16())
                .unwrap_or(0)
        );
        result
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((StatusCode::UNPROCESSABLE_ENTITY, Value::String(words)))) => {
            (StatusCode::UNPROCESSABLE_ENTITY, words).into_response()
        }
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}
