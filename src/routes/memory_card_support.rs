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
const APPLY_TIMEOUT: Duration = Duration::from_secs(75);
const PROTECTED_SLOT_KEYS: &[&str] = &["role", "port", "lan", "mmproj"];
const ROPE_YARN_KNOBS: &[&str] = &[
    "rope_scale",
    "rope_freq_scale",
    "yarn_orig_ctx",
    "yarn_ext_factor",
    "yarn_attn_factor",
    "yarn_beta_fast",
    "yarn_beta_slow",
];
const YARN_KNOBS: &[&str] = &[
    "yarn_orig_ctx",
    "yarn_ext_factor",
    "yarn_attn_factor",
    "yarn_beta_fast",
    "yarn_beta_slow",
];

enum ParamAdmission<'a> {
    Applicable(&'a Value),
    KnownInapplicable,
    Protected,
    Unknown,
}

fn failure(status: StatusCode, words: &str) -> Failure {
    (status, json!({"ok":false,"error":words}))
}
fn failure_with_signal(
    status: StatusCode,
    words: &str,
    signal: &str,
    detail: Option<&Value>,
) -> Failure {
    let mut body = json!({"ok": false, "error": words, "first_missing_signal": signal});
    if let Some(detail) = detail {
        body["detail"] = detail.clone();
    }
    (status, body)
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
fn slot_role<'a>(seat: &'a Value, slot: &str) -> Option<&'a str> {
    seat["fields"]["slots"]["fields"][slot]["fields"]["role"]["const"].as_str()
}

fn classify_slot_key<'a>(seat: &'a Value, role: &str, key: &str) -> ParamAdmission<'a> {
    if PROTECTED_SLOT_KEYS.contains(&key) {
        return ParamAdmission::Protected;
    }
    let Some(param_def) = seat
        .get("parameters")
        .and_then(Value::as_object)
        .and_then(|params| params.get(key))
    else {
        return ParamAdmission::Unknown;
    };
    let applicable = seat["model_types"][role]["parameters"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(key)));
    if applicable {
        ParamAdmission::Applicable(param_def)
    } else {
        ParamAdmission::KnownInapplicable
    }
}

fn invalid_setting(words: impl AsRef<str>) -> Failure {
    failure_with_signal(
        StatusCode::UNPROCESSABLE_ENTITY,
        words.as_ref(),
        "local-ai-slot-setting-invalid",
        None,
    )
}

fn as_i128(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

fn valid_engine_flag(key: &str, value: &Value, field: &Value) -> bool {
    let has_type = |kind: &str| match &field["type"] {
        Value::String(ty) => ty == kind,
        Value::Array(types) => types.iter().any(|ty| ty.as_str() == Some(kind)),
        _ => false,
    };
    let valid_type = match value {
        Value::Null => has_type("null"),
        Value::Bool(_) => has_type("boolean"),
        Value::Number(number) => {
            if has_type("integer") {
                let Some(integer) = number
                    .as_i64()
                    .map(i128::from)
                    .or_else(|| number.as_u64().map(i128::from))
                else {
                    return false;
                };
                let min_ok = field
                    .get("minimum")
                    .and_then(as_i128)
                    .is_none_or(|min| integer >= min);
                let max_ok = field
                    .get("maximum")
                    .and_then(as_i128)
                    .is_none_or(|max| integer <= max);
                let excl_min_ok = field
                    .get("exclusiveMinimum")
                    .and_then(as_i128)
                    .is_none_or(|min| integer > min);
                let excl_max_ok = field
                    .get("exclusiveMaximum")
                    .and_then(as_i128)
                    .is_none_or(|max| integer < max);
                min_ok && max_ok && excl_min_ok && excl_max_ok
            } else if has_type("number") {
                let Some(float) = number
                    .as_f64()
                    .filter(|v| v.is_finite() && (*v as f32).is_finite())
                else {
                    return false;
                };
                let min_ok = field
                    .get("minimum")
                    .and_then(Value::as_f64)
                    .is_none_or(|min| float >= min);
                let max_ok = field
                    .get("maximum")
                    .and_then(Value::as_f64)
                    .is_none_or(|max| float <= max);
                let excl_min_ok = field
                    .get("exclusiveMinimum")
                    .and_then(Value::as_f64)
                    .is_none_or(|min| float > min);
                let excl_max_ok = field
                    .get("exclusiveMaximum")
                    .and_then(Value::as_f64)
                    .is_none_or(|max| float < max);
                let yarn_domain_ok = match key {
                    "yarn_ext_factor" => float == -1.0 || (0.0..=1.0).contains(&float),
                    "yarn_attn_factor" | "yarn_beta_fast" | "yarn_beta_slow" => {
                        float == -1.0 || float > 0.0
                    }
                    _ => true,
                };
                min_ok && max_ok && excl_min_ok && excl_max_ok && yarn_domain_ok
            } else {
                false
            }
        }
        Value::String(text) => {
            has_type("string")
                && field["maxLength"]
                    .as_u64()
                    .is_none_or(|max| text.chars().count() as u64 <= max)
                && (field["format"].as_str() != Some("ipv4")
                    || text.parse::<Ipv4Addr>().is_ok())
                && if key == "alias" {
                    !text.is_empty()
                        && !text.starts_with('-')
                        && !matches!(text.as_str(), "." | "..")
                        && text
                            .chars()
                            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                } else {
                    true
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
    seat: &'a Value,
    role: &str,
    body: &'a Map<String, Value>,
) -> Result<(Vec<(&'a str, &'a Value)>, usize), Failure> {
    let mut settings = Vec::new();
    let mut skipped = 0usize;
    for (key, value) in body {
        let key = key.as_str();
        // Admission has already consumed its PIN carrier. Any residual flags
        // room is skipped unconditionally and never persisted or forwarded.
        if key == "model" || key == "flags" {
            continue;
        }
        let param_def = match classify_slot_key(seat, role, key) {
            ParamAdmission::Applicable(def) => def,
            ParamAdmission::KnownInapplicable => {
                return Err(invalid_setting(format!(
                    "{key} is not available for this slot role"
                )));
            }
            ParamAdmission::Protected => {
                return Err(invalid_setting(format!(
                    "{key} is managed by slot configuration authority and cannot be changed through this door"
                )));
            }
            ParamAdmission::Unknown => {
                skipped += 1;
                continue;
            }
        };
        if !valid_engine_flag(key, value, param_def) {
            if key == "ctx" {
                let max = param_def
                    .get("maximum")
                    .and_then(as_i128)
                    .unwrap_or_else(|| i128::from(MAX_REQUEST_CTX));
                return Err(invalid_setting(format!(
                    "ctx must be an integer from 1 to {max}"
                )));
            }
            return Err(invalid_setting(format!("Invalid value for {key}")));
        }
        if key == "ctx"
            && param_def.get("maximum").is_none()
            && !value
                .as_u64()
                .is_some_and(|ctx| (1..=MAX_REQUEST_CTX).contains(&ctx))
        {
            return Err(invalid_setting(format!(
                "ctx must be an integer from 1 to {MAX_REQUEST_CTX}"
            )));
        }
        settings.push((key, value));
    }
    Ok((settings, skipped))
}

fn cache_sixteenths(value: Option<&Value>) -> Result<u128, Failure> {
    match value {
        None | Some(Value::Null) => Ok(32),
        Some(value) => match value.as_str() {
            Some("f32") => Ok(64),
            Some("f16") | Some("bf16") => Ok(32),
            Some("q8_0") => Ok(17),
            Some("q5_1") => Ok(12),
            Some("q5_0") => Ok(11),
            Some("q4_1") => Ok(10),
            Some("q4_0") | Some("iq4_nl") => Ok(9),
            _ => Err(unavailable("local-ai-slot-cache-type-invalid")),
        },
    }
}

fn is_quantized_cache(value: Option<&Value>) -> bool {
    matches!(
        value.and_then(Value::as_str),
        Some("q8_0" | "q4_0" | "q4_1" | "iq4_nl" | "q5_0" | "q5_1")
    )
}

fn effective_setting<'a>(
    current: &'a Value,
    settings: &[(&str, &'a Value)],
    key: &str,
) -> Option<&'a Value> {
    settings
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .or_else(|| current.get(key))
}

fn uses_shelf_estimate(current: &Value, settings: &[(&str, &Value)]) -> bool {
    effective_setting(current, settings, "kv_offload").and_then(Value::as_bool) != Some(false)
        && !settings.iter().any(|(key, value)| {
            matches!(
                *key,
                "ctx" | "cache_type_k" | "cache_type_v" | "kv_offload" | "swa_full"
            ) && current.get(*key) != Some(*value)
        })
}

fn candidate_vram_bytes(
    save: &Value,
    current: &Value,
    settings: &[(&str, &Value)],
) -> Result<u128, Failure> {
    if uses_shelf_estimate(current, settings) {
        if let Some(bytes) = save["vram_bytes"].as_u64() {
            return Ok(u128::from(bytes));
        }
    }
    let effective = |key: &str| effective_setting(current, settings, key);
    let bytes = |key: &str| save[key].as_u64();
    let file_bytes = save["file_bytes"]
        .as_u64()
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| unavailable("local-ai-library-file-bytes-missing"))?;
    let invalid_ctx = || unavailable("local-ai-slot-ctx-invalid");
    let kv_bytes = if effective("kv_offload").and_then(Value::as_bool) == Some(false) {
        0u128
    } else {
        let ctx = effective("ctx")
            .and_then(Value::as_u64)
            .filter(|ctx| *ctx > 0)
            .ok_or_else(|| unavailable("local-ai-slot-ctx-invalid"))?;
        let k = cache_sixteenths(effective("cache_type_k"))?;
        let v = cache_sixteenths(effective("cache_type_v"))?;
        let full_k = bytes("full_kv_k_bytes_per_ctx").or_else(|| bytes("kv_k_bytes_per_ctx"));
        let full_v = bytes("full_kv_v_bytes_per_ctx").or_else(|| bytes("kv_v_bytes_per_ctx"));
        match (full_k, full_v) {
            (Some(kv_k), Some(kv_v)) => {
                let window = bytes("sliding_window").unwrap_or(0);
                let swa_tokens = if effective("swa_full").and_then(Value::as_bool) == Some(true)
                    || window == 0
                {
                    ctx
                } else {
                    ctx.min(window)
                };
                let full = u128::from(kv_k) * k + u128::from(kv_v) * v;
                let swa = u128::from(bytes("swa_kv_k_bytes_per_ctx").unwrap_or(0)) * k
                    + u128::from(bytes("swa_kv_v_bytes_per_ctx").unwrap_or(0)) * v;
                u128::from(ctx)
                    .checked_mul(full)
                    .zip(u128::from(swa_tokens).checked_mul(swa))
                    .and_then(|(full, swa)| full.checked_add(swa))
                    .ok_or_else(invalid_ctx)?
                    .div_ceil(32)
            }
            _ => {
                let base_kv = save["kv_bytes_per_ctx"]
                    .as_u64()
                    .ok_or_else(|| unavailable("local-ai-library-kv-bytes-missing"))?;
                u128::from(ctx)
                    .checked_mul(u128::from(base_kv))
                    .and_then(|f16_bytes| f16_bytes.checked_mul(k + v))
                    .ok_or_else(invalid_ctx)?
                    .div_ceil(64)
            }
        }
    };
    (u128::from(file_bytes) + u128::from(bytes("runtime_pad_bytes").unwrap_or(0)))
        .checked_add(kv_bytes)
        .ok_or_else(invalid_ctx)
}

fn check_vram(
    card: &Value,
    held: &Value,
    save: &Value,
    current: &Value,
    settings: &[(&str, &Value)],
) -> Result<(), Failure> {
    let crowded = |words| {
        failure_with_signal(
            StatusCode::CONFLICT,
            words,
            "local-ai-not-enough-vram",
            None,
        )
    };
    if let Some(free_bytes) = card["free_bytes"].as_u64() {
        let total = card["total_bytes"]
            .as_u64()
            .ok_or_else(|| unavailable("local-ai-card-total-missing"))?;
        let sys = card["sys_bytes"]
            .as_u64()
            .ok_or_else(|| unavailable("local-ai-card-system-bytes-missing"))?;
        let needed = candidate_vram_bytes(save, current, settings)?;
        if needed > u128::from(total.saturating_sub(sys)) {
            return Err(failure_with_signal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Model exceeds this GPU's available memory",
                "local-ai-exceeds-gpu",
                None,
            ));
        }
        let held_bytes = held["vram_bytes"].as_u64().unwrap_or(0);
        if needed > u128::from(free_bytes.saturating_add(held_bytes)) {
            return Err(crowded("Not enough free memory"));
        }
        return Ok(());
    }

    // A staff predating continuous accounting still speaks whole GiB blocks.
    let total = card["total_blocks"]
        .as_u64()
        .ok_or_else(|| unavailable("local-ai-card-total-missing"))?;
    let free = card["free_blocks"]
        .as_u64()
        .filter(|free| *free <= total)
        .ok_or_else(|| unavailable("local-ai-card-free-missing"))?;
    let old_blocks = held["blocks"]
        .as_u64()
        .filter(|blocks| *blocks <= total)
        .ok_or_else(|| unavailable("local-ai-card-slot-blocks-missing"))?;
    let blocks = if uses_shelf_estimate(current, settings) {
        save["blocks"]
            .as_u64()
            .filter(|blocks| *blocks > 0)
            .map(u128::from)
            .ok_or_else(|| unavailable("local-ai-library-blocks-missing"))?
    } else {
        candidate_vram_bytes(save, current, settings)?.div_ceil(GIB)
    };
    if blocks > u128::from(free.saturating_add(old_blocks).min(total)) {
        return Err(crowded("Not enough free blocks"));
    }
    Ok(())
}

// Shared executor bounds output and deadline. Parsed staff refusal bytes ride home;
// The library read holds one row in stats.sqlite3; other reads keep no inventory cache.
fn staff(verb: &str, args: Value) -> Result<Value, Failure> {
    staff_cross(&format!("local-ai/{verb}"), &json!({"args":args}))
}

fn staff_cross(band: &str, payload: &Value) -> Result<Value, Failure> {
    staff_cross_with_timeout(band, payload, Duration::from_secs(30))
}

fn staff_cross_with_timeout(band: &str, payload: &Value, timeout: Duration) -> Result<Value, Failure> {
    let crossing = crate::gate::snake::crossing_path_with_timeout(band, payload, timeout)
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
        return match crate::gate::blocking_task(&namespace, crate::stats::local_ai_library::read).await {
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
    reapply: Option<(&str, &str)>,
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
    if let Some((band, slot)) = reapply {
        if let Err(refusal) = staff_cross_with_timeout(band, &json!({"slot": slot}), APPLY_TIMEOUT) {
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

fn swap(slot: &str, band: &str, body: &Value, skipped: &mut usize) -> Result<Value, Failure> {
    let seat = crate::protocol::schema::declaration(LOCAL_AI_SCHEMA)
        .ok_or_else(|| unavailable("local-ai-declaration-schema-desync"))?;
    let wanted_role = slot_role(seat, slot)
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "Unknown slot"))?;
    let choose_model = || {
        failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Choose a shelf file or null",
            "local-ai-slot-file-invalid",
            None,
        )
    };
    let body = body.as_object().ok_or_else(choose_model)?;
    let model = body
        .get("model")
        .filter(|value| value.is_null() || valid_file(value))
        .ok_or_else(choose_model)?;
    let (settings, skipped_count) = slot_settings(seat, wanted_role, body)?;
    *skipped = skipped_count;

    // Refuse concurrent producers rather than keeping a queue of swaps. This lock
    // spans inventory/fit, the leaf writes, apply, rollback and final card read.
    let _guard = SWAP.try_lock().map_err(|_| {
        failure_with_signal(
            StatusCode::CONFLICT,
            "A slot change is already in progress",
            "local-ai-slot-busy",
            None,
        )
    })?;
    let local_ai =
        config::get_json("local_ai").map_err(|error| unavailable(error.wire_message()))?["value"].clone();
    if !crate::protocol::schema::accepts(LOCAL_AI_SCHEMA, &local_ai) {
        return Err(unavailable("local-ai-declaration-schema-desync"));
    }
    let current = &local_ai["slots"][slot];
    if current["role"].as_str() != Some(wanted_role) {
        return Err(unavailable("local-ai-slot-role-desync"));
    }
    let effective = |key: &str| effective_setting(current, &settings, key);
    if effective("flash_attn").and_then(Value::as_str) == Some("off")
        && is_quantized_cache(effective("cache_type_v"))
    {
        return Err(failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Quantized V cache requires flash_attn on or auto",
            "local-ai-slot-quantized-v-requires-flash-attn",
            None,
        ));
    }
    if effective("cpu_moe").and_then(Value::as_bool) == Some(true)
        && effective("n_cpu_moe")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
    {
        return Err(failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "cpu_moe and n_cpu_moe cannot both be active",
            "local-ai-slot-cpu-moe-conflict",
            None,
        ));
    }
    let is_set = |key: &str| effective(key).is_some_and(|value| !value.is_null());
    if is_set("rope_scale") && is_set("rope_freq_scale") {
        return Err(failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rope_scale and rope_freq_scale cannot both be set",
            "local-ai-slot-rope-scale-conflict",
            None,
        ));
    }
    if effective("rope_scaling").and_then(Value::as_str) == Some("none")
        && ROPE_YARN_KNOBS.iter().any(|key| is_set(key))
    {
        return Err(failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rope_scaling none cannot be combined with RoPE or YaRN parameters",
            "local-ai-slot-rope-scaling-conflict",
            None,
        ));
    }
    if effective("rope_scaling").and_then(Value::as_str) == Some("linear")
        && YARN_KNOBS.iter().any(|key| is_set(key))
    {
        return Err(failure_with_signal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rope_scaling linear cannot be combined with YaRN parameters",
            "local-ai-slot-rope-scaling-conflict",
            None,
        ));
    }
    let mut mmproj = Value::Null;
    let library;
    let save = if model.is_null() {
        None
    } else {
        library = staff("library", json!([]))?;
        let saves = library
            .get("saves")
            .and_then(Value::as_array)
            .ok_or_else(|| unavailable("local-ai-library-saves-missing"))?;
        let save = saves
            .iter()
            .find(|save| save.get("file") == Some(model))
            .ok_or_else(|| {
                failure_with_signal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Model is not on the shelf",
                    "local-ai-model-not-on-shelf",
                    None,
                )
            })?;
        if save["role"].as_str() != Some(wanted_role) {
            return Err(failure_with_signal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "This save belongs in a different role slot",
                "local-ai-slot-model-role-mismatch",
                None,
            ));
        }
        if save.get("selectable").and_then(Value::as_bool) != Some(true) {
            return Err(failure_with_signal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "This save cannot be selected",
                save["first_missing_signal"]
                    .as_str()
                    .unwrap_or("local-ai-save-unselectable"),
                save.get("incompatible_detail"),
            ));
        }
        if matches!(slot, "ear" | "eye") {
            mmproj = save.get("mmproj").cloned().unwrap_or(Value::Null);
            if !valid_file(&mmproj) {
                return Err(failure_with_signal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    if slot == "eye" {
                        "Vision save has no paired projector on the shelf"
                    } else {
                        "Speech save has no paired projector on the shelf"
                    },
                    "local-ai-mmproj-missing",
                    None,
                ));
            }
        }
        Some(save)
    };

    if slot == "brain" || save.is_some() {
        let card = staff("card", json!([]))?;
        let hermes = &card["consumers"]["hermes"];
        if slot == "brain" && hermes["active_local"].as_bool() == Some(true) {
            let min_ctx = hermes["min_ctx"].as_u64().unwrap_or(65_536);
            let ctx = effective("ctx").and_then(Value::as_u64).unwrap_or(0);
            let parallel = effective("parallel")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1);
            if model.is_null() || ctx / parallel < min_ctx {
                return Err(failure_with_signal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Hermes is using this local model and requires at least 65,536 context per slot. Switch Hermes to cloud first.",
                    "local-ai-hermes-requires-64k-context",
                    None,
                ));
            }
        }
        if let Some(save) = save {
            let held = &card["slots"][slot];
            if held["model"] != current["model"] || held["role"].as_str() != Some(wanted_role) {
                return Err(unavailable("local-ai-card-config-desync"));
            }
            check_vram(&card, held, save, current, &settings)?;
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
    if let Err(refusal) = staff_cross_with_timeout(band, &json!({"slot": slot}), APPLY_TIMEOUT) {
        return Err(restore(tokens, refusal, None));
    }
    match staff("card", json!([])) {
        Ok(card) => Ok(card),
        Err(refusal) => {
            // A swap is not accepted without its new card. Restore the narrow
            // config leaves and re-apply the old slot before returning refusal.
            Err(restore(tokens, refusal, Some((band, slot))))
        }
    }
}

pub async fn slot_http(slot: &'static str, mut body: Value) -> Response {
    let namespace = format!("local-ai/slot/{slot}");
    if !crate::gate::roster_allows("PUT", &namespace).unwrap_or(false) {
        return crate::gate::api_error(&namespace).into_response();
    }
    let Some(declaration) = crate::protocol::selected::selected_declaration(&namespace)
        .and_then(|source| serde_json::from_str::<Value>(source).ok())
    else {
        return crate::gate::api_error_signal(&namespace, "caduceus-carapace-desync").into_response();
    };
    let Some(band) = declaration["serve"][0]["snake"].as_str().map(str::to_owned) else {
        return crate::gate::api_error_signal(&namespace, "caduceus-carapace-desync").into_response();
    };
    crate::gate::strip_administrative_flags(&mut body);
    match crate::gate::blocking_task(&namespace, move || {
        let started = Instant::now();
        let mut skipped = 0usize;
        let result = swap(slot, &band, &body, &mut skipped);
        // One bounded Canonical Log Line: filename is an identifier, never model
        // content or the request/response body. Invalid input is not echoed.
        let model = body.get("model").filter(|value| valid_file(value));
        eprintln!(
            "who=caduceus verb=slot target={} model={} outcome={} duration_ms={} signal={} skipped={}",
            slot,
            model.unwrap_or(&Value::Null),
            if result.is_ok() { "success" } else { "refused" },
            started.elapsed().as_millis(),
            result
                .as_ref()
                .err()
                .map(|error| error.0.as_u16())
                .unwrap_or(0),
            skipped
        );
        result
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((status, value))) => (status, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}
