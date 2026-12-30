/// C2 route leaf.
pub const NAMESPACE: &str = "gaming/provider-keys";

use crate::error::CaduceusError;
use crate::gate::{access_attendance_admits, strip_administrative_flags};
use axum::{extract::Json, http::{HeaderMap, StatusCode}, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

const PROVIDERS: &[(&str, &str)] = &[
    ("thegamesdb", "THEGAMESDB_API_KEY"),
    ("screenscraper", "SCREENSCRAPER_API_KEY"),
];

#[derive(Deserialize)]
pub(super) struct ProviderKeysBody {
    thegamesdb_api_key: Option<String>,
    screenscraper_api_key: Option<String>,
}

fn configured(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(value)) => !value.trim().is_empty(),
        Some(Value::Object(object)) => object
            .get("configured")
            .and_then(Value::as_bool)
            .or_else(|| object.get("present").and_then(Value::as_bool))
            .unwrap_or(false),
        Some(Value::Bool(value)) => *value,
        _ => false,
    }
}

fn public_keys(value: &Value) -> Value {
    let source = value
        .get("configured")
        .or_else(|| value.get("keys"))
        .and_then(Value::as_object);
    let mut keys = Map::new();
    for (provider, env_key) in PROVIDERS {
        keys.insert((*provider).into(), json!({"configured": configured(source.and_then(|object| object.get(*env_key))), "envKey": env_key}));
    }
    Value::Object(keys)
}

// The route leaf lists the GET status step first and the POST set step second.
fn cross(serve_index: usize, payload: &Value) -> Result<Value, CaduceusError> {
    let invalid = || CaduceusError::internal("caduceus-gaming-provider-keys-serve-invalid");
    let source = crate::protocol::selected::selected_declaration(NAMESPACE).ok_or_else(invalid)?;
    let declaration: Value = serde_json::from_str(source).map_err(|_| invalid())?;
    let band = declaration["serve"][serve_index]["snake"]
        .as_str()
        .ok_or_else(invalid)?;
    crate::gate::snake::crossing_path_receipt(band, payload)
}

pub(super) async fn status() -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    match crate::shared::policy::allows_command("gaming provider-keys read") {
        Ok(true) => {
            let result = crate::gate::blocking_task("gaming provider-keys read", || {
                cross(0, &json!({}))
            })
            .await?;
            result
                .map(|mut value| {
                    let status = crate::gate::mutation_status(&value);
                    if status == StatusCode::OK {
                        let keys = public_keys(&value);
                        if let Some(receipt) = value.as_object_mut() {
                            receipt.entry("keys").or_insert(keys);
                        }
                    }
                    (status, Json(value))
                })
                .map_err(|error| {
                    crate::gate::api_error_from(
                        "gaming provider-keys read",
                        error.with_status(StatusCode::SERVICE_UNAVAILABLE),
                    )
                })
        }
        Ok(false) => Err(crate::gate::api_error("gaming provider-keys read")),
        Err(_) => Err(crate::gate::api_error_signal(
            "gaming provider-keys read",
            "caduceus-carapace-desync",
        )),
    }
}

pub(super) async fn save(
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    access_attendance_admits(&headers, &body, "POST", "/api/v1/gaming/provider-keys")?;
    strip_administrative_flags(&mut body);
    let body = serde_json::from_value::<ProviderKeysBody>(body).map_err(|_| {
        crate::gate::api_error_from(
            "gaming provider-keys save",
            CaduceusError::bad_request("caduceus-games-provider-keys-invalid"),
        )
    })?;
    let keys = [
        ("THEGAMESDB_API_KEY", body.thegamesdb_api_key),
        ("SCREENSCRAPER_API_KEY", body.screenscraper_api_key),
    ]
    .into_iter()
    .filter_map(|(name, value)| {
        value.and_then(|value| {
            (!value.trim().is_empty()).then_some((name.to_string(), Value::String(value)))
        })
    })
    .collect::<Map<_, _>>();
    if keys.is_empty() {
        return Err(crate::gate::api_error_from(
            "gaming provider-keys save",
            CaduceusError::bad_request("caduceus-games-provider-keys-empty"),
        ));
    }
    match crate::shared::policy::allows_command("gaming provider-keys save") {
        Ok(true) => {
            let result = crate::gate::blocking_task("gaming provider-keys save", move || {
                cross(1, &json!({"keys": keys}))
            })
            .await?;
            result
                .map(|value| (crate::gate::mutation_status(&value), Json(value)))
                .map_err(|error| {
                    crate::gate::api_error_from(
                        "gaming provider-keys save",
                        error.with_status(StatusCode::SERVICE_UNAVAILABLE),
                    )
                })
        }
        Ok(false) => Err(crate::gate::api_error("gaming provider-keys save")),
        Err(_) => Err(crate::gate::api_error_signal(
            "gaming provider-keys save",
            "caduceus-carapace-desync",
        )),
    }
}

/// Canonical registration seam for this leaf.
pub fn register(router: Router) -> Router {
    router
        .route("/api/v1/gaming/provider-keys", axum::routing::get(status))
        .route("/api/v1/gaming/provider-keys", axum::routing::post(save))
}
