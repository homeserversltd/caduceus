use crate::gate::{api_error, api_error_signal, mutation_status, ApiErrorBody};
use crate::routes::logs;
use crate::shared::{hyalos::{self, LogFilters}, policy};
use axum::{
    extract::{Json, Query},
    http::StatusCode,
};
use serde_json::{json, Value};
use std::collections::HashMap;

#[path = "hand.rs"]
pub(crate) mod hand;

pub(crate) const LOG_CLEAR_PATH: &str = "/api/v1/log/clear";

pub(crate) fn stamp_refusal(verb: &str, mut body: Value, attempted: Option<bool>) -> Value {
    if let Some(fields) = body
        .as_object_mut()
        .filter(|fields| fields.get("ok") == Some(&Value::Bool(false)))
    {
        let command = format!("log {verb}");
        let (noun, verb) = crate::shared::load_trace::refusal_stop(&command);
        let stamp = json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": noun, "verb": verb},
            "observed": {"command": command},
            "could_change_to": null,
            "attempt": attempted.map(|attempted| json!({"attempted": attempted})),
            "final_receipt": {"ok": false, "firstMissingSignal": fields.get("firstMissingSignal")},
            "command": command,
        });
        // Keep the native outcome, including the count from an interrupted clear.
        if let Value::Object(stamp) = stamp {
            for (key, value) in stamp {
                fields.entry(key).or_insert(value);
            }
        }
    }
    body
}

pub(crate) fn clear_native(body: Value) -> (StatusCode, Value) {
    match hyalos::clear_json(&body) {
        Ok(body) => (mutation_status(&body), stamp_refusal("clear", body, None)),
        Err(signal) => (
            StatusCode::BAD_REQUEST,
            stamp_refusal("clear", hyalos::door_error(signal), Some(false)),
        ),
    }
}

pub(crate) async fn appliance_logs_read_route(
    Query(query): Query<HashMap<String, String>>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "logs read";
    match policy::allows_command(COMMAND) {
        Ok(true) => {
            let offset = query
                .get("offset")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let limit = query
                .get("limit")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(logs::DEFAULT_LIMIT);
            let level = query.get("level").map(|value| value.parse::<i64>()).transpose()
                .map_err(|_| {
                    let (_, body) = api_error_signal(COMMAND, "caduceus-hyalos-read-level-invalid");
                    (StatusCode::BAD_REQUEST, body)
                })?;
            let filters = LogFilters {
                kind: query.get("kind").cloned(),
                organ: query.get("organ").cloned(),
                verb: query.get("verb").cloned(),
                level,
                since: query.get("since").cloned(),
            };
            let receipt = crate::gate::blocking_task(COMMAND, move || {
                logs::read_filtered(offset, limit, filters)
            })
            .await?;
            let status = if logs::is_failure(&receipt) {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            Ok((status, Json(receipt)))
        }
        Ok(false) => Err(api_error(COMMAND)),
        Err(_) => Err(api_error_signal(COMMAND, "caduceus-carapace-desync")),
    }
}
