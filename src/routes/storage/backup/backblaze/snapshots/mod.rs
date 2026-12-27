use axum::{extract::Json, http::StatusCode, Router};
use serde_json::Value;
use crate::gate::{api_error, api_error_signal, blocking_task, mutation_status, ApiErrorBody};
use crate::shared::policy;

async fn route(axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "staff intent";
    if !crate::gate::roster_allows("GET", "storage/backup/backblaze/snapshots").unwrap_or(false) {
        return Err(api_error_signal(COMMAND, "caduceus-route-off-roster"));
    }
    let mut metadata = serde_json::json!({});
    if let Some(bucket) = query.get("bucket") { metadata["bucket"] = Value::String(bucket.clone()); }
    match policy::allows_command(COMMAND) {
        Ok(true) => {
            let receipt = blocking_task(COMMAND, move || {
                crate::routes::gate_receipts::named_actuator_json("backblaze-snapshots", metadata)
            }).await?.map_err(|signal| api_error_signal(COMMAND, signal.wire_message()))?;
            Ok((mutation_status(&receipt), Json(receipt)))
        }
        Ok(false) => Err(api_error(COMMAND)),
        Err(_) => Err(api_error_signal(COMMAND, "caduceus-profile-missing")),
    }
}

pub fn register(router: Router) -> Router {
    router.route("/api/v1/storage/backup/backblaze/snapshots", axum::routing::get(route))
}
