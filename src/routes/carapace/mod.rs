use axum::{routing::get, Json, Router};
use serde_json::Value;

async fn carapace() -> Result<Json<Value>, (axum::http::StatusCode, Json<crate::gate::ApiErrorBody>)> {
    crate::shared::config::carapace_with_build_identity()
        .map(|mut value| {
            value["ok"] = Value::Bool(true);
            Json(value)
        })
        .map_err(|error| crate::gate::api_error_from("carapace", error))
}

pub fn register(router: Router) -> Router {
    router.route("/api/v1/carapace", get(carapace))
}
