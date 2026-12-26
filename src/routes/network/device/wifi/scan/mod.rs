use axum::{extract::Json, Router};
use serde_json::Value;
mod support;
const DECLARATION: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/routes/network/device/wifi/scan/index.json"));
pub(crate) async fn route(
) -> Result<(axum::http::StatusCode, Json<Value>), (axum::http::StatusCode, Json<Value>)> {
    support::execute(
        "network device wifi scan",
        "scan",
        serde_json::json!({}),
        DECLARATION,
    )
    .await
}
pub fn register(router: Router) -> Router {
    router
}
