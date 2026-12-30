use axum::extract::Json;
use serde_json::Value;
const DECLARATION: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/routes/network/device/wifi/scan/index.json"));
pub(crate) async fn route(
) -> Result<(axum::http::StatusCode, Json<Value>), (axum::http::StatusCode, Json<Value>)> {
    crate::routes::wifi_support::execute(
        "network device wifi scan",
        "scan",
        serde_json::json!({}),
        DECLARATION,
    )
    .await
}
