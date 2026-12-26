/// C2 route leaf.
pub const NAMESPACE: &str = "network/dhcp/statistics";


use crate::gate::ApiErrorBody;
use crate::routes::network_read_route;
use axum::{http::StatusCode, response::Json, Router};
use serde_json::Value;

async fn dhcp_statistics_read_route() -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    network_read_route("network dhcp statistics").await
}

/// Canonical registration seam; legacy aliases remain hoisted to the same body.
pub fn register(router: Router) -> Router {
    router.route("/api/v1/network/dhcp/statistics", axum::routing::get(dhcp_statistics_read_route))
}
