pub const NAMESPACE: &str = "display/projector/products";
pub use crate::routes::control_projector::*;

async fn devices_http() -> Result<
    axum::Json<serde_json::Value>,
    (
        axum::http::StatusCode,
        axum::Json<crate::gate::ApiErrorBody>,
    ),
> {
    crate::gate::gated_json(
        "pjlink devices",
        crate::routes::control_projector::devices_json,
    )
    .await
}
/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
        .route(
            "/api/v1/display/projector/products",
            axum::routing::get(devices_http),
        )
}
