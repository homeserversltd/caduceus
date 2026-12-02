pub use crate::routes::issue_certificate::{trust_fetch_json, trust_install_json};

pub(crate) async fn trust_fetch_values(
    server: String,
    platform: String,
    renew: bool,
) -> Result<
    (axum::http::StatusCode, axum::Json<serde_json::Value>),
    (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>),
> {
    if !crate::shared::policy::allows_command("cert trust-install").unwrap_or(false) {
        return Err(crate::gate::api_error("cert trust-install"));
    }
    let result = crate::gate::blocking_task("cert trust-fetch", move || {
        trust_fetch_json(&server, &platform, renew)
    })
    .await?;
    result
        .map(|value| (crate::gate::mutation_status(&value), axum::Json(value)))
        .map_err(|signal| crate::gate::api_error_signal("cert trust-fetch", &signal))
}

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
