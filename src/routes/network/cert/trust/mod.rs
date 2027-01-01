pub use crate::routes::issue_certificate::{trust_fetch_json, trust_install_json};

pub(crate) async fn trust_fetch_values(
    server: String,
    platform: String,
    dry_run: bool,
    renew: bool,
) -> Result<
    (axum::http::StatusCode, serde_json::Value),
    (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>),
> {
    if !crate::shared::policy::allows_command("cert trust-install").unwrap_or(false) {
        return Err(crate::gate::api_error("cert trust-install"));
    }
    let result = crate::gate::blocking_task("cert trust-fetch", move || {
        trust_fetch_json(&server, &platform, dry_run, renew)
    })
    .await?;
    result
        .map(|value| (crate::gate::mutation_status(&value), value))
        .map_err(|signal| crate::gate::api_error_signal("cert trust-fetch", signal.wire_message()))
}
