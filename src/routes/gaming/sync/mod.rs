/// C2 route leaf.
pub const NAMESPACE: &str = "gaming/sync";

use axum::{extract::Json, http::StatusCode, Router};
use serde_json::{json, Value};

pub(super) async fn sync() -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)>
{
    let body = json!({});
    match crate::shared::policy::allows_command("gaming sync") {
        Ok(true) => {
            let result = crate::gate::blocking_task("gaming sync", move || {
                crate::gate::snake::crossing_path_receipt("games/sync", &body)
            })
            .await?;
            result
                .map(|value| (crate::gate::mutation_status(&value), Json(value)))
                .map_err(|error| {
                    crate::gate::api_error_from(
                        "gaming sync",
                        error.with_status(StatusCode::SERVICE_UNAVAILABLE),
                    )
                })
        }
        Ok(false) => Err(crate::gate::api_error("gaming sync")),
        Err(_) => Err(crate::gate::api_error_signal(
            "gaming sync",
            "caduceus-carapace-desync",
        )),
    }
}

/// Canonical registration seam for this leaf.
pub fn register(router: Router) -> Router {
    router
        .route("/api/v1/gaming/sync", axum::routing::post(sync))
}
