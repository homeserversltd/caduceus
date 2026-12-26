use crate::gate::{api_error, api_error_signal, ApiErrorBody};
use crate::shared::{config, policy};
use axum::{
    extract::Query,
    http::StatusCode,
    Json,
};
use serde_json::Value;
use std::collections::HashMap;
fn err(command: &str, e: String) -> (StatusCode, Json<ApiErrorBody>) {
    if e.contains("config-path-invalid") {
        (
            StatusCode::BAD_REQUEST,
            Json(ApiErrorBody {
                ok: false,
                command: command.into(),
                first_missing_signal: e,
            }),
        )
    } else {
        api_error_signal(command, &e)
    }
}
async fn read<F>(
    command: &str,
    f: F,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)>
where
    F: FnOnce() -> Result<Value, String> + Send + 'static,
{
    match policy::allows_command(command) {
        Ok(true) => {
            let result = crate::gate::blocking_task(command, f).await?;
            result.map(Json).map_err(|e| err(command, e))
        }
        Ok(false) => Err(api_error(command)),
        Err(_) => Err(api_error_signal(command, "caduceus-carapace-desync")),
    }
}
pub async fn path() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    read("config path", config::path_json).await
}
pub async fn get(
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    let path = q.get("path").cloned();
    read("config get", move || {
        config::get_public_json(
            path.as_deref()
                .ok_or_else(|| "caduceus-household-config-path-invalid".to_string())?,
        )
    })
    .await
}
