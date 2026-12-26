use crate::gate::ApiErrorBody;
use axum::{
    body::Body,
    extract::Json,
    http::{header::CONTENT_TYPE, StatusCode},
    response::{IntoResponse, Response},
};

fn cartridge_error(
    command: &str,
    error: crate::routes::cartridges_shared::CartridgeError,
) -> (StatusCode, Json<ApiErrorBody>) {
    (
        StatusCode::from_u16(error.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
        Json(ApiErrorBody {
            ok: false,
            command: command.to_string(),
            first_missing_signal: error.signal.to_string(),
        }),
    )
}

async fn cartridge_registry_bytes() -> Result<Vec<u8>, (StatusCode, Json<ApiErrorBody>)> {
    let result = crate::gate::blocking_task("cartridges read", crate::routes::cartridges_shared::passage_bytes)
        .await?;
    result.map_err(|error| cartridge_error("cartridges read", error))
}

pub(crate) async fn cartridge_registry_json(
) -> Result<Result<serde_json::Value, serde_json::Error>, (StatusCode, Json<ApiErrorBody>)> {
    let bytes = cartridge_registry_bytes().await?;
    Ok(serde_json::from_slice(&bytes))
}

pub(crate) async fn cartridges_route() -> Result<Response, (StatusCode, Json<ApiErrorBody>)> {
    // This HTTP endpoint passes through the registry file even if its JSON is invalid.
    let bytes = cartridge_registry_bytes().await?;
    Ok(([(CONTENT_TYPE, "application/json")], Body::from(bytes)).into_response())
}
