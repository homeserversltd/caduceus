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

pub(crate) async fn cartridges_route() -> Result<Response, (StatusCode, Json<ApiErrorBody>)> {
    let result = crate::gate::blocking_task("cartridges read", crate::routes::cartridges_shared::passage_bytes)
        .await?;
    let bytes = result
        .map_err(|error| cartridge_error("cartridges read", error))?;
    Ok(([(CONTENT_TYPE, "application/json")], Body::from(bytes)).into_response())
}
