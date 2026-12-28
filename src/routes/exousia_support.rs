use crate::gate::{
    access_attendance_admits, api_error_signal, blocking_task, ApiErrorBody,
};
use crate::routes::change_pin;
use axum::{
    extract::Json,
    http::{HeaderMap, StatusCode},
};
use serde_json::Value;

pub(crate) async fn pin_mode_read_route() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    blocking_task("access pin mode", crate::shared::attendance::pin_mode_json)
        .await
        .map(Json)
}

pub(crate) async fn pin_mode_route(
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    access_attendance_admits(&headers, &body, "POST", "/api/v1/access/pin/mode")?;
    let mut body = body;
    crate::gate::strip_administrative_flags(&mut body);
    blocking_task("access pin mode", move || change_pin::set_pin_mode_json(&body))
        .await?
        .map(Json)
        .map_err(|signal| api_error_signal("access pin mode", signal.wire_message()))
}
