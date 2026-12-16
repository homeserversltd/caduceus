use axum::{http::StatusCode, response::{IntoResponse, Response}, Json, Router};

async fn read() -> Response {
    let namespace = "update/posture";
    if !crate::gate::roster_allows("GET", namespace).unwrap_or(false) {
        return crate::gate::api_error(namespace).into_response();
    }
    match crate::gate::blocking_task(namespace, crate::shared::harmonia_posture::read).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(value)) => (StatusCode::SERVICE_UNAVAILABLE, Json(value)).into_response(),
        Err(error) => error.into_response(),
    }
}
pub fn register(router: Router) -> Router {
    router.route("/api/v1/update/posture", axum::routing::get(read))
}
