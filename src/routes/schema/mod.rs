use crate::protocol::schema;
use axum::extract::Path;
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

async fn list() -> Response {
    match schema::try_list_json() {
        Ok(value) => Json(value).into_response(),
        Err(error) => crate::gate::api_error_from("schema", error).into_response(),
    }
}

async fn get(Path(id): Path<String>) -> Response {
    match schema::schema_bytes(&id) {
        Ok(bytes) => schema_response(bytes),
        Err(error) => crate::gate::api_error_from("schema", error).into_response(),
    }
}

async fn get_intent(Path(intent): Path<String>) -> Response {
    match schema::intent_bytes(&intent) {
        Ok(bytes) => schema_response(bytes),
        Err(error) => crate::gate::api_error_from("schema", error).into_response(),
    }
}

fn schema_response(bytes: Option<&'static str>) -> Response {
    match bytes {
        Some(bytes) => ([(CONTENT_TYPE, "application/json")], bytes).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(crate::gate::ApiErrorBody {
                ok: false,
                command: "schema".to_owned(),
                first_missing_signal: "caduceus-schema-absent".to_owned(),
            }),
        )
            .into_response(),
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router
        .route("/api/v1/schema", axum::routing::get(list))
        .route("/api/v1/schema/:id", axum::routing::get(get))
        .route(
            "/api/v1/schema/intents/*intent",
            axum::routing::get(get_intent),
        )
}
