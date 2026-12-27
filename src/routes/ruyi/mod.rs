use axum::{
    body::Body,
    extract::{OriginalUri, Path},
    http::{header::CONTENT_TYPE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use tokio::time::Instant;

use crate::ruyi::{self, error, stream_roster, Failure, RuyiRow, RUYI_STREAM_SWEEP_TIMEOUT};

// Preserve the existing in-process entrypoints used by Beam, notifications,
// backup pairing, and the native verbatim doors.
#[cfg(leaf_notifications)]
pub(crate) use crate::ruyi::gateway;
pub(crate) use crate::ruyi::{current_identity, list_roster, local_stamp_sha, local_syzygy};
pub(crate) mod road;

fn stats_requested(uri: &axum::http::Uri) -> bool {
    uri.query()
        .is_some_and(|query| query.split('&').any(|part| part == "stats=1"))
}

fn stream_requested(uri: &axum::http::Uri) -> bool {
    uri.query()
        .is_some_and(|query| query.split('&').any(|part| part == "stream=1"))
}

async fn put(
    Path(path_mac): Path<String>,
    payload: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<RuyiRow>), Failure> {
    let Json(value) =
        payload.map_err(|_| error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"))?;
    put_row(path_mac, value).await
}

pub(crate) async fn put_row(
    path_mac: String,
    value: Value,
) -> Result<(StatusCode, Json<RuyiRow>), Failure> {
    ruyi::put_row(path_mac, value)
        .await
        .map(|row| (StatusCode::OK, Json(row)))
}

async fn list(OriginalUri(uri): OriginalUri) -> Result<Response, Failure> {
    let seat = uri
        .query()
        .is_some_and(|query| query.split('&').any(|part| part == "seat=1"));
    let include_stats = stats_requested(&uri);
    if !seat && include_stats && stream_requested(&uri) {
        return stream_list(include_stats, Instant::now() + RUYI_STREAM_SWEEP_TIMEOUT).await;
    }
    list_roster(seat, include_stats)
        .await
        .map(|roster| Json(roster).into_response())
}

async fn stream_list(include_stats: bool, deadline: Instant) -> Result<Response, Failure> {
    let frames = stream_roster(include_stats, deadline).await?;
    let mut response = Response::new(Body::from_stream(frames));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    Ok(response)
}

async fn remove(Path(mac): Path<String>) -> Result<Json<Value>, Failure> {
    remove_row(mac).await
}

pub(crate) async fn remove_row(mac: String) -> Result<Json<Value>, Failure> {
    ruyi::remove_row(mac).await.map(Json)
}

pub fn register(router: axum::Router) -> axum::Router {
    router
        .route(
            "/api/v1/ruyi/road",
            axum::routing::get(road::get).post(road::post_http),
        )
        .route("/api/v1/ruyi/:mac", axum::routing::put(put).delete(remove))
        .route("/api/v1/ruyi", axum::routing::get(list))
}
