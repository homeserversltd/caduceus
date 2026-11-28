async fn put(axum::Json(body): axum::Json<serde_json::Value>) -> axum::response::Response {
    crate::routes::memory_card_support::slot_http("rerank", body).await
}
pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/local-ai/slot/rerank", axum::routing::put(put))
}
