async fn route(
    actor: Option<axum::Extension<crate::gate::VerifiedActor>>,
    body: Result<axum::Json<serde_json::Value>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    crate::routes::thyrsus_support::handle_with_actor(
        crate::routes::thyrsus_support::Verb::ForgeToken,
        actor.map(|a| a.0 .0).unwrap_or("owner"),
        body,
    )
    .await
}
pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/thyrsus/forge-token", axum::routing::post(route))
}
