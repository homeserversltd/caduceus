use axum::{http::StatusCode, Json};
use crate::ruyi::beam::{beam_body, BeamBody};

pub(crate) async fn route() -> Result<Json<BeamBody>, (StatusCode, Json<crate::gate::ApiErrorBody>)>
{
    beam_body().await.map(Json)
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/beam", axum::routing::get(route))
}
