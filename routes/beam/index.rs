use axum::{http::StatusCode, Json};
use serde::Serialize;

const CADUCEUS_BUILD_SHA: Option<&str> = option_env!("CADUCEUS_BUILD_SHA");

#[derive(Serialize)]
pub(crate) struct BeamBody {
    schema: &'static str,
    ok: bool,
    service: &'static str,
    profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hostname: Option<String>,
    caduceus_sha: &'static str,
    env_sha: &'static str,
    rustc_version: &'static str,
    gui_face: Option<&'static str>,
    syzygy_sha: Option<String>,
    stamp_sha: Option<String>,
    seats: &'static serde_json::Value,
}

pub(crate) async fn route() -> Result<Json<BeamBody>, (StatusCode, Json<crate::gate::ApiErrorBody>)>
{
    beam_body().await.map(Json)
}

pub(crate) async fn beam_body() -> Result<BeamBody, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let failure = |signal: &str| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(crate::gate::ApiErrorBody {
                ok: false,
                command: "beam".to_owned(),
                first_missing_signal: signal.to_owned(),
            }),
        )
    };
    let (syzygy_sha, stamp_sha) = crate::gate::blocking_task("beam", || {
        let syzygy_sha = crate::routes::leaf_ruyi::local_syzygy()?;
        let stamp_sha = crate::routes::leaf_ruyi::local_stamp_sha()?;
        Ok::<_, String>((syzygy_sha, stamp_sha))
    })
    .await?
    .map_err(|_| failure("caduceus-ruyi-store-failed"))?;
    let profile = crate::routes::profile_routes::ACTIVE_PROFILE.to_owned();
    let gui_face = crate::routes::profile_routes::ACTIVE_GUI_FACE;
    let body = BeamBody {
        schema: crate::routes::leaf_schema::beam_schema(),
        ok: true,
        service: "caduceus",
        profile,
        hostname: std::fs::read_to_string(crate::shared::config::path("etc/hostname"))
            .ok()
            .map(|hostname| hostname.trim().to_owned())
            .filter(|hostname| !hostname.is_empty()),
        caduceus_sha: CADUCEUS_BUILD_SHA.unwrap_or("unset"),
        env_sha: env!("CADUCEUS_BUILD_ENV_SHA"),
        rustc_version: option_env!("CADUCEUS_BUILD_RUSTC_VERSION").unwrap_or("unset"),
        gui_face,
        syzygy_sha,
        stamp_sha,
        seats: crate::routes::leaf_schema::initialize().map_err(|_| failure("caduceus-seat-foreign"))?,
    };
    let value = serde_json::to_value(&body).map_err(|_| failure("caduceus-schema-desync"))?;
    if !crate::routes::leaf_schema::accepts(body.schema, &value) {
        return Err(failure("caduceus-schema-desync"));
    }
    Ok(body)
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/beam", axum::routing::get(route))
}
