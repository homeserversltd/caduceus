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

impl BeamBody {
    pub(super) fn into_roster_parts(self) -> (Option<String>, super::peers::BeamOverlay) {
        (
            self.hostname,
            super::peers::BeamOverlay {
                caduceus_sha: Some(self.caduceus_sha.to_owned()),
                env_sha: Some(self.env_sha.to_owned()),
                rustc_version: Some(self.rustc_version.to_owned()),
                profile: Some(self.profile),
                gui_face: self.gui_face.map(str::to_owned),
                syzygy_sha: self.syzygy_sha,
                stamp_sha: self.stamp_sha,
            },
        )
    }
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
    let (syzygy_sha, stamp_sha, hostname) = crate::gate::blocking_task("beam", || {
        let syzygy_sha = super::local_syzygy()?;
        let stamp_sha = super::local_stamp_sha()?;
        let hostname = std::fs::read_to_string(crate::shared::config::path("etc/hostname"))
            .ok()
            .map(|hostname| hostname.trim().to_owned())
            .filter(|hostname| !hostname.is_empty());
        Ok::<_, String>((syzygy_sha, stamp_sha, hostname))
    })
    .await?
    .map_err(|_| failure("caduceus-ruyi-store-failed"))?;
    let profile = crate::protocol::profile_routes::ACTIVE_PROFILE.to_owned();
    let gui_face = crate::protocol::profile_routes::ACTIVE_GUI_FACE;
    let body = BeamBody {
        schema: crate::protocol::schema::beam_schema(),
        ok: true,
        service: "caduceus",
        profile,
        hostname,
        caduceus_sha: CADUCEUS_BUILD_SHA.unwrap_or("unset"),
        env_sha: env!("CADUCEUS_BUILD_ENV_SHA"),
        rustc_version: option_env!("CADUCEUS_BUILD_RUSTC_VERSION").unwrap_or("unset"),
        gui_face,
        syzygy_sha,
        stamp_sha,
        seats: crate::protocol::schema::initialize().map_err(|_| failure("caduceus-seat-foreign"))?,
    };
    let value = serde_json::to_value(&body).map_err(|_| failure("caduceus-schema-desync"))?;
    if !crate::protocol::schema::accepts(body.schema, &value) {
        return Err(failure("caduceus-schema-desync"));
    }
    Ok(body)
}
