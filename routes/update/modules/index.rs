use crate::shared::config;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path};

pub const NAMESPACE: &str = "update/modules";

fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn read_manifest(modules_dir: &Path, id: &str) -> Option<Value> {
    let path = modules_dir.join(id).join("manifest.json");
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()
        .filter(Value::is_object)
}

fn manifest_repo(manifest: &Value) -> Option<String> {
    let short = |value: &Value| {
        value.as_str().map(str::trim).filter(|s| !s.is_empty())
            .and_then(|s| s.rsplit('/').next())
            .filter(|s| !s.is_empty()).map(str::to_owned)
    };
    manifest.get("repo").and_then(short).or_else(|| {
        manifest.get("ladder")?.as_array()?.iter().find_map(|step| {
            let args = step.get("args")?;
            args.get("release_repo").and_then(short)
                .or_else(|| args.get("component").and_then(Value::as_str).map(str::trim)
                    .filter(|s| !s.is_empty()).map(str::to_owned))
        })
    })
}

pub(crate) fn modules_json() -> Result<Value, String> {
    let profile_path = config::path(&config::harmonia_profile_index_path()?);
    let text = fs::read_to_string(&profile_path)
        .map_err(|_| "caduceus-harmonia-profile-unreadable".to_string())?;
    let profile: Value =
        serde_json::from_str(&text).map_err(|_| "caduceus-harmonia-profile-invalid".to_string())?;
    let members = profile
        .get("modules")
        .and_then(Value::as_array)
        .ok_or_else(|| "caduceus-harmonia-profile-modules-missing".to_string())?;
    let ids = members
        .iter()
        .filter_map(|module| {
            module
                .as_str()
                .or_else(|| module.get("id").and_then(Value::as_str))
        })
        .filter(|id| valid_module_id(id))
        .collect::<BTreeSet<_>>();
    let profile_dir = profile_path
        .parent()
        .ok_or_else(|| "caduceus-harmonia-profile-directory-missing".to_string())?;
    let modules_dir = profile_dir.join("modules");
    let shared_modules_dir = profile_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| "caduceus-harmonia-profile-directory-missing".to_string())?
        .join("shared")
        .join("modules");
    let receipt = crate::routes::toggle_harmonia_module::staff_list()?;
    let disabled = receipt.get("disabled_modules").and_then(Value::as_array)
        .ok_or_else(|| "caduceus-agathodaimon-invalid-receipt".to_string())?;
    let disabled_ids = disabled.iter().map(|item| item.as_str().ok_or_else(|| "caduceus-agathodaimon-invalid-receipt".to_string()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let safe_modules = config::configured_safe_modules();
    Ok(json!({
        "ok": true,
        "fire_seal": config::compiled_fire_seal(),
        "modules": ids
            .into_iter()
            .map(|id| {
                let enabled = !disabled_ids.contains(id);
                let manifest = read_manifest(&modules_dir, id)
                    .or_else(|| read_manifest(&shared_modules_dir, id));
                let field = |key: &str| manifest.as_ref()?.get(key)?.as_str();
                let (title, summary) = (field("title"), field("summary"));
                let repo = manifest.as_ref().and_then(manifest_repo);
                let in_syzygy = crate::routes::profile_routes::WUKONG_FIRE_SEAL_SYZYGY_MEMBERS.contains(&id)
                    || safe_modules.contains(id);
                json!({"id":id,"enabled":enabled,"title":title,"summary":summary,"repo":repo,"in_syzygy":in_syzygy})
            })
            .collect::<Vec<_>>(),
        "firstMissingSignal": "none"
    }))
}

pub(crate) async fn route() -> Result<axum::Json<Value>, (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>)> {
    const COMMAND: &str = "update modules list";
    match crate::shared::policy::allows_command(COMMAND) {
        Ok(true) => {
            let result = crate::gate::blocking_task(COMMAND, modules_json).await?;
            result.map(axum::Json).map_err(|error| crate::gate::api_error_signal(COMMAND, &error))
        }
        Ok(false) => Err(crate::gate::api_error(COMMAND)),
        Err(_) => Err(crate::gate::api_error_signal(COMMAND, "caduceus-carapace-desync")),
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/update/modules", axum::routing::get(route))
}
