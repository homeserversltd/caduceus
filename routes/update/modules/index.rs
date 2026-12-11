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
    Ok(json!({
        "ok": true,
        "modules": ids
            .into_iter()
            .map(|id| {
                let enabled = !disabled_ids.contains(id);
                let manifest = read_manifest(&modules_dir, id)
                    .or_else(|| read_manifest(&shared_modules_dir, id));
                let field = |key: &str| manifest.as_ref()?.get(key)?.as_str();
                let (title, summary) = (field("title"), field("summary"));
                json!({"id":id,"enabled":enabled,"title":title,"summary":summary})
            })
            .collect::<Vec<_>>(),
        "firstMissingSignal": "none"
    }))
}

pub fn register(router: axum::Router) -> axum::Router {
    router
}
