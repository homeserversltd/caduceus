use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{native_error};
pub(super) async fn execute(_name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::CarapaceTree => {
            let Some(profile) = envelope.get("payload").and_then(|v| v.get("profile")).and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-one-name-required-field-missing", "request-invalid"));
            };
            match crate::routes::profile_routes::tree_for(profile) {
                Some(tree) => Ok(serde_json::json!({"ok":true,"profile":profile,"tree":tree,"outcome":"ok"})),
                None => Ok(serde_json::json!({"ok":false,"profile":profile,"firstMissingSignal":"caduceus-profile-unknown","outcome":"not-found"})),
            }
        }
        NativeCommand::CarapaceRead => Ok(crate::shared::config::carapace_with_build_identity()),
        NativeCommand::FireSealReleaseIdentityRead => Ok(crate::shared::release_identity::read_release_identity()),
        #[cfg(leaf_hermes)]
        NativeCommand::HermesAlive => match crate::routes::leaf_hermes::observation() {
            Ok(value) => Ok(value),
            Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "failed"})),
        },
        NativeCommand::SchemaList => Ok(crate::routes::leaf_schema::list_json()),
        NativeCommand::SchemaRead => {
            let Some(id) = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-schema-id-invalid", "request-invalid"));
            };
            Ok(crate::routes::leaf_schema::read_json(id))
        },
        _ => unreachable!(),
    }
}
