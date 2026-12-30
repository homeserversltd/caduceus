use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{native_api_error, package_index_receipt};
#[cfg(any(leaf_transmission_keys, leaf_transmission_keys_replace, leaf_transmission_keys_rotate))]
use super::receipt_adapters::{api_answer_parts, value_with_status_outcome};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::PackagesSearch => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task(name, move || crate::shared::packages_index::search(&payload)).await {
                Ok(value) => package_index_receipt(value, name),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        NativeCommand::PackagesList => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task(name, move || crate::shared::packages_index::list(&payload)).await {
                Ok(value) => package_index_receipt(value, name),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        NativeCommand::PackagesDetails => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task(name, move || crate::shared::packages_index::details(&payload)).await {
                Ok(value) => package_index_receipt(value, name),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_transmission_keys)]
        NativeCommand::TransmissionKeysStatus => {
            let (status, value) = api_answer_parts(
                crate::routes::leaf_transmission_keys::status_named().await,
            )?;
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_transmission_keys_replace)]
        NativeCommand::TransmissionKeysReplace => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let (status, value) = api_answer_parts(
                crate::routes::leaf_transmission_keys_replace::replace_named(payload).await,
            )?;
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_transmission_keys_rotate)]
        NativeCommand::TransmissionKeysRotate => {
            let payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let (status, value) = api_answer_parts(
                crate::routes::leaf_transmission_keys_rotate::rotate_named(payload).await,
            )?;
            value_with_status_outcome(status, value)
        }
        action @ (NativeCommand::PjDevices | NativeCommand::PjScan | NativeCommand::PjProducts | NativeCommand::PjAdd | NativeCommand::PjRemove | NativeCommand::PjImport | NativeCommand::PjPowerRead | NativeCommand::PjPowerSet) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let device_id = payload.get("deviceId").and_then(serde_json::Value::as_str).unwrap_or("");
            let entry_id = payload.get("entry_id").and_then(serde_json::Value::as_str).unwrap_or("");
            let state = payload.get("state").and_then(serde_json::Value::as_str).unwrap_or("");
            let dry_run = if matches!(action, NativeCommand::PjScan | NativeCommand::PjAdd | NativeCommand::PjPowerSet) {
                match crate::protocol::schema::compatible_dry_run(payload, "dryRun") {
                    Ok(dry_run) => dry_run,
                    Err(signal) => return Ok(serde_json::json!({
                        "ok": false, "mutation": false, "firstMissingSignal": signal, "outcome": "request-invalid",
                    })),
                }
            } else { false };
            let from_profile = payload.get("fromProfile").and_then(serde_json::Value::as_bool).unwrap_or(false);
            let result = match action {
                NativeCommand::PjDevices => crate::routes::control_projector::devices_json(),
                NativeCommand::PjScan => crate::routes::control_projector::scan_product_json(device_id, dry_run),
                NativeCommand::PjProducts => crate::routes::control_projector::known_products_json(),
                NativeCommand::PjAdd => crate::routes::control_projector::add_known_product_json(device_id, dry_run, from_profile),
                NativeCommand::PjRemove => crate::routes::control_projector::remove_known_product_json(entry_id),
                NativeCommand::PjImport => crate::routes::control_projector::import_known_catalog_json(),
                NativeCommand::PjPowerRead => crate::routes::control_projector::power_status_json(device_id),
                NativeCommand::PjPowerSet => crate::routes::control_projector::power_json(device_id, state, dry_run),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "forbidden"})),
            }
        }
        _ => unreachable!(),
    }
}
