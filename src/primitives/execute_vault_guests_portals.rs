use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(any(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove), leaf_portals))]
use super::receipt_adapters::{value_with_status_outcome};
#[cfg(any(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove), leaf_storage_vault_unlock))]
use super::receipt_adapters::{native_error};
#[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
use super::receipt_adapters::{native_api_error};
#[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
use super::receipt_adapters::{xenia_answer};
#[cfg(leaf_portals)]
use super::receipt_adapters::{api_answer_parts};
pub(super) async fn execute(_name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_storage_vault_unlock)]
        NativeCommand::VaultAutoUnlock => {
            let Some(enabled) = envelope.pointer("/payload/enabled").and_then(serde_json::Value::as_bool) else {
                return Ok(native_error("vault-auto-decrypt-enabled-required", "request-invalid"));
            };
            let passphrase = envelope.pointer("/payload/passphrase").and_then(serde_json::Value::as_str).map(str::to_owned);
            crate::gate::blocking_task("vault auto-unlock", move || {
                let mut receipt = crate::routes::open_vault::auto_decrypt_json(enabled, passphrase.as_deref());
                if let Some(object) = receipt.as_object_mut() {
                    object.insert("stop".into(), serde_json::json!({"noun": "storage/vault-unlock", "verb": "set-vault-auto-unlock-posture-on-or-off"}));
                }
                receipt
            }).await.map_err(|_| CaduceusError::unavailable("vault-auto-decrypt-unavailable"))
        },
        #[cfg(leaf_storage_vault_unlock)]
        NativeCommand::VaultUnlockOpen => {
            let password = envelope.pointer("/payload/password")
                .and_then(serde_json::Value::as_str)
                .filter(|password| !password.is_empty())
                .map(str::to_owned);
            let context = crate::shared::load_trace::current();
            let task = tokio::spawn(async move {
                crate::gate::blocking_task("vault unlock", move || {
                    crate::shared::load_trace::with_blocking_context(context, || {
                        crate::routes::open_vault::unlock_json(password.as_deref())
                    })
                }).await
            });
            let mut answer = match task.await {
                Ok(Ok(value)) => value,
                _ => serde_json::json!({"success": false, "message": "Unable to unlock the vault."}),
            };
            answer["outcome"] = serde_json::json!("ok");
            Ok(answer)
        },
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        action @ (NativeCommand::XeniaList | NativeCommand::XeniaStatus | NativeCommand::XeniaValidate | NativeCommand::XeniaAdmit | NativeCommand::XeniaObserve | NativeCommand::XeniaRemove) => {
            use crate::routes::xenia_support::doors;
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let answer = match action {
                NativeCommand::XeniaList => doors::status().await,
                NativeCommand::XeniaStatus => {
                    let id = payload.get("id").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
                    doors::status_id(axum::extract::Path(id)).await
                }
                NativeCommand::XeniaValidate => doors::validate(Ok(axum::Json(payload))).await,
                NativeCommand::XeniaAdmit => doors::admit(Ok(axum::Json(payload))).await,
                NativeCommand::XeniaObserve => {
                    let mut rest = payload.as_object().cloned().unwrap_or_default();
                    let id = rest.remove("id").and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                    doors::observe(axum::extract::Path(id), Ok(axum::Json(serde_json::Value::Object(rest)))).await
                }
                NativeCommand::XeniaRemove => doors::remove(Ok(axum::Json(payload))).await,
                _ => unreachable!(),
            };
            xenia_answer(answer)
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        NativeCommand::CartridgeList => {
            match crate::routes::cartridges_route_support::cartridge_registry_json().await {
                Ok(json) => {
                    let answer = json.map_err(|_| CaduceusError::bad_gateway("caduceus-native-response-invalid"))
                        .and_then(|value| value_with_status_outcome(axum::http::StatusCode::OK, value));
                    match answer {
                        Ok(mut value) => {
                            if let Some(object) = value.as_object_mut() {
                                object.entry("ok").or_insert(serde_json::Value::Bool(true));
                            }
                            Ok(value)
                        }
                        Err(error) => Ok(native_error(error.wire_message(), "failed")),
                    }
                }
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        NativeCommand::CartridgeAdd => {
            let cartridge = envelope.get("payload").cloned().and_then(|payload| serde_json::from_value::<crate::routes::cartridges_shared::Cartridge>(payload).ok());
            let Some(cartridge) = cartridge else {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-cartridge-request-invalid", "outcome": "request-invalid"}));
            };
            match crate::routes::cartridges_shared::admit(cartridge) {
                Ok(value) => Ok(value),
                Err(err) => {
                    let outcome = match err.status { 400 => "request-invalid", 409 => "conflict", _ => "failed" };
                    Ok(serde_json::json!({"ok": false, "first_missing_signal": err.signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        NativeCommand::CartridgeRemove => {
            let Some(id) = envelope.get("payload").and_then(|p| p.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-cartridge-id-invalid", "outcome": "request-invalid"}));
            };
            match crate::routes::cartridges_shared::remove(id) {
                Ok(value) => Ok(value),
                Err(err) => {
                    let outcome = match err.status { 400 => "request-invalid", 404 => "not-found", _ => "failed" };
                    Ok(serde_json::json!({"ok": false, "first_missing_signal": err.signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(leaf_portals)]
        cmd @ (NativeCommand::PortalRegistryList | NativeCommand::PortalRegistryFactoryNames | NativeCommand::PortalRegistrySet | NativeCommand::PortalRegistryAdd | NativeCommand::PortalRegistryRemove) => {
            let answer = match cmd {
                NativeCommand::PortalRegistryList => crate::routes::leaf_portals::read_named().await,
                NativeCommand::PortalRegistryFactoryNames => crate::routes::leaf_portals::factory_names_named().await,
                NativeCommand::PortalRegistrySet => {
                    let mut payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    let slug = payload.as_object_mut().and_then(|p| p.remove("slug")).and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                    crate::routes::leaf_portals::put_named(slug, Ok(payload), std::time::Instant::now()).await
                }
                NativeCommand::PortalRegistryAdd => {
                    let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    crate::routes::leaf_portals::add_named(Ok(payload), std::time::Instant::now()).await
                }
                _ => {
                    let slug = envelope.get("payload").and_then(|p| p.get("slug")).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
                    crate::routes::leaf_portals::delete_named(slug).await
                }
            };
            let (status, value) = api_answer_parts(answer)?;
            let unprocessable = status == axum::http::StatusCode::UNPROCESSABLE_ENTITY;
            let conflict = status == axum::http::StatusCode::CONFLICT;
            let mut value = value_with_status_outcome(status, value)?;
            if unprocessable { value["outcome"] = serde_json::json!("unprocessable"); }
            if conflict { value["outcome"] = serde_json::json!("conflict"); }
            Ok(value)
        }
        #[cfg(leaf_update_module)]
        action @ (NativeCommand::ModuleVerify | NativeCommand::ModuleConverge) => {
            let payload = envelope.get("payload");
            let Some(module) = payload.and_then(|p| p.get("target")).and_then(|t| t.get("module")).and_then(serde_json::Value::as_str).filter(|module| !module.is_empty()) else {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-update-module-target-missing", "outcome": "request-invalid"}));
            };
            let apply = matches!(action, NativeCommand::ModuleConverge);
            // Bare HTTP ingress lifts flags into the carrier; an explicit v1
            // envelope can still carry the intent seat's payload.flags.
            let flags = envelope.get("flags").and_then(|flags| flags.get("apply"))
                .or_else(|| envelope.pointer("/payload/flags/apply"));
            if apply && flags.and_then(serde_json::Value::as_bool) != Some(true) {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-update-module-apply-required", "outcome": "request-invalid"}));
            }
            let raw = serde_json::json!({
                "schema": "caduceus.staff.v1", "intent_id": _name, "transition": "update.module",
                "version": "1", "timestamp": "0", "origin_of_intent": "near",
                "target": {"module": module}, "flags": {"apply": apply}
            });
            match crate::routes::update_module::execute_envelope(raw) {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "first_missing_signal": signal, "outcome": "failed"})),
            }
        }
        _ => unreachable!(),
    }
}
