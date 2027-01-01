use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{native_api_error, native_error};
#[cfg(leaf_network_devices)]
use super::receipt_adapters::{stamp_own_stop};
#[cfg(any(leaf_keyman_secret, leaf_storage_backup_pair))]
use super::receipt_adapters::{value_with_status_outcome};

#[cfg(any(leaf_keyman_key_status, leaf_keyman_create_key, leaf_keyman_update_key, leaf_keyman_admin_password, leaf_storage_keyman_vault_evict_the_factory_skeleton_key_and_flip_the_ownership_breaker))]
async fn execute_keyman(
    namespace: &str,
    command: &'static str,
    verb: &'static str,
    envelope: &serde_json::Value,
) -> Result<serde_json::Value, CaduceusError> {
    let deadline = crate::protocol::selected::selected_declaration(namespace)
        .and_then(|source| serde_json::from_str::<serde_json::Value>(source).ok())
        .and_then(|leaf| leaf.get("deadline_seconds").and_then(serde_json::Value::as_u64))
        .filter(|seconds| *seconds > 0)
        .map(std::time::Duration::from_secs)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-generic-deadline-invalid"))?;
    let envelope = envelope.clone();
    let mut receipt = match crate::gate::blocking_task(command, move || crate::gate::keyman::execute(verb, &envelope, deadline)).await {
        Ok(Ok(mut receipt)) => {
            if receipt.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
                || receipt.get("converged").and_then(serde_json::Value::as_bool) == Some(false) {
                receipt["outcome"] = serde_json::json!("failed");
            }
            receipt
        }
        Ok(Err(error)) => native_error(error.wire_message(), "failed"),
        Err(error) => native_api_error(error),
    };
    let (noun, leaf) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
    receipt["stop"] = serde_json::json!({"noun": noun, "verb": leaf});
    Ok(receipt)
}


pub(super) async fn execute(_name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_storage_backup_pair)]
        cmd @ (NativeCommand::BackupPairRequest | NativeCommand::BackupPairStatus) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let (verb, peer) = match cmd {
                NativeCommand::BackupPairRequest => ("request", crate::gate::door::current_caller().unwrap_or_default().peer.map(axum::extract::ConnectInfo)),
                _ => ("status", None),
            };
            let (status, value) = crate::routes::leaf_storage_backup_pair::handle_named(verb, peer, payload, None).await;
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_storage_backup_pair)]
        cmd @ (NativeCommand::BackupPairAsk | NativeCommand::BackupPairLinkFolder | NativeCommand::BackupPairList | NativeCommand::BackupPairAccept | NativeCommand::BackupPairRevoke | NativeCommand::BackupPairCopyNow) => {
            let body = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let verb = match cmd {
                NativeCommand::BackupPairAsk => "ask",
                NativeCommand::BackupPairLinkFolder => "link-folder-box",
                NativeCommand::BackupPairList => "list",
                NativeCommand::BackupPairAccept => "accept",
                NativeCommand::BackupPairRevoke => "revoke",
                _ => "copy-now",
            };
            let peer = if matches!(verb, "link-folder-box" | "accept") {
                crate::gate::door::current_caller().unwrap_or_default().peer.map(axum::extract::ConnectInfo)
            } else { None };
            let (status, value) = crate::routes::leaf_storage_backup_pair::handle_named(verb, peer, body, envelope.get("flags").cloned()).await;
            if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
                return Err(crate::shared::attendance::pin_rate_limited());
            }
            let mut value = value_with_status_outcome(status, value)?;
            // Success uses the route's `ok` status alias; only refusals need the adapter's outcome.
            if verb == "link-folder-box" && value["ok"] == true {
                if let Some(object) = value.as_object_mut() { object.remove("outcome"); }
            }
            Ok(value)
        }
        #[cfg(leaf_keyman_key_status)]
        NativeCommand::KeymanStatus => execute_keyman(_name, "keyman key-status", "key-status", envelope).await,
        #[cfg(leaf_storage_backup_ledger)]
        NativeCommand::BackupLedger => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let result = crate::gate::blocking_task("storage backup ledger", move || crate::routes::storage_support::ledger_native(payload)).await;
            let (status, mut value) = match result {
                Ok(result) => result,
                Err((status, axum::Json(error))) => {
                    let signal = error.first_missing_signal;
                    (status, serde_json::json!({
                        "schema": "caduceus.staff.receipt.v1",
                        "stop": {"noun": "storage/backup", "verb": "ledger"},
                        "ok": false, "rows": [], "next": null, "first_missing_signal": signal,
                        "observed": null, "could_change_to": null, "attempt": {"attempted": true},
                        "final_receipt": {"ok": false, "first_missing_signal": signal}
                    }))
                },
            };
            value["outcome"] = serde_json::json!(match status.as_u16() { 200 => "ok", 400 => "request-invalid", 403 => "forbidden", _ => "failed" });
            Ok(value)
        }
        #[cfg(leaf_storage_backup_drive_card)]
        NativeCommand::BackupDriveCardRead => crate::gate::blocking_task(
            "storage backup drive card",
            crate::routes::storage_support::read_card,
        ).await.map_err(|_| CaduceusError::internal("caduceus-native-task-failed")),
        #[cfg(leaf_storage_disk_health)]
        NativeCommand::DiskHealthCached => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            crate::gate::blocking_task("storage disk health", move || -> Result<serde_json::Value, CaduceusError> {
                let crossed = crate::gate::snake::crossing_path_with_timeout("storage/disk/health", &payload, std::time::Duration::from_secs(60))?;
                let mut receipt = crossed.get("receiptPayload").cloned().filter(serde_json::Value::is_object)
                    .ok_or_else(|| CaduceusError::bad_gateway("caduceus-staff-invalid-receipt"))?;
                if !crate::protocol::schema::bound(&receipt, "storage/disk/health") {
                    return Err(CaduceusError::bad_gateway("caduceus-staff-invalid-receipt"));
                }
                if crossed["ok"].as_bool() != Some(true) {
                    if receipt["ok"].as_bool() == Some(false) {
                        return Ok(receipt);
                    }
                    return Err(CaduceusError::unavailable("caduceus-agathodaimon-refused"));
                }
                if receipt["ok"].as_bool() == Some(true) {
                    receipt["checkedAt"] = serde_json::json!(crate::stats::disk_health::record(&receipt));
                }
                Ok(receipt)
            }).await.map_err(|_| CaduceusError::internal("caduceus-native-task-failed"))?
        }
        #[cfg(leaf_storage_nas_prefire)]
        NativeCommand::NasPrefire => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let device = payload.get("device").and_then(serde_json::Value::as_str)
                .ok_or_else(|| CaduceusError::bad_request("nas-prefire-device-required"))?.to_owned();
            let role = payload.get("role").and_then(serde_json::Value::as_str)
                .ok_or_else(|| CaduceusError::bad_request("nas-prefire-role-required"))?.to_owned();
            let mut value = crate::gate::blocking_task("storage nas prefire", move || crate::routes::storage_support::judge(&device, &role)).await
                .unwrap_or_else(|_| crate::routes::storage_support::answer("nas-prefire-unavailable"));
            value["outcome"] = serde_json::json!("ok");
            Ok(value)
        }
        #[cfg(leaf_keyman_create_key)]
        NativeCommand::KeymanCreate => execute_keyman(_name, "keyman create-key", "create-key", envelope).await,
        #[cfg(leaf_keyman_update_key)]
        NativeCommand::KeymanUpdate => execute_keyman(_name, "keyman update-key", "update-key", envelope).await,
        #[cfg(leaf_keyman_admin_password)]
        NativeCommand::KeymanAdminPassword => execute_keyman(_name, "keyman admin-password", "admin-password", envelope).await,
        #[cfg(leaf_storage_keyman_vault_evict_the_factory_skeleton_key_and_flip_the_ownership_breaker)]
        NativeCommand::KeymanFlipBreaker => execute_keyman(_name, "keyman flip-breaker", "flip-breaker", envelope).await,
        #[cfg(leaf_keyman_secret)]
        NativeCommand::KeymanSecretSet => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let (status, value) = crate::routes::leaf_keyman_secret::put_value(payload).await;
            let mut answer = value_with_status_outcome(status, value)?;
            if let Some(object) = answer.as_object_mut() {
                object.remove("stop");
            }
            Ok(answer)
        },
        #[cfg(leaf_storage_disk_census)]
        NativeCommand::DiskCensusRead => {
            match crate::gate::blocking_task("disk census", crate::routes::leaf_storage_disk_census::census_json).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(_)) => Ok(native_error("caduceus-operation-failed", "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        NativeCommand::NasDrivesRead => {
            match crate::gate::blocking_task("nas drives", crate::stats::nas_drives::current_or_collect).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => Ok(native_error(&error, "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_network_devices)]
        NativeCommand::LanDevicesList => Ok(stamp_own_stop(crate::routes::leaf_network_devices::answer_json().await, "network/lan-devices", "list-the-lan-devices-by-joining-the-arp-neighbour-table-with-dhcp-leases-reservations-and-dns-names")),
        #[cfg(leaf_log_reflect)]
        NativeCommand::HyalosReflectAdd => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task("hyalos reflect", move || crate::routes::leaf_log_write::reflect_json(payload)).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(signal)) => {
                    let outcome = if matches!(signal.as_str(), "hyalos-reflection-invalid" | "hyalos-level-invalid" | "hyalos-reflection-required-field-missing") { "request-invalid" } else { "forbidden" };
                    Ok(native_error(&signal, outcome))
                }
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_log_write)]
        NativeCommand::HyalosChannelEventAdd => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task("hyalos append", move || crate::routes::leaf_log_write::append_json(payload)).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(signal)) => Ok(native_error(&signal, "forbidden")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        _ => unreachable!(),
    }
}
