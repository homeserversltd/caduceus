use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(any(leaf_appliance_stats_admin, leaf_transmission_vpn_settings))]
use super::receipt_adapters::native_api_error;
#[cfg(any(leaf_network_tailscale_authkey, leaf_ruyi))]
use super::receipt_adapters::{value_with_status_outcome};
#[cfg(leaf_appliance_stats_admin)]
use super::receipt_adapters::{native_error};
#[cfg(leaf_ruyi)]
use super::receipt_adapters::{ruyi_error_parts};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_appliance_stats_admin)]
        NativeCommand::StatsAdminRead => {
            match crate::gate::blocking_task("appliance stats admin", crate::stats::current_admin).await {
                Ok(Ok(body)) => match serde_json::from_str(&body) {
                    Ok(value) => Ok(value),
                    Err(_) => Ok(native_error("caduceus-operation-failed", "failed")),
                },
                Ok(Err(error)) => Ok(native_error(error.signal(), "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_network_bandwidth_measure)]
        NativeCommand::BandwidthCapture => match crate::gate::gated_json("network speedtest", crate::routes::leaf_network_bandwidth_measure::run_json).await {
            Ok(axum::Json(value)) => Ok(value),
            Err((status, axum::Json(error))) => {
                let mut receipt = serde_json::json!(error);
                receipt["outcome"] = serde_json::json!(match status.as_u16() {
                    400 => "request-invalid", 403 => "forbidden", _ => "failed",
                });
                Ok(receipt)
            }
        },
        #[cfg(leaf_ruyi)]
        NativeCommand::RuyiRoadUpdate => {
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let pin = envelope.pointer("/flags/exousia/pin").and_then(serde_json::Value::as_str);
            let mut request = serde_json::json!({"schema": crate::protocol::schema::row_schema(), "target": target, "thing": "update-now", "flags": {"exousia": {}}});
            if let Some(pin) = pin { request["flags"]["exousia"]["pin"] = serde_json::json!(pin); }
            let identity = crate::ruyi::current_identity();
            let is_self = target.zip(identity.mac.as_deref())
                .is_some_and(|(target, mac)| target.eq_ignore_ascii_case(mac));
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let attended = is_self && crate::gate::document_attendance_admits(&caller.headers).is_ok();
            let result = if attended {
                crate::routes::leaf_ruyi::road::update_self(identity.mac.as_deref().unwrap_or_default()).await
            } else {
                crate::routes::leaf_ruyi::road::post_value_from_peer(request, caller.peer).await
            };
            let (status, value) = match result {
                Ok((status, axum::Json(value))) => (status, value),
                Err((axum::http::StatusCode::TOO_MANY_REQUESTS, _)) =>
                    return Err(crate::shared::attendance::pin_rate_limited()),
                Err(error) => ruyi_error_parts(error, name),
            };
            let accepted = status == axum::http::StatusCode::ACCEPTED;
            let mut value = value_with_status_outcome(status, value)?;
            if accepted { value["outcome"] = serde_json::json!("accepted"); }
            let tag = if is_self { crate::shared::seat_identity::local_hostname() } else { target.unwrap_or("unknown").to_owned() };
            crate::routes::leaf_ruyi::road::project_update(&mut value, &tag);
            Ok(value)
        }
        #[cfg(leaf_ruyi)]
        NativeCommand::RuyiRoadBackupDrive => {
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let (status, value) = match crate::routes::leaf_ruyi::road::road_get(target, Some("backup-drive")).await {
                Ok(axum::Json(value)) => (axum::http::StatusCode::OK, value),
                Err(error) => ruyi_error_parts(error, name),
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_ruyi)]
        NativeCommand::RuyiRoadBackupDriveVerify => {
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let (status, value) = match crate::routes::leaf_ruyi::road::road_get(target, Some("backup-drive-verify")).await {
                Ok(axum::Json(value)) => (axum::http::StatusCode::OK, value),
                Err(error) => ruyi_error_parts(error, name),
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
        NativeCommand::RuyiRoadDriveEject => {
            let mac = envelope.pointer("/payload/mac").and_then(serde_json::Value::as_str)
                .ok_or_else(|| CaduceusError::bad_request("backup-drive-request-invalid"))?;
            Ok(crate::routes::leaf_storage_backup_pair::drive_road_action(mac, "backup-drive-eject").await)
        }
        #[cfg(leaf_network_tailscale_authkey)]
        NativeCommand::TailscaleAuthkey => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let (status, value) = match Box::pin(crate::routes::tailscale_support::execute_authkey(payload)).await {
                Ok(answer) | Err(answer) => answer,
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_transmission_vpn_settings)]
        NativeCommand::TransmissionVpnSettingsRead => match crate::routes::leaf_transmission_vpn_settings::read_settings_json().await {
            Ok((_, axum::Json(value))) => Ok(value),
            Err(error) => Ok(native_api_error(error)),
        },
        #[cfg(leaf_transmission_vpn_settings)]
        NativeCommand::TransmissionVpnSettingsSet => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::routes::leaf_transmission_vpn_settings::set_settings_payload(payload).await {
                Ok((_, axum::Json(value))) => Ok(value),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        _ => unreachable!(),
    }
}
