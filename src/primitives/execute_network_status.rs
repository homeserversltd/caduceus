use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{kea_read_answer, native_api_error, native_read_failure};
#[cfg(leaf_transmission_status_look)]
use super::receipt_adapters::{stamp_own_stop, value_with_status_outcome};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_network_device_wifi_saved)]
        NativeCommand::WifiSaved => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_saved::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        #[cfg(leaf_network_device_wifi_scan)]
        NativeCommand::WifiScan => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_scan::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        #[cfg(leaf_network_device_wifi_status)]
        NativeCommand::WifiStatus => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_status::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        NativeCommand::TransmissionVpnStatus => {
            let mut value = match crate::routes::leaf_network_vpn::status_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("stopped");
                    }
                    value
                }
                Err(_) => native_read_failure("caduceus-operation-failed"),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        #[cfg(leaf_transmission_status_look)]
        NativeCommand::TransmissionVpnLook => {
            let (status, value) = crate::routes::leaf_transmission_status_look::look().await;
            value_with_status_outcome(status, value).map(|value| stamp_own_stop(value, "network/transmission-vpn-tunnel", "verify-the-transmission-vpn-tunnel-now-through-its-status-look"))
        }
        NativeCommand::NetworkNotesRead => {
            let mut value = match crate::routes::leaf_network_device_annotate::read_json() {
                Ok(value) => value,
                Err(_) => native_read_failure("caduceus-operation-failed"),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::NetworkNotesWrite => {
            let payload = envelope.get("payload");
            let mac = payload.and_then(|p| p.get("mac")).and_then(serde_json::Value::as_str);
            let note = payload.and_then(|p| p.get("note")).and_then(serde_json::Value::as_str);
            let (Some(mac), Some(note)) = (mac, note) else {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-request-body-invalid", "outcome": "request-invalid"}));
            };
            let context = crate::shared::load_trace::current();
            let invocation = context.as_ref().map(crate::shared::load_trace::begin_invocation);
            let result = crate::routes::leaf_network_device_annotate::write_json(mac, note);
            if let (Some(context), Some(invocation)) = (context, invocation) {
                crate::shared::load_trace::finish_invocation(
                    &context, invocation, "caduceus.network.device.annotate.write", "native",
                    "local-state-file", "not-applicable",
                    if result.is_ok() { "ok" } else { "failed" }, None, false,
                );
            }
            let mut value = match result {
                Ok(value) => value,
                Err(signal) => {
                    let outcome = if signal == "caduceus-network-notes-mac-invalid" || signal == "caduceus-network-notes-note-invalid" { "request-invalid" } else { "failed" };
                    serde_json::json!({"ok": false, "first_missing_signal": signal, "outcome": outcome})
                }
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        command @ (NativeCommand::KeaDoorways | NativeCommand::KeaLeases | NativeCommand::KeaReservations) => {
            use crate::shared::native_kea_read as kea;
            let read = match command {
                NativeCommand::KeaDoorways => kea::DOORWAYS_COMMAND,
                NativeCommand::KeaLeases => kea::LEASE_COMMAND,
                _ => kea::RESERVATION_COMMAND,
            };
            match crate::gate::blocking_task(name, move || kea::response(read)).await {
                Ok(value) => kea_read_answer(value),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        _ => unreachable!(),
    }
}
