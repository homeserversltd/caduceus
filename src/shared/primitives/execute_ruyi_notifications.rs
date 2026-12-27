use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(any(leaf_beam, leaf_notifications, leaf_ruyi))]
use super::receipt_adapters::{value_with_status_outcome};
#[cfg(any(leaf_beam, leaf_ruyi))]
use super::receipt_adapters::{json_value, ruyi_error_parts};
#[cfg(leaf_ruyi)]
use super::receipt_adapters::{native_error};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_beam)]
        NativeCommand::RuyiBeam => {
            let (status, value) = match crate::routes::leaf_beam::beam_body().await {
                Ok(body) => (axum::http::StatusCode::OK, json_value(body)?),
                Err(error) => ruyi_error_parts(error, name),
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_ruyi)]
        cmd @ (NativeCommand::RuyiSeat | NativeCommand::RuyiList | NativeCommand::RuyiPut | NativeCommand::RuyiRemove) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let invalid = || native_error("caduceus-ruyi-row-invalid", "request-invalid");
            let (status, value) = match cmd {
                NativeCommand::RuyiSeat | NativeCommand::RuyiList => {
                    let seat = matches!(cmd, NativeCommand::RuyiSeat);
                    if seat && payload.get("seat").and_then(serde_json::Value::as_str) != Some("1") { return Ok(invalid()); }
                    let stats = payload.get("stats").and_then(serde_json::Value::as_str) == Some("1");
                    match crate::routes::leaf_ruyi::list_roster(seat, stats).await {
                        Ok(body) => (axum::http::StatusCode::OK, json_value(body)?),
                        Err(error) => ruyi_error_parts(error, name),
                    }
                }
                NativeCommand::RuyiPut => {
                    if payload.get("schema").and_then(serde_json::Value::as_str) != Some("caduceus.ruyi.v1") { return Ok(invalid()); }
                    let Some(mac) = payload.get("mac").and_then(serde_json::Value::as_str).map(str::to_owned) else { return Ok(invalid()); };
                    match crate::routes::leaf_ruyi::put_row(mac, payload).await {
                        Ok((status, axum::Json(body))) => (status, json_value(body)?),
                        Err(error) => ruyi_error_parts(error, name),
                    }
                }
                _ => {
                    let Some(mac) = payload.get("mac").and_then(serde_json::Value::as_str).map(str::to_owned) else { return Ok(invalid()); };
                    match crate::routes::leaf_ruyi::remove_row(mac).await {
                        Ok(axum::Json(value)) => (axum::http::StatusCode::OK, value),
                        Err(error) => ruyi_error_parts(error, name),
                    }
                }
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_notifications)]
        NativeCommand::NotificationList => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            if payload.get("all").and_then(serde_json::Value::as_str) != Some("1") {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            }
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let (status, value) = crate::routes::leaf_notifications::list_named(caller.headers, true).await;
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_notifications)]
        NativeCommand::NotificationListPending => {
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let (status, value) = crate::routes::leaf_notifications::list_named(caller.headers, false).await;
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_notifications)]
        cmd @ (NativeCommand::NotificationAdmit | NativeCommand::NotificationHide | NativeCommand::NotificationUnhide | NativeCommand::NotificationRetire) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let Some(id) = payload.get("id").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let (status, value) = match cmd {
                NativeCommand::NotificationAdmit => {
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    crate::routes::leaf_notifications::accept_named(id, caller.headers, payload).await
                }
                NativeCommand::NotificationHide => crate::routes::leaf_notifications::set_hidden_named(id, true).await,
                NativeCommand::NotificationRetire => {
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    crate::routes::leaf_notifications::dismiss_named(id, caller.headers).await
                }
                _ => crate::routes::leaf_notifications::set_hidden_named(id, false).await,
            };
            value_with_status_outcome(status, value)
        }
        #[cfg(leaf_notifications)]
        NativeCommand::NotificationAct => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let Some(id) = payload.get("id").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let Some(verb) = payload.get("verb").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let fields = payload.get("fields").filter(|v| v.is_object()).cloned().unwrap_or_else(|| serde_json::json!({}));
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let (status, value) = crate::routes::leaf_notifications::act_named(id, verb, caller.headers, fields).await;
            value_with_status_outcome(status, value)
        }
        _ => unreachable!(),
    }
}
