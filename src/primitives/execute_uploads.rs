use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(leaf_portals_deploy)]
use super::receipt_adapters::{native_error, value_with_status_outcome};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_portals_deploy)]
        NativeCommand::UploadChunk => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let Some(upload_id) = payload.get("upload_id").and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-one-name-required-field-missing", "request-invalid"));
            };
            let Some(index) = payload.get("index").and_then(serde_json::Value::as_u64) else {
                return Ok(native_error("caduceus-file-ingress-chunk-offset-invalid", "request-invalid"));
            };
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let body = caller.raw_body.as_ref().and_then(|body| body.lock().ok()?.take());
            let Some(body) = body else {
                return Ok(native_error("caduceus-file-ingress-chunk-read-failed", "request-invalid"));
            };
            let (status, value) = crate::routes::leaf_portals_deploy::file_ingress_chunk_named(caller.headers, upload_id.to_owned(), index, body).await;
            let mut value = value_with_status_outcome(status, value)?;
            let ok = status.is_success();
            let object = value.as_object_mut().ok_or_else(|| CaduceusError::bad_gateway("caduceus-native-response-invalid"))?;
            object.remove("stop");
            object.insert("ok".into(), serde_json::json!(ok));
            for (key, default) in [("schema", serde_json::json!("caduceus.staff.receipt.v1")),
                ("observed", serde_json::Value::Null), ("could_change_to", serde_json::Value::Null),
                ("attempt", serde_json::Value::Null)] {
                object.entry(key).or_insert(default);
            }
            object.entry("final_receipt").or_insert_with(|| serde_json::json!({"ok": ok}));
            if let Some(outcome) = match status.as_u16() {
                413 => Some("too-large"), 415 => Some("unsupported-media"), 500 => Some("internal"), _ => None,
            } { object.insert("outcome".into(), serde_json::json!(outcome)); }
            Ok(value)
        }
        #[cfg(leaf_portals_deploy)]
        action @ (NativeCommand::UploadSessionStart | NativeCommand::UploadSessionRemove | NativeCommand::UploadSessionComplete) => {
            let mut payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let headers = caller.headers;
            let (status, value) = match action {
                NativeCommand::UploadSessionStart => {
                    if let (Some(object), Some(flags)) = (payload.as_object_mut(), envelope.get("flags")) {
                        object.insert("flags".into(), flags.clone());
                    }
                    crate::routes::leaf_portals_deploy::start_session(headers, caller.peer, payload).await
                }
                NativeCommand::UploadSessionRemove | NativeCommand::UploadSessionComplete => {
                    match payload.get("upload_id").and_then(serde_json::Value::as_str).map(str::to_owned) {
                        Some(id) => match action {
                            NativeCommand::UploadSessionRemove => crate::routes::leaf_portals_deploy::remove_session(headers, id).await,
                            _ => crate::routes::leaf_portals_deploy::complete_session(headers, id).await,
                        },
                        None => (axum::http::StatusCode::BAD_REQUEST, native_error("caduceus-file-ingress-request-invalid", "request-invalid")),
                    }
                }
                _ => unreachable!(),
            };
            if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
                return Err(crate::shared::attendance::pin_rate_limited());
            }
            let success = status.is_success();
            let internal = status == axum::http::StatusCode::INTERNAL_SERVER_ERROR;
            let mut value = value_with_status_outcome(status, value)?;
            if internal { value["outcome"] = serde_json::json!("internal"); }
            let object = value.as_object_mut().ok_or_else(|| CaduceusError::bad_gateway("caduceus-native-response-invalid"))?;
            let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
            object.insert("schema".into(), serde_json::json!("caduceus.staff.receipt.v1"));
            object.insert("stop".into(), serde_json::json!({"noun": noun, "verb": verb}));
            object.entry("ok").or_insert(serde_json::json!(success));
            for field in ["observed", "could_change_to", "attempt", "final_receipt"] {
                object.entry(field).or_insert(serde_json::Value::Null);
            }
            Ok(value)
        }
        _ => unreachable!(),
    }
}
