use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(leaf_network_cert_trust)]
use super::receipt_adapters::{api_answer_parts, native_error, value_with_status_outcome};

#[cfg(leaf_network_cert_trust)]
async fn execute_house_ca_trust_fetch(envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    use serde_json::Value::Bool;

    let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
    let dry_run = match (payload.get("dry_run"), payload.get("dry-run")) {
        (None, None) => false,
        (Some(Bool(value)), None) | (None, Some(Bool(value))) => *value,
        (Some(Bool(value)), Some(Bool(alias))) if value == alias => *value,
        _ => return Ok(native_error("caduceus-cert-trust-fetch-request-invalid", "request-invalid")),
    };
    let Some(server) = payload.get("server").and_then(serde_json::Value::as_str) else {
        return Ok(native_error("caduceus-cert-trust-fetch-server-invalid", "request-invalid"));
    };
    let platform = payload.get("platform").and_then(serde_json::Value::as_str).unwrap_or("linux");
    let renew = payload.get("renew").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let (status, value) = api_answer_parts(
        crate::routes::leaf_network_cert_trust::trust_fetch_values(server.to_owned(), platform.to_owned(), dry_run, renew).await,
    )?;
    value_with_status_outcome(status, value)
}



pub(super) async fn execute(_name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        #[cfg(leaf_network_cert_trust)]
        NativeCommand::HouseCaTrustFetch => execute_house_ca_trust_fetch(envelope).await,
        #[cfg(leaf_network_cert_trust)]
        NativeCommand::HouseCaTrustFetchLocal => execute_house_ca_trust_fetch(envelope).await,
        _ => unreachable!(),
    }
}
