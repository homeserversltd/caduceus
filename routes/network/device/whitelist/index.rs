// Firewall staff command, crossed through its stops network/firewall/*.
use serde_json::Value;

fn firewall_stop(action: Option<&str>) -> Option<(&'static str, &'static [&'static str])> {
    match action {
        Some("observed") => Some(("network/firewall/observed", &[])),
        Some("list") => Some(("network/firewall/list", &[])),
        Some("register") => Some(("network/firewall/register", &["mac"])),
        Some("unregister") => Some(("network/firewall/unregister", &["mac"])),
        Some("whitelist-get") => Some(("network/firewall/whitelist/get", &["mac"])),
        Some("whitelist-set") => Some(("network/firewall/whitelist/set", &["mac", "hostnames", "revision"])),
        _ => None,
    }
}

pub fn invoke(intent: Value) -> Result<Value, Value> {
    let (path, fields) = firewall_stop(intent.get("action").and_then(Value::as_str))
        .ok_or_else(|| serde_json::json!({"error":"firewall-action-invalid"}))?;
    let mut payload = serde_json::Map::new();
    for &field in fields {
        if let Some(value) = intent.get(field) {
            payload.insert(field.to_owned(), value.clone());
        }
    }
    match crate::gate::snake::crossing_path_receipt(path, &Value::Object(payload)) {
        Ok(receipt) if crate::gate::receipt_succeeded(&receipt) => Ok(receipt),
        Ok(receipt) => Err(receipt),
        Err(e) => Err(serde_json::json!({"error":e})),
    }
}
pub fn command_json(intent: Value) -> Result<Value, Value> {
    match invoke(intent) {
        Ok(v) => Ok(v),
        Err(v) => {
            let signal = v
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| v.get("firstMissingSignal").and_then(Value::as_str))
                .unwrap_or("firewall-staff-refused");
            let signal = if signal == "caduceus-agathodaimon-output-too-large" {
                "firewall-staff-output-too-large"
            } else {
                signal
            };
            Err(serde_json::json!({"ok":false,"firstMissingSignal":signal}))
        }
    }
}

use axum::Router;

pub fn register(router: Router) -> Router {
    router
}
