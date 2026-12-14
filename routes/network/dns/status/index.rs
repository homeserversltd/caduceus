// Staff-backed DNS resolver controls and status.

use serde_json::{json, Value};

#[cfg(carapace_feature_unbound)]
const BLOCKLIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(carapace_feature_unbound)]
const DNS_INTENT_METHOD: &str = "POST";
#[cfg(carapace_feature_unbound)]
const DNS_INTENT_ROUTE: &str = "/api/dns/unbound/drop-in";

fn public_receipt(value: &Value) -> Value {
    json!({
        "schema": "caduceus.network.dns.public_receipt.v1",
        "ok": crate::gate::receipt_succeeded(value),
        "primitive": value.get("actuator").or_else(|| value.get("action")).cloned().unwrap_or_else(|| json!("network.dns")),
        "changed": value.get("mutationPerformed").or_else(|| value.get("changed")).and_then(Value::as_bool).unwrap_or(false),
        "reloadOutcome": value.get("reload").or_else(|| value.get("reload_outcome")).cloned().unwrap_or_else(|| json!("not-run")),
        "proof": json!({"stagedValidation": value.get("stagedValidation").cloned().unwrap_or(Value::Null), "liveValidation": value.get("liveValidation").cloned().unwrap_or(Value::Null), "rollback": value.get("rollback").cloned().unwrap_or(Value::Null), "restorationVerified": value.get("restoration_verified").cloned().unwrap_or(Value::Null), "state": value.get("state").cloned().unwrap_or(Value::Null)}),
        "firstMissingSignal": value.get("doorSignal").or_else(|| value.get("firstMissingSignal")).or_else(|| value.get("error")).cloned().unwrap_or_else(|| json!("none")),
    })
}

fn with_public_receipt(mut receipt: Value, extra_keys: &[&str]) -> Value {
    let mut projection = public_receipt(&receipt);
    for &key in extra_keys {
        projection[key] = receipt.get(key).cloned().unwrap_or(Value::Null);
    }
    if let Some(fields) = receipt.as_object_mut() {
        fields.entry("publicReceipt").or_insert(projection);
    }
    receipt
}

fn invoke(band: &str, payload: Value) -> Result<Value, String> {
    crate::gate::snake::crossing_path_receipt(band, &payload)
        .map(|receipt| with_public_receipt(receipt, &[]))
}

#[cfg(carapace_feature_unbound)]
fn invoke_blocklist(band: &str, payload: Value) -> Result<Value, String> {
    // The blocklist's fetch deadline is longer than crossing_path_receipt's.
    let mut crossed = crate::gate::snake::crossing_path_with_timeout(band, &payload, BLOCKLIST_TIMEOUT)?;
    let mut receipt = crossed.get_mut("receiptPayload").map(std::mem::take)
        .ok_or_else(|| "caduceus-blocklist-receipt-missing".to_string())?;
    let failed_exit = crossed.get("ok").and_then(Value::as_bool) != Some(true);
    let exit_signal = || {
        crossed.get("firstMissingSignal").and_then(Value::as_str)
            .filter(|signal| !signal.is_empty() && *signal != "none")
            .unwrap_or("caduceus-agathodaimon-refused")
    };
    if !receipt.is_object() {
        return Err(if failed_exit { exit_signal() } else { "caduceus-staff-invalid-receipt" }.into());
    }
    let stop_bound = crate::routes::leaf_schema::bound(&receipt, band);
    let door_signal = if failed_exit && receipt.get("ok").and_then(Value::as_bool) != Some(false) {
        Some(exit_signal())
    } else if !stop_bound {
        Some("caduceus-schema-desync")
    } else {
        None
    };
    if let (Some(signal), Some(fields)) = (door_signal, receipt.as_object_mut()) {
        fields.entry("doorSignal").or_insert_with(|| json!(signal));
    }
    Ok(with_public_receipt(receipt, &["outcome", "domainCount", "sources", "firstFailingSource"]))
}

#[cfg(carapace_feature_unbound)]
fn carry_pin_marker(payload: &mut serde_json::Map<String, Value>, flags: Option<&Value>) {
    use crate::gate::ADMINISTRATIVE_PIN_REDACTED;

    // Forward the HTTP gate's marker, never a credential or arbitrary flags.
    if flags.and_then(|value| value.pointer("/exousia/pin")).and_then(Value::as_str)
        == Some(ADMINISTRATIVE_PIN_REDACTED)
    {
        payload.insert("flags".into(), json!({"exousia": {"pin": ADMINISTRATIVE_PIN_REDACTED}}));
    }
}

pub fn status_json() -> Result<Value, String> {
    invoke("network/unbound-dns-records/status-the-owned-local-dns-records-file-and-its-validation-state", json!({}))
}

pub fn read_json() -> Result<Value, String> {
    invoke("network/unbound-dns-records/list-every-local-dns-record-with-where-it-is-declared", json!({}))
}

#[cfg(carapace_feature_unbound)]
pub fn resolver_json(action: &str, metadata: Option<Value>) -> Result<Value, String> {
    let metadata = metadata.unwrap_or(Value::Null);
    let mut extra = metadata.as_object().cloned().unwrap_or_default();
    for key in ["flags", "exousia", "pin", "oldPin", "newPin"] {
        extra.remove(key);
    }
    // Presence itself refuses at the snake; preserve any active spelling.
    let mut dry_run = None;
    for key in ["dry-run", "dryRun", "dry_run"] {
        if let Some(value) = extra.remove(key) {
            if dry_run.is_none() && !value.is_null() && value != Value::Bool(false) {
                dry_run = Some(value);
            }
        }
    }
    if let Some(value) = dry_run {
        extra.insert("dry-run".into(), value);
    }
    let mut payload = match action {
        "adblock" => {
            extra.insert("enabled".into(), metadata.get("enabled").cloned().unwrap_or(Value::Null));
            extra
        }
        "blocklist-update" => serde_json::Map::new(),
        "upstream" => {
            for key in ["preset", "custom", "dot"] {
                extra.insert(key.into(), metadata.get(key).cloned().unwrap_or(Value::Null));
            }
            extra
        }
        _ => return Err("dns-verb-unknown".into()),
    };
    carry_pin_marker(&mut payload, metadata.get("flags"));
    let payload = Value::Object(payload);
    let band = match action {
        "adblock" => "network/dns/resolver/adblock",
        "blocklist-update" => "network/unbound-dns-blocklist/converge-the-unbound-blocklist-from-its-declared-sources-now",
        "upstream" => "network/unbound-resolver/set-the-unbound-upstream-resolvers-by-preset-or-custom-list-and-dns-over-tls",
        _ => return Err("dns-verb-unknown".into()),
    };
    if action == "blocklist-update" {
        invoke_blocklist(band, payload)
    } else {
        invoke(band, payload)
    }
}

#[cfg(carapace_feature_unbound)]
pub fn blocklist_source_json(verb: &str, payload: Value) -> Result<Value, String> {
    let band = match verb {
        "add" => "network/unbound-dns-blocklist/add-one-blocklist-source-by-its-url".to_string(),
        "remove" => "network/unbound-dns-blocklist/remove-one-blocklist-source-by-its-url".to_string(),
        // Forward unrecognized verbs through the legacy crossing, as before.
        _ => format!("{}/{}/{verb}", "network/dns", "blocklist/source"),
    };
    invoke_blocklist(&band, payload)
}

#[cfg(carapace_feature_unbound)]
pub fn intent_json(method: &str, route: &str, metadata: Value) -> Result<Value, String> {
    if method != DNS_INTENT_METHOD || route != DNS_INTENT_ROUTE {
        return Err("dns-intent-not-admitted".into());
    }
    let mut payload = serde_json::Map::new();
    for key in ["target", "dropIn"] {
        if let Some(value) = metadata.get(key) {
            payload.insert(key.into(), value.clone());
        }
    }
    if let Some(value) = metadata.get("dryRun") {
        payload.insert("dry-run".into(), value.clone());
    }
    carry_pin_marker(&mut payload, metadata.get("flags"));
    invoke("network/unbound-dns-drop-in/set-the-unbound-drop-in-file-by-its-target-and-its-drop-in-text", Value::Object(payload))
}

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
