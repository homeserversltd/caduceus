use serde_json::{json, Value};

fn valid_module_id(id: &str) -> bool {
    id.len() <= 64
        && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn staff_list() -> Result<Value, String> {
    staff_call(json!({"args": ["list"]}))
}

fn staff_call(payload: Value) -> Result<Value, String> {
    let receipt = crate::gate::snake::crossing_path_receipt("update/module-toggle", &payload)?;
    if !crate::gate::receipt_succeeded(&receipt) {
        return Err(receipt_signal(&receipt));
    }
    Ok(receipt)
}

fn receipt_signal(receipt: &Value) -> String {
    receipt.get("doorSignal").and_then(Value::as_str)
        .or_else(|| receipt.get("firstMissingSignal").and_then(Value::as_str))
        .unwrap_or("caduceus-agathodaimon-refused").to_string()
}

pub fn toggle_staff(module_id: &str, enabled: bool) -> Result<Value, String> {
    if !valid_module_id(module_id) {
        return Err("caduceus-profile-module-id-invalid".to_string());
    }
    crate::gate::snake::crossing_path_receipt("update/module-toggle", &json!({"args": [module_id, if enabled { "on" } else { "off" }]})).map_err(String::from)
}

pub(crate) fn toggle_usage(module_id: &str, state: &str) -> Option<i32> {
    let reason = if !matches!(state, "on" | "off") { "invalid-state" }
        else if !valid_module_id(module_id) { "invalid-module-id" }
        else { return None };
    Some(crate::cli::usage_refusal("caduceus-cli-arguments-invalid", &["profile", "module", "toggle"], &[],
        reason, json!({"valid_states": ["on", "off"]})))
}

pub fn toggle(module_id: &str, state: &str) -> i32 {
    if let Some(code) = toggle_usage(module_id, state) { return code; }
    let enabled = state == "on";
    match toggle_staff(module_id, enabled) {
        Ok(receipt) if crate::gate::receipt_succeeded(&receipt) => {
            println!("schema=caduceus.profile.module.toggle.v1");
            println!("ok=true");
            println!("module_id={module_id}");
            println!("enabled={enabled}");
            println!("first_missing_signal=none");
            println!("message={module_id} {} for the next Harmonia run.", if enabled { "enabled" } else { "disabled" });
            0
        }
        Ok(receipt) => {
            eprintln!("caduceus-profile-module-toggle-failed: {}", receipt_signal(&receipt));
            1
        }
        Err(err) => {
            eprintln!("caduceus-profile-module-toggle-failed: {err}");
            1
        }
    }
}
