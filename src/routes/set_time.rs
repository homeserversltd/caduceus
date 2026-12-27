// Caduceus household-time band — bounded Rust face over `agathodaimon.household_time`.
//
// The state endpoint is restricted to LAN peers on the serving profiles.

use serde_json::{json, Value};

fn invoke(args: &[String]) -> Result<Value, String> {
    if args.is_empty() {
        return Err("caduceus-household-time-command-missing".to_string());
    }
    let (verb, payload) = match args {
        [verb] if matches!(verb.as_str(), "state" | "resolve" | "ensure-ntp") => {
            (verb.as_str(), json!({}))
        }
        [verb, timezone] if verb == "set-timezone" => {
            (verb.as_str(), json!({"timezone": timezone}))
        }
        _ => return Err("caduceus-household-time-command-invalid".to_string()),
    };
    crate::gate::snake::crossing_path_receipt(&format!("settings/datetime/household-time/{verb}"), &payload).map_err(String::from)
}

pub fn state_json() -> Result<Value, String> {
    invoke(&["state".into()])
}

pub fn command(args: &[String]) -> i32 {
    match invoke(args) {
        Ok(value) => {
            let succeeded = crate::gate::receipt_succeeded(&value);
            let output = match serde_json::to_string_pretty(&value) {
                Ok(output) => output,
                Err(_) => {
                    eprintln!("caduceus-household-time-receipt-serialization-failed");
                    return 1;
                }
            };
            println!("{output}");
            if succeeded { 0 } else { 1 }
        }
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}
