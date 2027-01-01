use crate::protocol::receipt_fields::{wave2c_domain_seat, ReceiptFields};
use crate::gate::mutation_status;
use crate::shared::hyalos;
use axum::http::StatusCode;
use serde_json::{json, Value};

pub(crate) mod hand;

pub(crate) use crate::routes::{LOG_CLEAR_PATH, LOG_LEVEL_READ_PATH, LOG_LEVEL_SET_PATH};

pub(crate) fn stamp_refusal(verb: &str, mut body: Value, attempted: Option<bool>) -> Value {
    if let Some(fields) = body
        .as_object_mut()
        .filter(|fields| fields.get("ok") == Some(&Value::Bool(false)))
    {
        let command = format!("log {verb}");
        let (noun, verb) = crate::shared::load_trace::refusal_stop(&command);
        let signal = fields.receipt_signal_for_write();
        if !fields.contains_key("schema") {
            // The unstamped Hyalos failure is projected as a new staff refusal.
            let (_, legacy) = crate::protocol::receipt_fields::receipt_member_names("first_missing_signal").expect("shared signal field");
            fields.remove(legacy);
            fields.insert("first_missing_signal".into(), signal.clone());
        }
        let final_receipt = match fields.get("schema").and_then(Value::as_str) {
            None | Some("caduceus.staff.receipt.v1") => json!({"ok": false, "first_missing_signal": signal}),
            Some(schema) if wave2c_domain_seat(schema) => {
                json!({"ok": false, "first_missing_signal": signal})
            }
            Some(_) => json!({"ok": false, "firstMissingSignal": fields.receipt_signal_field()}),
        };
        let stamp = json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": noun, "verb": verb},
            "observed": {"command": command},
            "could_change_to": null,
            "attempt": attempted.map(|attempted| json!({"attempted": attempted})),
            "final_receipt": final_receipt,
            "command": command,
        });
        // Keep the native outcome, including the count from an interrupted clear.
        if let Value::Object(stamp) = stamp {
            for (key, value) in stamp {
                fields.entry(key).or_insert(value);
            }
        }
    }
    body
}

pub(crate) async fn clear_native(body: Value, flags: Option<Value>) -> (StatusCode, Value) {
    match hyalos::clear_json(&body, flags.as_ref()).await {
        Ok(body) => (mutation_status(&body), stamp_refusal("clear", body, None)),
        Err(signal) => (
            StatusCode::BAD_REQUEST,
            stamp_refusal("clear", hyalos::door_error(signal), Some(false)),
        ),
    }
}
