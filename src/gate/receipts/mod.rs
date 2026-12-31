use crate::protocol::receipt_fields::ReceiptFields;
use crate::protocol::Envelope;
use crate::error::CaduceusError;
use serde_json::{json, Value};

pub fn append_stamp(
    envelope: &Envelope,
    admittance: &str,
    attendance_witness: bool,
    registers_lit: bool,
    ok: bool,
    first_missing_signal: Option<&str>,
) -> Result<Value, CaduceusError> {
    let mut receipt = envelope.raw().as_object().cloned()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    receipt.insert("admittance".into(), Value::String(admittance.into()));
    receipt.insert(
        "attendance".into(),
        Value::String(
            if attendance_witness {
                "witness"
            } else {
                "absent"
            }
            .into(),
        ),
    );
    receipt.insert("registers_lit".into(), Value::Bool(registers_lit));
    receipt.insert("ok".into(), Value::Bool(ok));
    if let Some(signal) = first_missing_signal {
        receipt.insert("firstMissingSignal".into(), Value::String(signal.into()));
    }
    Ok(Value::Object(receipt))
}

/// Add execution evidence to the receipt, never to the admitted command.
pub(crate) fn append_execution_stamp(receipt: &mut Value, stamp: Value) {
    let Some(fields) = receipt.as_object_mut() else { return; };
    let ok = fields.get("ok").cloned().unwrap_or(Value::Null);
    let signal = fields.receipt_signal_field().cloned().unwrap_or(Value::Null);
    let final_receipt = fields.entry("final_receipt").or_insert(Value::Null);
    if final_receipt.is_null() {
        *final_receipt = json!({"ok": ok, "firstMissingSignal": signal});
    }
    if let Some(final_fields) = final_receipt.as_object_mut() {
        let stamps = final_fields.entry("stamps").or_insert(Value::Null);
        // This slot belongs to the receipt, not to the caller's envelope.
        // The declaration accepts optional null; it is not execution evidence.
        match stamps {
            Value::Array(stamps) => stamps.push(stamp),
            _ => *stamps = Value::Array(vec![stamp]),
        }
    }
}
