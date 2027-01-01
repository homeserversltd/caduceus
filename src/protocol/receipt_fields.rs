//! Canonical receipt slots and refusal annotations.
use serde_json::{Map, Value};

pub(crate) trait ReceiptFields {
    fn receipt_field(&self, name: &str) -> Option<&Value>;

    fn receipt_signal_field(&self) -> Option<&Value> {
        self.receipt_field("first_missing_signal")
    }

    // Project the signal with explicit null when unblocked.
    fn receipt_signal_for_write(&self) -> Value {
        self.receipt_signal_field().filter(|value| !unblocked(value)).cloned().unwrap_or(Value::Null)
    }

    fn receipt_signal(&self) -> Option<&str> {
        self.receipt_signal_field()?.as_str().filter(|s| !s.is_empty())
    }

    fn receipt_unblocked_signal(&self) -> bool {
        self.receipt_signal_field().is_some_and(unblocked)
    }

    fn receipt_mutation_performed(&self) -> Option<bool> {
        self.receipt_field("mutation_performed")?.as_bool()
    }

    fn receipt_door_field(&self) -> Option<&Value> {
        self.receipt_field("door_signal")
    }

    fn receipt_door_signal(&self) -> Option<&str> {
        self.receipt_door_field()?.as_str().filter(|s| !s.is_empty())
    }

    fn receipt_door_blocked(&self) -> bool {
        // A malformed, non-null marker must not clear a crossing failure.
        self.receipt_door_field().is_some_and(|v| !unblocked(v))
    }

    fn receipt_stage_field(&self) -> Option<&Value> {
        self.receipt_field("failed_stage")
    }

    fn receipt_failed_stage(&self) -> Option<&str> {
        self.receipt_stage_field()?.as_str().filter(|s| !s.is_empty())
    }

    fn receipt_unblocked_stage(&self) -> bool {
        // A bound chord claiming completion must still supply this slot.
        self.receipt_stage_field().is_some_and(unblocked)
    }

    fn receipt_missing_field(&self) -> Option<&str> {
        self.receipt_field("first_missing_field")?
            .as_str().filter(|s| !s.is_empty())
    }
}

pub(crate) fn set_door_refusal(fields: &mut Map<String, Value>, signal: &str) {
    fields.insert("door_signal".to_owned(), Value::String(signal.to_owned()));
}

pub(crate) fn record_door_refusal(fields: &mut Map<String, Value>, signal: &str) {
    if !fields.receipt_door_blocked() {
        set_door_refusal(fields, signal);
    }
}

pub(crate) fn record_missing_signal(fields: &mut Map<String, Value>, signal: &str) {
    if fields.receipt_signal().is_none() {
        fields.insert("first_missing_signal".to_owned(), Value::String(signal.to_owned()));
    }
}

fn unblocked(value: &Value) -> bool {
    value.is_null() || matches!(value.as_str(), Some(""))
}

impl ReceiptFields for Map<String, Value> {
    fn receipt_field(&self, name: &str) -> Option<&Value> {
        self.get(name)
    }
}

impl ReceiptFields for Value {
    fn receipt_field(&self, name: &str) -> Option<&Value> {
        self.as_object()?.receipt_field(name)
    }
}
