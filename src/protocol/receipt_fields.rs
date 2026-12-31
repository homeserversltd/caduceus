//! Wave 2B Rung 1: read both names without rewriting the receipt.
use serde_json::{Map, Value};

pub(crate) trait ReceiptFields {
    fn receipt_field(&self, canonical: &str, legacy: &str) -> Option<&Value>;

    // A configured projection retains its declared output name, while a receipt
    // member read resolves either spelling to that member's canonical slot.
    fn receipt_member(&self, key: &str) -> Option<&Value> {
        let (canonical, legacy) = receipt_member_names(key).unwrap_or((key, key));
        self.receipt_field(canonical, legacy)
    }

    // Raw access is for wire projection and shape checks, not refusal decisions.
    fn receipt_signal_field(&self) -> Option<&Value> {
        self.receipt_field("first_missing_signal", "firstMissingSignal")
    }

    // Only locally written receipt slots normalize legacy absence sentinels.
    fn receipt_signal_for_write(&self) -> Value {
        self.receipt_signal_field().filter(|value| !unblocked(value)).cloned().unwrap_or(Value::Null)
    }

    fn receipt_signal(&self) -> Option<&str> {
        self.receipt_signal_field()?.as_str().filter(|s| !matches!(*s, "" | "none"))
    }

    fn receipt_unblocked_signal(&self) -> bool {
        self.receipt_signal_field().is_some_and(unblocked)
    }

    fn receipt_mutation_performed(&self) -> Option<bool> {
        self.receipt_field("mutation_performed", "mutationPerformed")?.as_bool()
    }

    fn receipt_door_field(&self) -> Option<&Value> {
        self.receipt_field("door_signal", "doorSignal")
    }

    fn receipt_door_signal(&self) -> Option<&str> {
        self.receipt_door_field()?.as_str().filter(|s| !matches!(*s, "" | "none"))
    }

    fn receipt_door_blocked(&self) -> bool {
        // A malformed, non-null marker must not clear a crossing failure.
        self.receipt_door_field().is_some_and(|v| !unblocked(v))
    }

    fn receipt_stage_field(&self) -> Option<&Value> {
        self.receipt_field("failed_stage", "failedStage")
    }

    fn receipt_failed_stage(&self) -> Option<&str> {
        self.receipt_stage_field()?.as_str().filter(|s| !matches!(*s, "" | "none"))
    }

    fn receipt_unblocked_stage(&self) -> bool {
        // A bound chord claiming completion must still supply this slot.
        self.receipt_stage_field().is_some_and(unblocked)
    }

    fn receipt_missing_field(&self) -> Option<&str> {
        self.receipt_field("first_missing_field", "firstMissingField")?
            .as_str().filter(|s| !matches!(*s, "" | "none"))
    }
}

pub(crate) fn receipt_member_names(key: &str) -> Option<(&'static str, &'static str)> {
    Some(match key {
        "first_missing_signal" | "firstMissingSignal" => ("first_missing_signal", "firstMissingSignal"),
        "mutation_performed" | "mutationPerformed" => ("mutation_performed", "mutationPerformed"),
        "door_signal" | "doorSignal" => ("door_signal", "doorSignal"),
        "failed_stage" | "failedStage" => ("failed_stage", "failedStage"),
        "first_missing_field" | "firstMissingField" => ("first_missing_field", "firstMissingField"),
        _ => return None,
    })
}

/// Only the Wave 2C domain seats opt into canonical local projections.
pub(crate) fn wave2c_domain_seat(schema: &str) -> bool {
    matches!(schema,
        "caduceus.access.sudo.mode.v1"
        | "caduceus.appliance.stats.admin.v1"
        | "caduceus.appliance.stats.history.v1"
        | "caduceus.appliance.stats.sample.v1"
        | "caduceus.disk.census.v1"
        | "caduceus.harmonia.invoke.v1"
        | "caduceus.household-config.mutation.v1"
        | "caduceus.household-config.path.v1"
        | "caduceus.hyalos.append.v1"
        | "caduceus.hyalos.reflect.v1"
        | "caduceus.hyalos.tail.v1"
        | "caduceus.nas.setup.v1"
        | "caduceus.network.speedtest.v1"
        | "caduceus.network.tailscale.v1"
        | "caduceus.notifications.v1"
        | "caduceus.thyrsus.admit.v1"
        | "caduceus.thyrsus.forge-token.v1"
        | "caduceus.thyrsus.forge.v1"
        | "caduceus.thyrsus.propose.v1"
        | "caduceus.transmission.keys.v1"
        | "caduceus.transmission.status.v1"
        | "caduceus.transmission.vpn.settings.v1"
        | "caduceus.update.history.v1"
        | "caduceus.update.status.v1"
        | "caduceus.xenia.verdict.v1"
        | "coronatio.exousia.agent.posture.v1"
        | "coronatio.exousia.agent.service.v1"
        | "hyalos.row.v1")
}

// Local annotations on the shared seats always use the canonical name.
// Other domains keep their existing spelling policy.
pub(crate) fn set_door_refusal(fields: &mut Map<String, Value>, signal: &str) {
    write_refusal(fields, "door_signal", "doorSignal", signal);
}

pub(crate) fn record_door_refusal(fields: &mut Map<String, Value>, signal: &str) {
    if !fields.receipt_door_blocked() {
        set_door_refusal(fields, signal);
    }
}

pub(crate) fn record_missing_signal(fields: &mut Map<String, Value>, signal: &str, shared: bool) {
    if fields.receipt_signal().is_none() {
        if shared {
            fields.insert("first_missing_signal".to_owned(), Value::String(signal.to_owned()));
        } else {
            write_refusal(fields, "first_missing_signal", "firstMissingSignal", signal);
        }
    }
}

fn write_refusal(fields: &mut Map<String, Value>, canonical: &str, legacy: &str, signal: &str) {
    let schema = fields.get("schema").and_then(Value::as_str);
    let shared = matches!(schema, Some("caduceus.staff.receipt.v1" | "caduceus.chord.receipt.v1"));
    let seated_signal = canonical == "first_missing_signal" && schema.is_some_and(wave2c_domain_seat);
    let key = if shared || seated_signal || fields.contains_key(canonical) { canonical } else { legacy };
    fields.insert(key.to_owned(), Value::String(signal.to_owned()));
}

fn unblocked(value: &Value) -> bool {
    value.is_null() || matches!(value.as_str(), Some("" | "none"))
}

impl ReceiptFields for Map<String, Value> {
    fn receipt_field(&self, canonical: &str, legacy: &str) -> Option<&Value> {
        // Select by presence before interpreting type or normalizing sentinels.
        self.get(canonical).or_else(|| self.get(legacy))
    }
}

impl ReceiptFields for Value {
    fn receipt_field(&self, canonical: &str, legacy: &str) -> Option<&Value> {
        self.as_object()?.receipt_field(canonical, legacy)
    }
}
