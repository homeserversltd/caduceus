pub(crate) mod error;
pub(crate) mod profile_id;
pub(crate) mod selected {
    include!(concat!(env!("OUT_DIR"), "/selected_leaf_metadata.rs"));
}

use serde_json::{json, Map, Value};
use std::time::Duration;

pub mod profile_routes { include!(concat!(env!("OUT_DIR"), "/profile_routes.rs")); }
pub(crate) mod receipt_fields;
pub(crate) mod schema;

pub(crate) const ARPEGGIO_SERVE: &str = "serve";
pub(crate) const ARPEGGIO_RESCUE: &str = "rescue";
pub(crate) const ARPEGGIO_OUROBOROS: &str = "ouroboros";
pub(crate) const ARPEGGIO_FINALLY: &str = "finally";
pub(crate) const ARPEGGIO_PARTS: [&str; 4] = [ARPEGGIO_SERVE, ARPEGGIO_RESCUE, ARPEGGIO_OUROBOROS, ARPEGGIO_FINALLY];

include!(concat!(env!("OUT_DIR"), "/protocol_seat.rs"));

pub const SCHEMA_ID: &str = "caduceus.staff.v1";

pub fn seat() -> Result<Value, String> {
    schema::declaration(SCHEMA_ID)
        .cloned()
        .ok_or_else(|| "protocol-seat-absent".to_owned())
}

pub const fn hyalos_event_schema() -> &'static str {
    HYALOS_EVENT_SCHEMA
}

pub fn benchmark_report_schema() -> &'static str {
    BENCHMARK_REPORT_SCHEMA
}

pub fn benchmark_enabled(envelope: &Value) -> bool {
    envelope
        .get("flags")
        .and_then(Value::as_object)
        .and_then(|flags| flags.get(BENCHMARK_FLAG_NAME))
        .and_then(Value::as_bool)
        == Some(true)
}

pub fn benchmark_receive_locus() -> Result<String, String> {
    let seat = schema::declaration(SCHEMA_ID)
        .ok_or_else(|| format!("protocol-seat-absent:{SCHEMA_ID}"))?;
    seat.pointer("/flags/families")
        .and_then(Value::as_object)
        .and_then(|families| families.values().find_map(|family| family.get("native_benchmark")))
        .and_then(|native| native.get("receive_locus"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("protocol-seat-field-missing:{SCHEMA_ID}:receive_locus"))
}

pub fn benchmark_timing_row(locus: String, elapsed: Duration, ok: bool) -> Value {
    json!({
        "locus": locus,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "ok": ok
    })
}

pub fn benchmark_serve_locus(ordinal: usize, band: &str) -> String {
    BENCHMARK_SERVE_LOCUS
        .replace(
            "<ordinal>",
            &(ordinal as u64 + BENCHMARK_SERVE_ORDINAL_BASE).to_string(),
        )
        .replace("<band>", band)
}

fn valid_benchmark_timing_row(value: &Value) -> bool {
    value.get("locus").and_then(Value::as_str).is_some()
        && value.get("elapsed_ms").and_then(Value::as_f64).is_some()
        && value.get("ok").and_then(Value::as_bool).is_some()
}

pub fn append_benchmark_reply(payload: &mut Value, elapsed: Duration, stamps: &[&Value]) {
    let mut timings = Vec::new();
    let mut staff_reports = Vec::new();
    for stamp in stamps {
        let Some(benchmark) = stamp.get("benchmarkStamp") else {
            continue;
        };
        if let Some(rows) = benchmark.get("timings").and_then(Value::as_array) {
            timings.extend(rows.iter().cloned());
        }
        if let Some(reports) = benchmark.get("staff_reports").and_then(Value::as_array) {
            staff_reports.extend(reports.iter().cloned());
        }
    }
    for report in &staff_reports {
        if let Some(rows) = report.get("timings").and_then(Value::as_array) {
            timings.extend(
                rows.iter()
                    .filter(|row| valid_benchmark_timing_row(row))
                    .cloned(),
            );
        }
    }
    let mut benchmark = json!({
        "schema": BENCHMARK_REPORT_SCHEMA,
        "total_elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "timings": timings
    });
    if !staff_reports.is_empty() {
        benchmark["staff_reports"] = json!(staff_reports);
    }
    if let Some(object) = payload.as_object_mut() {
        object.insert("benchmark".into(), benchmark);
    }
}

#[derive(Clone, Debug)]
pub struct Envelope {
    raw: Value,
    schema: String,
    intent_id: Option<String>,
    transition: Option<String>,
    origin_of_intent: Value,
    flags: Option<Value>,
}

// Keep literal comparisons at the reader without giving an absent transition a value.
pub struct EnvelopeTransition<'a>(Option<&'a str>);

impl PartialEq<&str> for EnvelopeTransition<'_> {
    fn eq(&self, expected: &&str) -> bool {
        self.0 == Some(*expected)
    }
}

impl Envelope {
    pub fn parse(raw: Value) -> Result<Self, String> {
        let object = raw
            .as_object()
            .ok_or_else(|| "protocol-envelope-not-object".to_string())?;
        schema::initialize().map_err(|error| error.to_string())?;
        let declaration = schema::declaration(SCHEMA_ID)
            .ok_or_else(|| "protocol-kernel-definition-missing".to_string())?;
        let schema = required_string(object, "schema")?;
        if schema != SCHEMA_ID {
            return Err("protocol-schema-mismatch".into());
        }
        let fields = declaration["kernel"]["required"]
            .as_array()
            .ok_or_else(|| "protocol-kernel-definition-missing".to_string())?;
        if fields.len() != 5
            || !fields
                .iter()
                .zip(["schema", "intent_id", "transition", "version", "timestamp"])
                .all(|(field, expected)| field.as_str() == Some(expected))
        {
            return Err("protocol-kernel-definition-missing".to_string());
        }
        for field in ["schema", "intent_id", "transition", "version", "timestamp"] {
            required_string(object, field)?;
        }
        let intent_id = kernel_string(object, "intent_id");
        let transition = kernel_string(object, "transition");
        let origin_of_intent = object
            .get("origin_of_intent")
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or_else(|| Value::String("near".to_string()));
        let flags = object.get("flags").cloned();
        Ok(Self {
            raw,
            schema,
            intent_id,
            transition,
            origin_of_intent,
            flags,
        })
    }

    pub fn raw(&self) -> &Value {
        &self.raw
    }
    pub fn schema(&self) -> &str {
        &self.schema
    }
    pub fn intent_id(&self) -> Option<&str> {
        self.intent_id.as_deref()
    }
    pub fn transition(&self) -> EnvelopeTransition<'_> {
        EnvelopeTransition(self.transition.as_deref())
    }
    pub fn origin_of_intent(&self) -> &Value {
        &self.origin_of_intent
    }
    pub fn flags(&self) -> Option<&Value> {
        self.flags.as_ref()
    }
    pub fn into_raw(self) -> Value {
        self.raw
    }
}

fn required_string(object: &Map<String, Value>, field: &str) -> Result<String, String> {
    kernel_string(object, field).ok_or_else(|| format!("protocol-kernel-field-missing:{field}"))
}

fn kernel_string(object: &Map<String, Value>, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) const ADMINISTRATIVE_PIN_REDACTED: &str = "[REDACTED]";

#[cfg(leaf_ruyi)]
pub(crate) mod backup_road {
    pub(crate) const BOX_SYNC_PUSH_ACT: &str = "box-sync-push";
    #[cfg(all(carapace_feature_backups, leaf_pid2))]
    pub(crate) const BOX_SYNC_PUSH_STOP: &str = "storage/backup/box-sync/push";
    pub(crate) const BOX_SYNC_PUSH_LIMIT: std::time::Duration = std::time::Duration::from_secs(240);
}
