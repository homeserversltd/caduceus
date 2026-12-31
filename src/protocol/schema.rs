//! Shared schema seats, validation and transport-independent projections.
use crate::protocol::receipt_fields::receipt_member_names;
use super::error::CaduceusError;
use super::{ARPEGGIO_PARTS, SCHEMA_ID};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/public_schema_seats.rs"));

const STAFF_KERNEL: [&str; 5] = ["schema", "intent_id", "transition", "version", "timestamp"];

struct Seat {
    bytes: String,
    declaration: Value,
    receipt: Vec<u8>,
}

struct IntentSeat {
    bytes: String,
    declaration: Value,
    exousia: Option<bool>,
    mutation_allowed: Option<bool>,
    dry_run: bool,
    required_payload: Option<Vec<String>>,
}

struct Registry {
    seats: BTreeMap<&'static str, Seat>,
    intents: BTreeMap<String, IntentSeat>,
    census: Value,
}

fn desync(where_: &str, detail: &str) -> CaduceusError {
    CaduceusError::internal("caduceus-schema-desync")
        .with_wire_message(format!("caduceus-schema-desync: {where_}: {detail}"))
}

fn valid_type_name(name: &str) -> bool {
    matches!(name, "null" | "boolean" | "object" | "array" | "number" | "integer" | "string")
}

fn valid_type_declaration(value: &Value) -> bool {
    match value {
        Value::String(name) => valid_type_name(name),
        Value::Array(names) if !names.is_empty() => {
            let mut seen = BTreeSet::new();
            names.iter().all(|name| {
                name.as_str()
                    .is_some_and(|name| valid_type_name(name) && seen.insert(name))
            })
        }
        _ => false,
    }
}

fn valid_string_list(value: &Value) -> bool {
    let Some(values) = value.as_array() else {
        return false;
    };
    let mut seen = BTreeSet::new();
    values.iter().all(|value| {
        value
            .as_str()
            .is_some_and(|name| !name.is_empty() && seen.insert(name))
    })
}

/// Check one schema node's syntax; constraints other than primitive types are not run here.
fn valid_schema_node(node: &Value) -> bool {
    let Some(object) = node.as_object() else {
        // Legacy field descriptions sometimes use a short string instead of a node.
        return node.is_string();
    };
    if object
        .get("type")
        .is_some_and(|types| !valid_type_declaration(types))
        || object
            .get("required")
            .is_some_and(|required| !valid_string_list(required))
    {
        return false;
    }
    for key in ["fields", "properties"] {
        if let Some(fields) = object.get(key) {
            let Some(fields) = fields.as_object() else {
                return false;
            };
            if !fields.values().all(valid_schema_node) {
                return false;
            }
        }
    }
    if let Some(items) = object.get("items") {
        if !valid_schema_node(items) {
            return false;
        }
    }
    if let Some(values) = object.get("values") {
        if !valid_schema_node(values) {
            return false;
        }
    }
    true
}

fn valid_field_map(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|fields| fields.values().all(valid_schema_node))
}

fn valid_form_shape(form: &Value) -> bool {
    let Some(object) = form.as_object() else {
        return false;
    };
    if object
        .get("required")
        .is_some_and(|required| !valid_string_list(required))
    {
        return false;
    }
    ["fields", "properties"].iter().all(|key| {
        object
            .get(*key)
            .is_none_or(|fields| valid_field_map(fields))
    })
}

fn valid_seat_shape(declaration: &Value) -> bool {
    let Some(object) = declaration.as_object() else {
        return false;
    };
    if object
        .get("required")
        .is_some_and(|required| !valid_string_list(required))
    {
        return false;
    }
    for key in ["fields", "properties"] {
        if let Some(fields) = object.get(key) {
            if !valid_field_map(fields) {
                return false;
            }
        }
    }
    if let Some(forms) = object.get("forms") {
        let Some(forms) = forms.as_object() else {
            return false;
        };
        if !forms.values().all(valid_form_shape) {
            return false;
        }
    }
    if let Some(definitions) = object.get("$defs") {
        if !definitions
            .as_object()
            .is_some_and(|definitions| definitions.values().all(valid_schema_node))
        {
            return false;
        }
    }
    true
}

fn valid_intent_shape(declaration: &Value) -> bool {
    let Some(object) = declaration.as_object() else {
        return false;
    };
    let Some(payload) = object.get("payload") else {
        return true;
    };
    valid_schema_node(payload)
}

fn valid_intent_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with("intents/")
        && !id.starts_with('/')
        && !id.ends_with('/')
        && !id.contains('\\')
        && id
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && !id.chars().any(char::is_control)
}

fn intent_key(intent: &str) -> &str {
    intent.strip_prefix("intents/").unwrap_or(intent)
}

fn type_names(node: &Value) -> Option<Vec<&str>> {
    match node.get("type")? {
        Value::String(name) => Some(vec![name.as_str()]),
        Value::Array(names) => names.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

fn type_matches(name: &str, value: &Value) -> bool {
    match name {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_number().is_some_and(|number| {
            number.as_i64().is_some()
                || number.as_u64().is_some()
                || number
                    .as_f64()
                    .is_some_and(|number| number.is_finite() && number.fract() == 0.0)
        }),
        _ => false,
    }
}

fn node_allows_null(node: &Value) -> bool {
    type_names(node).is_some_and(|names| names.contains(&"null"))
        || node.as_str() == Some("null")
}

fn primitive_shorthand(node: &Value) -> Option<&str> {
    let name = node.as_str()?;
    valid_type_name(name).then_some(name)
}

fn node_fields<'a>(node: &'a Value) -> BTreeMap<&'a str, &'a Value> {
    let mut fields = BTreeMap::new();
    if let Some(object) = node.as_object() {
        for key in ["fields", "properties"] {
            if let Some(values) = object.get(key).and_then(Value::as_object) {
                for (name, declaration) in values {
                    fields.insert(name.as_str(), declaration);
                }
            }
        }
    }
    fields
}

fn required_names(node: &Value) -> Vec<&str> {
    node.get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn required_member<'a>(object: &Map<String, Value>, name: &'a str, receipt_aliases: bool) -> &'a str {
    if receipt_aliases {
        if let Some((canonical, legacy)) = receipt_member_names(name) {
            if object.contains_key(canonical) {
                return canonical;
            }
            if object.contains_key(legacy) {
                return legacy;
            }
        }
    }
    name
}

fn validate_object_fields(
    document: &Value,
    object: &Map<String, Value>,
    fields: &BTreeMap<&str, &Value>,
    required: &[&str],
    receipt_aliases: bool,
) -> bool {
    let required_key = |name| required_member(object, name, receipt_aliases);
    for name in required {
        let key = required_key(name);
        let Some(value) = object.get(key) else {
            return false;
        };
        if value.is_null()
            && !fields.get(key).or_else(|| fields.get(name)).is_some_and(|node| node_allows_null(node))
        {
            return false;
        }
    }
    for (name, node) in fields {
        // Aliases satisfy presence, not the other spelling's value constraints.
        let Some(value) = object.get(*name) else {
            continue;
        };
        let is_required = required.iter().any(|required| required_key(required) == *name);
        if value.is_null() && !is_required {
            // Optional null is the declaration's primitive-default spelling.
            continue;
        }
        if !validate_node(document, value, node, is_required, receipt_aliases) {
            return false;
        }
    }
    true
}

fn validate_node(document: &Value, value: &Value, node: &Value, required: bool, receipt_aliases: bool) -> bool {
    if let Some(name) = primitive_shorthand(node) {
        return type_matches(name, value);
    }
    if value.is_null() && required && !node_allows_null(node) {
        return false;
    }
    let Some(declaration) = node.as_object() else {
        return true;
    };

    if let Some(names) = type_names(node) {
        if !names.iter().any(|name| type_matches(name, value)) {
            return false;
        }
    }

    if let Some(object) = value.as_object() {
        let mut fields = node_fields(node);
        if let Some(reference) = node.get("parameters_ref") {
            let Some(parameters) = reference.as_str().and_then(|reference| reference.strip_prefix('#'))
                .and_then(|pointer| document.pointer(pointer)).and_then(Value::as_array) else { return false; };
            for name in parameters {
                let Some(name) = name.as_str() else { return false; };
                let Some(field) = document["parameters"].get(name) else { return false; };
                fields.insert(name, field);
            }
        }
        let required = required_names(node);
        if !validate_object_fields(document, object, &fields, &required, receipt_aliases) {
            return false;
        }
    }
    if let (Some(items), Some(values)) = (declaration.get("items"), value.as_array()) {
        if !values.iter().all(|value| validate_node(document, value, items, true, receipt_aliases)) {
            return false;
        }
    }
    if let (Some(item_schema), Some(object)) = (declaration.get("values"), value.as_object()) {
        if !object
            .values()
            .all(|value| validate_node(document, value, item_schema, true, receipt_aliases))
        {
            return false;
        }
    }
    true
}

fn validate_declaration_value(declaration: &Value, value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let fields = node_fields(declaration);
    validate_object_fields(declaration, object, &fields, &required_names(declaration), true)
}

fn validate_form_value(declaration: &Value, form: &Value, value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let mut fields = node_fields(declaration);
    // Form-local field declarations override the parent declaration by name.
    fields.extend(node_fields(form));
    let mut required = required_names(declaration);
    required.extend(required_names(form));
    validate_object_fields(declaration, object, &fields, &required, true)
}

fn first_field_violation(
    document: &Value,
    object: &Map<String, Value>,
    fields: &BTreeMap<&str, &Value>,
    required: &[&str],
) -> Option<String> {
    for name in required {
        let Some(value) = object.get(*name) else {
            return Some((*name).to_owned());
        };
        if value.is_null() && !fields.get(name).is_some_and(|node| node_allows_null(node)) {
            return Some((*name).to_owned());
        }
    }
    for (name, node) in fields {
        let Some(value) = object.get(*name) else {
            continue;
        };
        let is_required = required.contains(name);
        if value.is_null() && !is_required {
            continue;
        }
        if !validate_node(document, value, node, is_required, false) {
            return Some((*name).to_owned());
        }
    }
    None
}

fn arpeggio_drift(chord: Option<&Seat>) -> Value {
    let Some(chord) = chord else {
        return json!({"walker_only": [], "seat_only": []});
    };
    let names: Vec<&str> = chord.declaration["fields"].as_object().into_iter()
        .flat_map(|fields| fields.keys()).map(String::as_str).collect();
    let walker_only: Vec<&str> = ARPEGGIO_PARTS
        .iter()
        .copied()
        .filter(|name| !names.contains(name))
        .collect();
    let seat_only: Vec<&str> = names
        .into_iter()
        .filter(|name| !ARPEGGIO_PARTS.contains(name))
        .collect();
    json!({"walker_only": walker_only, "seat_only": seat_only})
}

fn seat(id: &str, bytes: String, declaration: Value) -> Result<Seat, CaduceusError> {
    let receipt = json!({
        "schema": "caduceus.staff.receipt.v1", "ok": true, "id": id,
        "first_missing_signal": null,
        "seat": declaration,
        "stop": {"noun": "appliance/caduceus-schema-registry", "verb": "read-one-schema-seat-by-its-id"},
        "observed": null, "could_change_to": null, "attempt": null,
        "final_receipt": {"ok": true, "first_missing_signal": null}
    });
    let receipt = serde_json::to_vec(&receipt)
        .map_err(|error| CaduceusError::internal("caduceus-schema-receipt-serialization-failed").caused_by(error))?;
    Ok(Seat { bytes, declaration, receipt })
}

fn parse_embedded_seat(id: &'static str, bytes: &str) -> Result<Seat, CaduceusError> {
    if id.is_empty() {
        return Err(desync("embedded seat", "empty identity"));
    }
    let declaration: Value = serde_json::from_str(bytes)
        .map_err(|error| desync(id, "invalid JSON").caused_by(error))?;
    if !declaration.is_object()
        || declaration.get("schema").and_then(Value::as_str) != Some(id)
        || !valid_seat_shape(&declaration)
    {
        return Err(desync(id, "identity or declaration shape is invalid"));
    }
    if id == SCHEMA_ID {
        let kernel = declaration.get("kernel").and_then(Value::as_object);
        let required = kernel
            .and_then(|kernel| kernel.get("required"))
            .and_then(Value::as_array);
        let exact_kernel = required.is_some_and(|fields| {
            fields.len() == STAFF_KERNEL.len()
                && fields
                    .iter()
                    .zip(STAFF_KERNEL)
                    .all(|(field, expected)| field.as_str() == Some(expected))
        });
        if !exact_kernel {
            return Err(desync(id, "kernel must require the five staff fields"));
        }
    }
    seat(id, bytes.to_owned(), declaration)
}

fn parse_embedded_intent(id: &str, bytes: &str) -> Result<IntentSeat, CaduceusError> {
    if !valid_intent_id(id) {
        return Err(desync(id, "invalid intent identity"));
    }
    let declaration: Value = serde_json::from_str(bytes)
        .map_err(|error| desync(id, "invalid JSON").caused_by(error))?;
    let object = declaration.as_object();
    if object.is_none()
        || declaration.get("schema").and_then(Value::as_str) != Some(SCHEMA_ID)
        || declaration.get("intent").and_then(Value::as_str) != Some(id)
        || !valid_intent_shape(&declaration)
    {
        return Err(desync(id, "identity or declaration shape is invalid"));
    }
    for field in ["exousia", "mutation_allowed", "dry-run", "dry_run"] {
        if declaration
            .get(field)
            .is_some_and(|value| !(value.is_boolean() || field == "mutation_allowed" && value.is_null()))
        {
            return Err(desync(id, "intent boolean declaration has invalid shape"));
        }
    }
    if let Some(payload) = declaration.get("payload") {
        if !payload.is_object() {
            return Err(desync(id, "payload declaration must be an object"));
        }
    }
    let payload = declaration.get("payload");
    let required_payload = payload
        .and_then(|payload| payload.get("required"))
        .and_then(Value::as_array)
        .map(|fields| {
            fields
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    Ok(IntentSeat {
        bytes: bytes.to_owned(),
        exousia: declaration.get("exousia").and_then(Value::as_bool),
        mutation_allowed: declaration.get("mutation_allowed").and_then(Value::as_bool),
        dry_run: ["dry-run", "dry_run"]
            .iter()
            .any(|field| declaration.get(*field).and_then(Value::as_bool) == Some(true)),
        required_payload,
        declaration,
    })
}

fn build_registry() -> Result<Registry, CaduceusError> {
    let mut seats = BTreeMap::new();
    for &(id, bytes) in EMBEDDED_SEATS {
        if seats.contains_key(id) {
            return Err(desync(id, "duplicate embedded seat identity"));
        }
        seats.insert(id, parse_embedded_seat(id, bytes)?);
    }
    if !seats.contains_key(SCHEMA_ID) {
        return Err(desync(SCHEMA_ID, "required staff kernel seat is not embedded"));
    }

    let mut intents = BTreeMap::new();
    for &(id, bytes) in EMBEDDED_INTENTS {
        if intents.contains_key(id) {
            return Err(desync(id, "duplicate embedded intent identity"));
        }
        intents.insert(id.to_owned(), parse_embedded_intent(id, bytes)?);
    }

    let loaded: Vec<Value> = seats
        .iter()
        .map(|(id, seat)| {
            json!({"id": id, "schema_version": seat.declaration.get("schema_version")})
        })
        .collect();
    let census = json!({
        "folder": "embedded",
        "loaded": loaded,
        "absent": [],
        "arpeggio_drift": arpeggio_drift(seats.get("caduceus.chord.v1")),
        "intents": {
            "loaded_count": intents.len(),
            "loaded": intents.keys().collect::<Vec<_>>(),
            "invalid": [],
        },
    });
    Ok(Registry {
        seats,
        intents,
        census,
    })
}

fn registry() -> Result<&'static Registry, CaduceusError> {
    static REGISTRY: OnceLock<Result<Registry, CaduceusError>> = OnceLock::new();
    REGISTRY.get_or_init(build_registry).as_ref().map_err(Clone::clone)
}

pub(crate) fn initialize() -> Result<&'static Value, CaduceusError> {
    registry().map(|registry| &registry.census)
}

/// A valid intent seat and its exousia, from the embedded registry.
pub(crate) fn intent_exousia(intent: &str) -> Option<bool> {
    registry().ok()?.intents.get(intent_key(intent))?.exousia
}

pub(crate) fn intent_mutation_allowed(intent: &str) -> Option<bool> {
    registry().ok()?.intents.get(intent_key(intent))?.mutation_allowed
}

pub(crate) fn intent_supports_dry_run(intent: &str) -> bool {
    registry()
        .ok()
        .and_then(|registry| registry.intents.get(intent_key(intent)))
        .is_some_and(|seat| seat.dry_run)
}

/// Required payload fields from a readable, valid intent seat, if declared.
pub(crate) fn intent_required_payload(intent: &str) -> Option<Vec<String>> {
    registry()
        .ok()?
        .intents
        .get(intent_key(intent))?
        .required_payload
        .clone()
}

/// CLI help re-reads the retained bytes; the registry need not keep a second
/// tree of documentation fields for every intent during normal operation.
pub(crate) fn intent_help(intent: &str) -> Option<Value> {
    serde_json::from_str(intent_bytes(intent).ok()??).ok()
}

/// Return the first invalid or missing declared payload field for an intent.
pub(crate) fn intent_payload_violation(
    intent: &str,
    payload: &Value,
) -> Result<Option<String>, CaduceusError> {
    let registry = registry()?;
    let seat = registry.intents.get(intent_key(intent)).ok_or_else(|| {
        CaduceusError::bad_request("caduceus-intent-unknown")
            .with_wire_message(format!("caduceus-intent-unknown: {}", intent_key(intent)))
    })?;
    let Some(declaration) = seat.declaration.get("payload") else {
        return Ok(None);
    };
    let declared_types = type_names(declaration);
    let Some(object) = payload.as_object() else {
        // Envelope payload null selects the empty-object primitive default.
        if payload.is_null() {
            if declared_types
                .as_ref()
                .is_some_and(|types| !types.contains(&"object"))
            {
                return Ok(Some("payload".to_owned()));
            }
            let empty = Map::new();
            let fields = node_fields(declaration);
            return Ok(first_field_violation(
                &seat.declaration,
                &empty,
                &fields,
                &required_names(declaration),
            ));
        }
        if declared_types
            .as_ref()
            .is_some_and(|types| !types.iter().any(|name| type_matches(name, payload)))
        {
            return Ok(Some("payload".to_owned()));
        }
        if node_fields(declaration).is_empty() && required_names(declaration).is_empty() {
            return Ok(None);
        }
        return Ok(Some("payload".to_owned()));
    };
    if declared_types
        .as_ref()
        .is_some_and(|types| !types.contains(&"object"))
    {
        return Ok(Some("payload".to_owned()));
    }
    let fields = node_fields(declaration);
    Ok(first_field_violation(
        &seat.declaration,
        object,
        &fields,
        &required_names(declaration),
    ))
}

fn seats() -> Result<&'static BTreeMap<&'static str, Seat>, CaduceusError> {
    registry().map(|registry| &registry.seats)
}

pub(crate) fn read_receipt(id: &str) -> Option<&'static [u8]> {
    seats().ok()?.get(id).map(|seat| seat.receipt.as_slice())
}

pub(crate) fn schema_bytes(id: &str) -> Result<Option<&'static str>, CaduceusError> {
    Ok(seats()?.get(id).map(|seat| seat.bytes.as_str()))
}

pub(crate) fn intent_bytes(intent: &str) -> Result<Option<&'static str>, CaduceusError> {
    Ok(registry()?
        .intents
        .get(intent_key(intent))
        .map(|seat| seat.bytes.as_str()))
}

/// Borrow the declaration already loaded by the startup registry.
pub(crate) fn declaration(id: &str) -> Option<&'static Value> {
    seats().ok()?.get(id).map(|seat| &seat.declaration)
}

// The embedded registry verifies these wire identities against the declared IDs.
pub(crate) fn row_schema() -> &'static str {
    "caduceus.ruyi.v1"
}

pub(crate) fn beam_schema() -> &'static str {
    "caduceus.beam.v1"
}

/// Validate declared required and known fields; preserve every unknown field.
pub(crate) fn accepts(id: &str, value: &Value) -> bool {
    if value.get("schema").and_then(Value::as_str) != Some(id) {
        return false;
    }
    let Ok(seats) = seats() else {
        return false;
    };
    let Some(seat) = seats.get(id) else {
        return false;
    };
    validate_declaration_value(&seat.declaration, value)
}

/// A shared staff receipt identifies its crossing by the stamped stop.
pub(crate) fn bound(value: &Value, stop_path: &str) -> bool {
    let (noun, verb) = stop_path.rsplit_once('/').unwrap_or((stop_path, ""));
    accepts("caduceus.staff.receipt.v1", value)
        && value.pointer("/stop/noun").and_then(Value::as_str) == Some(noun)
        && value.pointer("/stop/verb").and_then(Value::as_str) == Some(verb)
}

/// Bind a peer's HTTP reply to the path sent, not its query or a name from the reply.
pub(crate) fn bound_http_reply(value: &Value, request_target: &str) -> bool {
    let path = request_target
        .split_once('?')
        .map_or(request_target, |(path, _)| path);
    path.strip_prefix("/api/v1/")
        .is_some_and(|stop| !stop.is_empty() && bound(value, stop))
}

// Close 402 binds an arpeggio aggregate to the routine crossed.
pub(crate) fn aggregate_bound(value: &Value, routine: &str) -> bool {
    accepts("caduceus.chord.receipt.v1", value)
        && value.get("routine_id").and_then(Value::as_str) == Some(routine)
}

pub(crate) fn accepts_form(id: &str, form: &str, value: &Value) -> bool {
    if value.get("schema").and_then(Value::as_str) != Some(id) {
        return false;
    }
    let Ok(seats) = seats() else {
        return false;
    };
    let Some(seat) = seats.get(id) else {
        return false;
    };
    let Some(form) = seat
        .declaration
        .get("forms")
        .and_then(Value::as_object)
        .and_then(|forms| forms.get(form))
    else {
        return false;
    };
    form.get("required").is_some_and(|required| required.as_array().is_some())
        && validate_form_value(&seat.declaration, form, value)
}

pub(crate) fn try_list_json() -> Result<Value, CaduceusError> {
    let registry = registry()?;
    let intents: Vec<_> = super::selected::SELECTED_INTENT_SEATS.iter().copied()
        .filter(|id| registry.intents.contains_key(intent_key(id))).collect();
    Ok(json!({"ok": true, "schemas": registry.seats.keys().collect::<Vec<_>>(), "intents": intents}))
}

pub(crate) fn list_json() -> Value {
    try_list_json().unwrap_or_else(|error| registry_refusal(&error))
}

pub(crate) fn read_json(id: &str) -> Value {
    let registry = match registry() {
        Ok(registry) => registry,
        Err(error) => return registry_refusal(&error),
    };
    if let Some(seat) = registry.seats.get(id) {
        return json!({"ok": true, "id": id, "seat": seat.declaration});
    }
    if let Some(seat) = registry.intents.get(intent_key(id)) {
        return json!({"ok": true, "id": id, "seat": seat.declaration});
    }
    json!({"ok": false, "firstMissingSignal": "caduceus-schema-absent", "outcome": "not-found"})
}

/// Parse a canonical dry-run request with one compatibility spelling. A bad
/// value or disagreement must never turn a requested preview into a live act.
pub(crate) fn compatible_dry_run(payload: &Value, legacy: &str) -> Result<bool, &'static str> {
    let read = |key: &str| payload.get(key).map(|value| value.as_bool().ok_or("caduceus-dry-run-invalid")).transpose();
    match (read("dry-run")?, read(legacy)?) {
        (Some(canonical), Some(old)) if canonical != old => Err("caduceus-dry-run-conflict"),
        (canonical, old) => Ok(canonical.or(old).unwrap_or(false)),
    }
}

fn registry_refusal(error: &CaduceusError) -> Value {
    json!({"ok": false, "firstMissingSignal": error.signal(), "outcome": "unavailable"})
}
