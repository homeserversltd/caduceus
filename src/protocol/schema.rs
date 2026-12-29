//! Shared schema seats, validation and transport-independent projections.
use super::{ARPEGGIO_PARTS, SCHEMA_ID};
use super::error::CaduceusError;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/public_schema_seats.rs"));

const SHARED_SEATS: [&str; 5] = [
    SCHEMA_ID,
    "caduceus.staff.receipt.v1",
    "caduceus.chord.v1",
    "caduceus.chord.receipt.v1",
    "hestia.portal.v1",
];

struct Seat {
    bytes: String,
    declaration: Value,
    receipt: Vec<u8>,
}

struct IntentSeat {
    bytes: String,
    exousia: Option<bool>,
    mutation_allowed: Option<bool>,
    dry_run: bool,
    required_payload: Option<Vec<String>>,
    payload_fields: Vec<String>,
}

struct Registry {
    seats: BTreeMap<&'static str, Seat>,
    intents: BTreeMap<String, IntentSeat>,
    census: Value,
}

fn read_intent_seat(path: &FsPath, intent: &str) -> Option<(String, Value)> {
    let bytes = fs::read_to_string(path).ok()?;
    let declaration: Value = serde_json::from_str(&bytes).ok()?;
    let object = declaration.as_object()?;
    let valid = object.get("schema").and_then(Value::as_str) == Some(SCHEMA_ID)
        && object.get("intent").and_then(Value::as_str) == Some(intent);
    valid.then_some((bytes, declaration))
}

fn load_intent_seats(folder: &FsPath) -> (BTreeMap<String, (String, Value)>, Vec<String>) {
    let root = folder.join("intents");
    let mut seats = BTreeMap::new();
    let mut invalid = Vec::new();
    if !fs::symlink_metadata(&root).is_ok_and(|metadata| metadata.is_dir()) {
        return (seats, invalid);
    }
    let mut pending = vec![root.clone()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            // Walk regular files and real subdirectories without following links.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            if !kind.is_file() || path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            // The document names the stop (e.g. unit/start); the door adds intents/.
            let Ok(relative) = path.strip_prefix(&root) else {
                continue; // A seat outside this registry's root is never admitted.
            };
            let relative = relative.with_extension("");
            let id = format!("intents/{}", relative.display());
            let Some(bytes) = relative
                .to_str()
                .and_then(|intent| read_intent_seat(&path, intent))
            else {
                invalid.push(id);
                continue;
            };
            seats.insert(id, bytes);
        }
    }
    invalid.sort_unstable();
    (seats, invalid)
}

fn arpeggio_drift(chord: Option<&Seat>) -> Value {
    let Some(chord) = chord else {
        return json!({"walker_only": [], "seat_only": []});
    };
    let names: Vec<&str> = ["required", "optional"].iter()
        .filter_map(|key| chord.declaration.get(*key).and_then(Value::as_array))
        .flatten().filter_map(Value::as_str).collect();
    let walker_only: Vec<&str> = ARPEGGIO_PARTS.iter().copied()
        .filter(|name| !names.contains(name)).collect();
    let seat_only: Vec<&str> = names.into_iter()
        .filter(|name| !ARPEGGIO_PARTS.contains(name)).collect();
    json!({"walker_only": walker_only, "seat_only": seat_only})
}

fn seat(id: &str, bytes: String, declaration: Value) -> Result<Seat, CaduceusError> {
    let receipt = json!({
        "schema": "caduceus.staff.receipt.v1", "ok": true, "id": id,
        "seat": declaration,
        "stop": {"noun": "appliance/caduceus-schema-registry", "verb": "read-one-schema-seat-by-its-id"},
        "observed": null, "could_change_to": null, "attempt": null,
        "final_receipt": {"ok": true, "firstMissingSignal": null}
    });
    let receipt = serde_json::to_vec(&receipt)
        .map_err(|error| CaduceusError::internal("caduceus-schema-receipt-serialization-failed").caused_by(error))?;
    Ok(Seat { bytes, declaration, receipt })
}

fn registry() -> Result<&'static Registry, CaduceusError> {
    static REGISTRY: OnceLock<Result<Registry, CaduceusError>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut seats = BTreeMap::new();
        for &(id, bytes) in EMBEDDED_SEATS {
            let declaration: Value = serde_json::from_str(bytes)
                .map_err(|error| CaduceusError::internal("caduceus-schema-desync").caused_by(error))?;
            if declaration["schema"].as_str() != Some(id)
                || !declaration.get("required").is_none_or(|required| {
                    required.as_array()
                        .is_some_and(|fields| fields.iter().all(|field| field.as_str().is_some()))
                })
            {
                return Err(CaduceusError::internal("caduceus-schema-desync")
                    .with_wire_message(format!("caduceus-schema-desync: embedded seat {id}")));
            }
            seats.insert(id, seat(id, bytes.to_owned(), declaration)?);
        }
        let folder = std::env::var_os("CADUCEUS_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"))
            .join("opt/caduceus/source/schema");
        let mut loaded = Vec::new();
        let mut absent = Vec::new();
        for id in SHARED_SEATS {
            let parsed = std::fs::read_to_string(folder.join(format!("{id}.json")))
                .ok().and_then(|bytes| {
                    let declaration: Value = serde_json::from_str(&bytes).ok()?;
                    declaration.is_object().then_some((bytes, declaration))
                });
            let Some((bytes, declaration)) = parsed else {
                absent.push(id);
                continue;
            };
            let found = declaration.get("schema").and_then(Value::as_str);
            if found != Some(id) {
                return Err(CaduceusError::unavailable("caduceus-seat-foreign")
                    .with_wire_message(format!("caduceus-seat-foreign: {id} found {}", found.unwrap_or("<missing-or-non-string>"))));
            }
            if id == SCHEMA_ID
                && !declaration["kernel"]["required"].as_array()
                    .is_some_and(|fields| fields.iter().all(|field| field.as_str().is_some()))
            {
                absent.push(id);
                continue;
            }
            loaded.push(json!({"id": id, "schema_version": declaration.get("schema_version")}));
            seats.insert(id, seat(id, bytes, declaration)?);
        }
        let arpeggio_drift = arpeggio_drift(seats.get("caduceus.chord.v1"));
        let (intents, invalid_intents) = load_intent_seats(&folder);
        let intents: BTreeMap<_, _> = intents.into_iter().map(|(id, (bytes, declaration))| {
            let exousia = declaration.get("exousia").and_then(Value::as_bool);
            let mutation_allowed = declaration.get("mutation_allowed").and_then(Value::as_bool);
            let dry_run = ["dry-run", "dry_run"].iter().any(|field| {
                declaration.get(*field).and_then(Value::as_bool) == Some(true)
            });
            let required_payload = declaration.pointer("/payload/required").and_then(Value::as_array)
                .and_then(|fields| fields.iter().map(|field| field.as_str().map(str::to_owned)).collect());
            let payload_fields = declaration.pointer("/payload/fields").and_then(Value::as_object)
                .map(|fields| fields.keys().cloned().collect()).unwrap_or_default();
            (id, IntentSeat { bytes, exousia, mutation_allowed, dry_run, required_payload, payload_fields })
        }).collect();
        let census = json!({
            "folder": folder.to_string_lossy(),
            "loaded": loaded,
            "absent": absent,
            "arpeggio_drift": arpeggio_drift,
            "intents": {
                "loaded_count": intents.len(),
                "loaded": intents.keys().collect::<Vec<_>>(),
                "invalid": invalid_intents,
            },
        });
        Ok(Registry {
            seats,
            intents,
            census,
        })
    }).as_ref().map_err(Clone::clone)
}

pub(crate) fn initialize() -> Result<&'static Value, CaduceusError> {
    registry().map(|registry| &registry.census)
}

/// A valid intent seat and its exousia, from the serve's registry.
pub(crate) fn intent_exousia(intent: &str) -> Option<bool> {
    registry().ok()?.intents.get(&format!("intents/{intent}"))?.exousia
}

pub(crate) fn intent_mutation_allowed(intent: &str) -> Option<bool> {
    registry().ok()?.intents.get(&format!("intents/{intent}"))?.mutation_allowed
}

pub(crate) fn intent_supports_dry_run(intent: &str) -> bool {
    registry().ok().and_then(|registry| registry.intents.get(&format!("intents/{intent}")))
        .is_some_and(|seat| seat.dry_run)
}

/// Required payload fields from a readable, valid intent seat, if declared.
pub(crate) fn intent_required_payload(intent: &str) -> Option<Vec<String>> {
    registry().ok()?.intents.get(&format!("intents/{intent}"))?.required_payload.clone()
}

/// Payload field names from the same loaded intent seat used by the HTTP registry.
pub(crate) fn intent_payload_fields(intent: &str) -> Option<Vec<String>> {
    Some(registry().ok()?.intents.get(&format!("intents/{intent}"))?.payload_fields.clone())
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
    let id = format!("intents/{intent}");
    Ok(registry()?.intents.get(&id).map(|seat| seat.bytes.as_str()))
}

/// Borrow the declaration already loaded by the startup registry.
pub(crate) fn declaration(id: &str) -> Option<&'static Value> {
    seats().ok()?.get(id).map(|seat| &seat.declaration)
}

/// Only a missing shared seat selects the schema-id primitive at the gate.
pub(crate) fn shared_seat_absent(id: &str) -> bool {
    SHARED_SEATS.contains(&id) && seats().is_ok_and(|seats| !seats.contains_key(id))
}

// The embedded registry verifies these wire identities against the declared IDs.
pub(crate) fn row_schema() -> &'static str {
    "caduceus.ruyi.v1"
}

pub(crate) fn beam_schema() -> &'static str {
    "caduceus.beam.v1"
}

/// The declaration is the authority; typed projections are only readers.
/// Optional and unknown fields never participate in this kernel gate.
pub(crate) fn accepts(id: &str, value: &Value) -> bool {
    let matches = value.get("schema").and_then(Value::as_str) == Some(id);
    let Ok(seats) = seats() else { return false; };
    let Some(seat) = seats.get(id) else {
        return matches && SHARED_SEATS.contains(&id);
    };
    matches && seat.declaration["required"].as_array().is_none_or(|fields| {
        fields.iter().all(|field| field.as_str().is_none_or(|name| value.get(name).is_some()))
    })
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
    let path = request_target.split_once('?').map_or(request_target, |(path, _)| path);
    path.strip_prefix("/api/v1/")
        .is_some_and(|stop| !stop.is_empty() && bound(value, stop))
}

// Close 402 binds an arpeggio aggregate to the routine crossed.
pub(crate) fn aggregate_bound(value: &Value, routine: &str) -> bool {
    accepts("caduceus.chord.receipt.v1", value)
        && value.get("routine_id").and_then(Value::as_str) == Some(routine)
}

pub(crate) fn accepts_form(id: &str, form: &str, value: &Value) -> bool {
    if !accepts(id, value) {
        return false;
    }
    let Ok(seats) = seats() else { return false; };
    if SHARED_SEATS.contains(&id) && !seats.contains_key(id) {
        return true;
    }
    seats.get(id)
            .and_then(|seat| seat.declaration["forms"][form]["required"].as_array())
            .is_some_and(|fields| {
                fields
                    .iter()
                    .all(|field| field.as_str().is_some_and(|name| value.get(name).is_some()))
            })
}

pub(crate) fn try_list_json() -> Result<Value, CaduceusError> {
    let seats = seats()?;
    Ok(json!({"ok": true, "schemas": seats.keys().collect::<Vec<_>>()}))
}

pub(crate) fn list_json() -> Value {
    try_list_json().unwrap_or_else(|error| registry_refusal(&error))
}

pub(crate) fn read_json(id: &str) -> Value {
    let seats = match seats() { Ok(seats) => seats, Err(error) => return registry_refusal(&error) };
    match seats.get(id) {
        Some(seat) => json!({"ok": true, "id": id, "seat": seat.declaration}),
        None => json!({"ok": false, "firstMissingSignal": "caduceus-schema-absent", "outcome": "not-found"}),
    }
}

fn registry_refusal(error: &CaduceusError) -> Value {
    json!({"ok": false, "firstMissingSignal": error.signal(), "outcome": "unavailable"})
}
