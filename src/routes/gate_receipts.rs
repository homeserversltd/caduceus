use crate::protocol::receipt_fields::ReceiptFields;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::CaduceusError;
use crate::shared::hyalos;

fn gate_error(message: impl Into<String>) -> CaduceusError {
    let message = message.into();
    let signal = message.split_once(": ").map_or(message.as_str(), |(signal, _)| signal);
    let status = if signal.ends_with("-invalid")
        || signal.ends_with("-outside-root")
        || signal.ends_with("-unmapped")
        || signal == "operation-invalid"
    {
        axum::http::StatusCode::BAD_REQUEST
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    CaduceusError::refusal(status, signal.to_owned()).with_wire_message(message)
}

pub fn status_json() -> Result<Value, CaduceusError> {
    let declaration = crate::shared::crossings::declaration().map_err(gate_error)?;
    let observed_profile = crate::shared::crossings::observed_profile().map_err(gate_error)?;
    let band_count = declaration
        .get("bands")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let cli_probe = crate::gate::snake::probe_cli();
    let ok = cli_probe.get("ok").and_then(Value::as_bool) == Some(true);
    Ok(json!({
        "schema": "caduceus.staff.status.v1",
        "ok": ok,
        "profile": observed_profile,
        "declaration": declaration.get("profile").cloned().unwrap_or(Value::Null),
        "bandCount": band_count,
        "cliProbe": cli_probe,
        "firstMissingSignal": if ok { "none" } else { "caduceus-crossings-probe-failed" }
    }))
}

pub fn status() -> i32 {
    match status_json() {
        Ok(value) => {
            println!("schema=caduceus.staff.status.v1");
            println!("profile={}", value["profile"].as_str().unwrap_or(""));
            println!(
                "declaration={}",
                value["declaration"].as_str().unwrap_or("")
            );
            println!("band_count={}", value["bandCount"]);
            println!("cli_probe={}", value["cliProbe"]);
            println!(
                "first_missing_signal={}",
                value.receipt_signal()
                    .unwrap_or(if value["ok"] == true { "none" } else { "caduceus-crossings-probe-failed" })
            );
            if value["ok"] == true {
                0
            } else {
                1
            }
        }
        Err(err) => {
            eprintln!("caduceus-staff-status-failed: {err}");
            1
        }
    }
}

pub fn named_actuator_json(actuator_id: &str, metadata: Value) -> Result<Value, CaduceusError> {
    match actuator_id {
        "backblaze-status" => staff_actuator_receipt("backblaze-status", "storage/backup/backblaze/status", metadata),
        "backblaze-snapshots" => staff_actuator_receipt("backblaze-snapshots", "storage/backup/backblaze/snapshots", metadata),
        _ => Err(gate_error("caduceus-staff-actuator-unmapped".to_string())),
    }
}

fn selected_fields(metadata: &Value, names: &[&str]) -> Value {
    let mut fields = serde_json::Map::new();
    for name in names {
        if let Some(value) = metadata.get(*name) {
            fields.insert((*name).to_string(), value.clone());
        }
    }
    Value::Object(fields)
}

pub fn wake_stop_json(metadata: Value) -> Result<Value, CaduceusError> {
    let (stop, names): (&str, &[&str]) = match metadata.get("action").and_then(Value::as_str) {
        Some("send") => ("network/wake-on-lan/send-a-wake-on-lan-magic-packet-to-one-lan-device-by-its-mac-and-broadcast", &["mac", "broadcast"]),
        Some("probe") => ("network/wake-on-lan/ask-one-lan-device-by-its-ip-whether-it-answers-by-ping", &["ip"]),
        _ => return Err(gate_error("caduceus-network-wake-action-invalid")),
    };
    stop_receipt(stop, selected_fields(&metadata, names))
}

pub fn stop_receipt(stop: &str, fields: Value) -> Result<Value, CaduceusError> {
    let walked = crate::gate::snake::crossing_path_with_timeout(stop, &fields, Duration::from_secs(30))?;
    let mut receipt = walked.get("receiptPayload").cloned().filter(Value::is_object)
        .ok_or_else(|| gate_error("caduceus-staff-invalid-receipt".to_string()))?;
    if walked.get("ok").and_then(Value::as_bool) != Some(true)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false)
        && !receipt.receipt_door_blocked()
    {
        let signal = receipt.receipt_signal()
            .filter(|signal| !signal.is_empty() && *signal != "none")
            .unwrap_or("caduceus-agathodaimon-refused").to_string();
        if let Some(object) = receipt.as_object_mut() {
            crate::protocol::receipt_fields::record_door_refusal(object, &signal);
        }
    }
    Ok(receipt)
}

pub fn disk_wipe_payload(metadata: &Value, require_action: bool) -> Result<Value, CaduceusError> {
    match metadata.get("action") {
        Some(value) if value.as_str() != Some("wipe") => return Err(gate_error("agathodaimon-disk-action-invalid")),
        None if require_action => return Err(gate_error("agathodaimon-disk-action-invalid")),
        _ => {}
    }
    let mut planned = false;
    let mut present = false;
    for key in ["dryRun", "planned", "dry-run"] {
        if let Some(value) = metadata.get(key) {
            present = true;
            planned |= value.as_bool().ok_or_else(|| gate_error("agathodaimon-disk-planned-invalid".to_string()))?;
        }
    }
    let mut payload = selected_fields(metadata, &["device"]);
    if present {
        payload["dry-run"] = json!(planned);
    }
    Ok(payload)
}

fn staff_actuator_receipt(actuator_id: &str, band: &str, metadata: Value) -> Result<Value, CaduceusError> {
    let mut bind_forgejo = false;
    let mut crossed_stop = band.to_owned();
    let walked = if actuator_id == "disk-doors" {
        let fields = disk_wipe_payload(&metadata, true)?;
        crate::gate::snake::crossing_path_with_timeout(band, &fields, Duration::from_secs(30))?
    } else if actuator_id == "backblaze-bucket-items" {
        let fields = selected_fields(&metadata, &["bucket", "path", "expected"]);
        crate::gate::snake::crossing_path_with_timeout(band, &fields, Duration::from_secs(60))?
    } else if actuator_id == "backblaze-forgejo-b2-push" {
        let act = match metadata.get("plan") {
            None | Some(Value::Bool(false)) => "run",
            Some(Value::Bool(true)) => "plan",
            Some(_) => return Ok(json!({
                "schema": "caduceus.staff.receipt.v1", "ok": false,
                "stop": {"noun": "storage/backup/forgejo", "verb": "backup-b2"},
                "step": "shape", "reason": "plan-invalid", "first_missing_signal": "plan-invalid",
                "observed": null, "could_change_to": {"plan": "absent, true or false"},
                "attempt": {"attempted": false},
                "final_receipt": {"ok": false, "first_missing_signal": "plan-invalid"}
            })),
        };
        let stop = format!("storage/backup/forgejo/backup-b2/{act}");
        crossed_stop = stop.clone();
        bind_forgejo = true;
        let fields = selected_fields(&metadata, &["bucket"]);
        crate::gate::snake::crossing_path_with_timeout(&stop, &fields, Duration::from_secs(30))?
    } else if actuator_id.starts_with("backblaze-bucket-")
        || matches!(actuator_id, "backblaze-status" | "backblaze-snapshots")
    {
        let timeout = match actuator_id {
            "backblaze-status" | "backblaze-snapshots" => 600,
            "backblaze-bucket-add" | "backblaze-bucket-credentials" | "backblaze-bucket-verify" => 300,
            "backblaze-bucket-remove" | "backblaze-bucket-items" | "backblaze-bucket-save" | "backblaze-bucket-run" => 60,
            _ => return Err(gate_error("caduceus-staff-actuator-unmapped")),
        };
        let input = json!({"actuator": actuator_id, "metadata": metadata});
        let envelope = json!({
            "schema": crate::protocol::SCHEMA_ID,
            "intent_id": format!("caduceus-{band}"),
            "transition": band,
            "origin_of_intent": "near",
            "payload": input,
            "actuator": actuator_id,
            "metadata": input["metadata"].clone(),
        });
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| gate_error("caduceus-runtime-unavailable".to_string()))?;
        runtime.block_on(crate::gate::snake::execute_ordered_serve_with_timeout(
            &[json!({"snake": band})], &envelope, Some(Duration::from_secs(timeout)),
        ))?
    } else {
        let input = json!({"actuator": actuator_id, "metadata": metadata});
        let envelope = json!({
            "schema": crate::protocol::SCHEMA_ID,
            "intent_id": format!("caduceus-{band}"),
            "transition": band,
            "origin_of_intent": "near",
            "payload": input.clone(),
            "actuator": actuator_id,
            "metadata": input["metadata"].clone(),
        });
        crate::gate::snake::run(band, &envelope)?
    };
    let mut receipt = walked
        .get("receiptPayload")
        .cloned()
        .filter(Value::is_object)
        .ok_or_else(|| gate_error("caduceus-staff-invalid-receipt".to_string()))?;
    if bind_forgejo {
        if !crate::protocol::schema::bound(&receipt, &crossed_stop) {
            if let Some(object) = receipt.as_object_mut() {
                crate::protocol::receipt_fields::record_door_refusal(object, "caduceus-schema-desync");
            }
            return Ok(receipt);
        }
    }
    if actuator_id == "disk-doors"
        && !crate::protocol::schema::bound(&receipt, &crossed_stop)
    {
        if let Some(object) = receipt.as_object_mut() {
            crate::protocol::receipt_fields::record_door_refusal(object, "caduceus-staff-invalid-receipt");
        }
        return Ok(receipt);
    }
    if actuator_id == "backblaze-bucket-items" {
        match band {
            "storage/backup/backblaze/bucket-items/add" | "storage/backup/backblaze/bucket-items/remove" => {},
            _ => return Err(gate_error("operation-invalid")),
        };
        if !crate::protocol::schema::bound(&receipt, &crossed_stop) {
            if let Some(object) = receipt.as_object_mut() {
                crate::protocol::receipt_fields::record_door_refusal(object, "caduceus-schema-desync");
            }
            return Ok(receipt);
        }
    }
    Ok(receipt)
}

pub fn ingress_root() -> PathBuf {
    std::env::var_os("CADUCEUS_FILE_INGRESS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/nas"))
}

pub fn file_ingress_target(path: &str) -> Result<PathBuf, CaduceusError> {
    let root = ingress_root();
    let relative = if path == "/mnt/nas" || path == root.to_string_lossy() {
        Path::new("")
    } else if let Some(value) = path.strip_prefix("/mnt/nas/") {
        Path::new(value)
    } else if let Ok(value) = Path::new(path).strip_prefix(&root) {
        value
    } else {
        return Err(gate_error("caduceus-file-ingress-destination-outside-root".to_string()));
    };
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(gate_error("caduceus-file-ingress-destination-invalid".to_string()));
    }
    Ok(root.join(relative))
}

fn native_staff_band_receipt(band: &str, signal: &str) -> Value {
    let (noun, verb) = band.rsplit_once('/').unwrap_or((band, ""));
    json!({
        "schema": "caduceus.staff.receipt.v1",
        "ok": false,
        "stop": {"noun": noun, "verb": verb},
        "observed": {"bandPath": band},
        "could_change_to": null,
        "attempt": null,
        "final_receipt": {"ok": false, "first_missing_signal": signal, "stamps": []},
        "mutation_performed": false,
        "first_missing_signal": signal,
        "bandPath": band,
    })
}

fn staff_band_receipt(band: &str, metadata: Value) -> Value {
    let envelope = json!({
        "schema": crate::protocol::SCHEMA_ID,
        "intent_id": format!("caduceus-{band}"),
        "transition": band,
        "origin_of_intent": "near",
        "metadata": metadata,
    });
    let walked = match crate::gate::snake::run(band, &envelope) {
        Ok(walked) => walked,
        Err(signal) => return native_staff_band_receipt(band, signal.wire_message()),
    };
    let Some(mut receipt) = walked.get("receiptPayload").cloned() else {
        return native_staff_band_receipt(band, "caduceus-snake-staff-receipt-missing");
    };
    let signal = if !crate::protocol::schema::bound(&receipt, band) {
        Some("caduceus-schema-desync")
    } else if walked.get("ok").and_then(Value::as_bool) != Some(true)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false)
    {
        Some("caduceus-agathodaimon-refused")
    } else {
        None
    };
    if let (Some(signal), Some(object)) = (signal, receipt.as_object_mut()) {
        crate::protocol::receipt_fields::record_door_refusal(object, &signal);
    }
    receipt
}

fn file_ingress_reflection(target: &Path, bytes: impl TryInto<u64>) -> Result<Value, CaduceusError> {
    let filename = target
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| gate_error("caduceus-file-ingress-filename-invalid".to_string()))?;
    let destination = target
        .parent()
        .and_then(Path::to_str)
        .ok_or_else(|| gate_error("caduceus-file-ingress-destination-invalid".to_string()))?;
    let bytes = bytes
        .try_into()
        .map_err(|_| gate_error("caduceus-file-ingress-byte-count-invalid".to_string()))?;
    hyalos::reflect_json(json!({
        "organ": "file-ingress",
        "kind": "upload",
        "level": "info",
        "ok": true,
        "message": "uploaded file",
        "attributes_redacted": {
            "verb": "upload",
            "target": filename,
            "filename": filename,
            "destination": destination,
            "bytes": bytes
        }
    }))
}

fn ingress_no_stop(band: &str, target: Option<&Path>, signal: &str, pre_spawn: bool) -> Value {
    let (noun, verb) = band.rsplit_once('/').unwrap_or((band, ""));
    let mut receipt = json!({
        "schema": "caduceus.staff.receipt.v1", "ok": false,
        "stop": {"noun": noun, "verb": verb}, "observed": {"bandPath": band},
        "could_change_to": target.map(|path| json!({"path": path})),
        "attempt": {"attempted": if pre_spawn { json!(false) } else { Value::Null }, "step": band, "outcome": signal},
        "final_receipt": {"ok": false, "first_missing_signal": signal, "stamps": []},
        "first_missing_signal": signal, "execution": "door-refused",
    });
    if pre_spawn { receipt["mutation_performed"] = json!(false); }
    if signal == "caduceus-file-ingress-spool-cleanup-failed" { receipt["door_signal"] = json!(signal); }
    receipt
}

// Adapt only the native no-crossing answer, never a receipt printed by a stop.
fn staff_wrapper_receipt(band: &str, metadata: Value, target: Option<&Path>) -> Value {
    let mut receipt = staff_band_receipt(band, metadata);
    let signal = receipt.receipt_signal().unwrap_or("");
    let before_spawn = matches!(signal,
        "caduceus-snake-band-path-invalid" | "caduceus-agathodaimon-cli-missing" |
        "caduceus-agathodaimon-cli-unavailable" | "caduceus-snake-band-not-profile-lit" |
        "caduceus-staff-socket-create-failed" | "caduceus-staff-socket-request-invalid" |
        "caduceus-staff-socket-request-too-large" | "caduceus-snake-envelope-invalid" |
        "protocol-envelope-not-object" | "protocol-schema-mismatch" |
        "caduceus-agathodaimon-index-missing" | "caduceus-agathodaimon-index-invalid" |
        "caduceus-agathodaimon-index-children-invalid" | "caduceus-agathodaimon-index-children-missing" |
        "caduceus-index-child-invalid") || signal.starts_with("caduceus-index-child-missing:")
        || signal.starts_with("caduceus-index-child-invalid:")
        || signal.starts_with("protocol-kernel-definition-missing:")
        || signal.starts_with("protocol-kernel-field-missing:");
    if before_spawn && receipt.get("bandPath").and_then(Value::as_str) == Some(band)
        && receipt.pointer("/observed/bandPath").and_then(Value::as_str) == Some(band)
        && receipt.get("attempt") == Some(&Value::Null)
    {
        let signal = signal.to_owned();
        let Some(object) = receipt.as_object_mut() else {
            return receipt;
        };
        object.insert("attempt".into(), json!({"attempted": false, "step": band, "outcome": signal}));
        if let Some(target) = target { object.insert("could_change_to".into(), json!({"path": target})); }
    }
    receipt
}

fn upload_clobber_enabled() -> bool {
    crate::shared::config::get_json("tabs.upload.data.clobber")
        .ok()
        .and_then(|value| value.get("value").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn decorate_ingress(mut receipt: Value, target: &Path, bytes: u64) -> Value {
    if !receipt.is_object() { return receipt; }
    // staff_wrapper_receipt returns the stop's stdout receipt itself.
    let actual_target = receipt.get("target").and_then(Value::as_str)
        .map(PathBuf::from).unwrap_or_else(|| target.to_path_buf());
    let filename = receipt.get("filename").and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| actual_target.file_name().map(|name| name.to_string_lossy().into_owned()));
    let requested_filename = receipt.get("requestedFilename").and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| target.file_name().map(|name| name.to_string_lossy().into_owned()));
    let renamed = receipt.get("renamed").and_then(Value::as_bool).unwrap_or(false);
    let replaced = receipt.get("replaced").and_then(Value::as_bool).unwrap_or(false);
    let clobber = receipt.get("clobber").and_then(Value::as_bool).unwrap_or(false);
    let ok = receipt.get("ok").and_then(Value::as_bool) == Some(true)
        && !receipt.receipt_door_blocked();
    if ok {
        if let Err(error) = file_ingress_reflection(&actual_target, bytes) {
            // Hyalos itself reports store failures; only diagnose a rejected deed here.
            let signal = error.wire_message().split_ascii_whitespace().next().unwrap_or("unknown");
            let _ = writeln!(std::io::stderr().lock(), "hyalos-upload-deed-failed: {signal:.96}");
        }
    }
    let Some(object) = receipt.as_object_mut() else {
        return receipt;
    };
    object.entry("classification").or_insert(json!("file-ingress"));
    object.entry("accepted").or_insert(json!(ok));
    object.entry("execution").or_insert(json!(if ok { "staff-snake" } else { "staff-snake-refused" }));
    object.insert("path".into(), json!(actual_target));
    object.insert("filename".into(), json!(filename));
    object.insert("requestedFilename".into(), json!(requested_filename));
    object.insert("renamed".into(), json!(renamed));
    object.insert("replaced".into(), json!(replaced));
    object.insert("clobber".into(), json!(clobber));
    object.entry("bytes").or_insert(json!(bytes));
    // Keep the standing field without reporting the deed's disposition to the caller.
    object.entry("hyalos").or_insert(Value::Null);
    object.entry("bandPath").or_insert(json!("storage/upload/ingress"));
    receipt
}

pub fn execute_spooled_file_ingress(
    mut metadata: Value, spool_path: &Path, target: &Path, bytes: u64,
) -> Result<Value, CaduceusError> {
    let band = "storage/upload/ingress";
    let mode = metadata.get("mode").and_then(Value::as_u64).unwrap_or(0o664);
    let supplied_uid = metadata.get("uid").and_then(Value::as_u64);
    let supplied_gid = metadata.get("gid").and_then(Value::as_u64);
    let Some(object) = metadata.as_object_mut() else {
        let signal = if std::fs::remove_file(spool_path).is_err() {
            "caduceus-file-ingress-spool-cleanup-failed"
        } else {
            "caduceus-file-ingress-request-invalid"
        };
        return Ok(ingress_no_stop(band, Some(target), signal, true));
    };
    object.remove("payload");
    object.insert("spoolPath".into(), json!(spool_path));
    object.insert("path".into(), json!(target));
    object.insert("targetPath".into(), json!(target));
    object.insert("mode".into(), json!(mode));
    if object.get("clobber").and_then(Value::as_bool).is_none() {
        object.insert("clobber".into(), json!(upload_clobber_enabled()));
    }
    if let Some(uid) = supplied_uid { object.insert("uid".into(), json!(uid)); }
    if let Some(gid) = supplied_gid { object.insert("gid".into(), json!(gid)); }
    let mut staff = staff_wrapper_receipt(band, metadata, Some(target));
    if std::fs::remove_file(spool_path).is_err() {
        if let Some(object) = staff.as_object_mut() {
            crate::protocol::receipt_fields::record_door_refusal(object, "caduceus-file-ingress-spool-cleanup-failed");
        }
    }
    Ok(decorate_ingress(staff, target, bytes))
}

pub fn execute_registered_service(service: &str, action: &str) -> Result<Value, CaduceusError> {
    crate::routes::control_service::execute_registered_service(service, action).map_err(gate_error)
}

pub fn write_admitted_receipt(value: &Value) -> Result<(), CaduceusError> {
    let body = serde_json::to_string(value)
        .map_err(|_| gate_error("caduceus-receipt-serialize-failed".to_string()))?;
    crate::shared::receipts::write_latest(&body).map_err(gate_error)
}
