// Hard-drive test control and readback.
//
// The start door crosses the storage/disk/test staff band. Dry-run resolves the
// requested identifier and returns the exact argv and JSON stdin without spawning.

use crate::gate::ConnectionInfo;
use crate::shared::hyalos;
use crate::stats::{self, DiskTestLast};
use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, Json, Query},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::Path, process::Command, time::Duration};

const TEST_TYPES: &[&str] = &["smart", "surface", "fsck", "quick", "full"];
const PRIMITIVES: &[&str] = &["smart", "surface", "fsck"];
const UNIT: &str = "agathodaimon-disk-test.service";
const TEST_PATH: &str = "/api/v1/storage/disk/test";
const RECORD_INTENT: &str = "storage/disk/test/record";

fn test_band_payload(device: &str, test_type: &str) -> Value {
    json!({
        "device": device,
        "test_type": test_type,
    })
}

pub fn resolve_device_identifier(identifier: &str) -> Result<String, String> {
    let identifier = identifier.trim();
    if identifier.is_empty() || identifier.contains('\0') {
        return Err("caduceus-hard-drive-test-device-invalid".into());
    }
    if identifier.starts_with("/dev/") && Path::new(identifier).exists() {
        return Ok(identifier.to_string());
    }

    let output = Command::new("lsblk")
        .args(["--json", "--output", "NAME,KNAME,PATH,LABEL,PARTLABEL"])
        .output()
        .map_err(|err| format!("caduceus-hard-drive-test-device-resolve-unavailable:{err}"))?;
    if !output.status.success() {
        return Err("caduceus-hard-drive-test-device-resolve-failed".into());
    }
    let tree: Value = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("caduceus-hard-drive-test-device-resolve-invalid:{err}"))?;
    let mut matches = Vec::new();
    collect_matches(&tree, identifier, &mut matches);
    matches.sort();
    matches.dedup();
    match matches.as_slice() {
        [device] => Ok(device.clone()),
        [] => Err("caduceus-hard-drive-test-device-not-found".into()),
        _ => Err("caduceus-hard-drive-test-device-ambiguous".into()),
    }
}

fn collect_matches(entry: &Value, identifier: &str, matches: &mut Vec<String>) {
    if let Some(entries) = entry.get("blockdevices").and_then(Value::as_array) {
        for child in entries {
            collect_matches(child, identifier, matches);
        }
        return;
    }
    let matches_identifier = ["name", "kname", "path", "label", "partlabel"]
        .iter()
        .filter_map(|key| entry.get(*key).and_then(Value::as_str))
        .any(|value| value == identifier);
    if matches_identifier {
        if let Some(path) = entry.get("path").and_then(Value::as_str) {
            matches.push(path.to_string());
        } else if let Some(name) = entry.get("name").and_then(Value::as_str) {
            matches.push(format!("/dev/{name}"));
        }
    }
    if let Some(children) = entry.get("children").and_then(Value::as_array) {
        for child in children {
            collect_matches(child, identifier, matches);
        }
    }
}

fn validate_test_type(test_type: &str) -> Result<(), String> {
    if TEST_TYPES.contains(&test_type) {
        Ok(())
    } else {
        Err("caduceus-hard-drive-test-mode-invalid".into())
    }
}

fn native_refusal(signal: &str, could_change_to: Value) -> Value {
    json!({
        "schema": "caduceus.staff.receipt.v1",
        "stop": {"noun": "storage/disk", "verb": "test"},
        "ok": false,
        "firstMissingSignal": signal,
        "observed": {"payloadFields": ["device", "mode"]},
        "could_change_to": could_change_to,
        "attempt": {"attempted": false},
        "final_receipt": {"ok": false, "firstMissingSignal": signal}
    })
}

fn mounted(node: &Value) -> bool {
    node.get("mountpoints").and_then(Value::as_array).is_some_and(|points| {
        points.iter().any(|point| point.as_str().is_some_and(|s| !s.is_empty()))
    }) || node.get("children").and_then(Value::as_array).is_some_and(|children| {
        children.iter().any(mounted)
    })
}

fn find_device<'a>(nodes: &'a [Value], device: &str) -> Option<&'a Value> {
    for node in nodes {
        if node.get("path").and_then(Value::as_str) == Some(device) {
            return Some(node);
        }
        if let Some(found) = node.get("children").and_then(Value::as_array)
            .and_then(|children| find_device(children, device)) {
            return Some(found);
        }
    }
    None
}

fn preflight(device: &str, test_type: &str) -> Result<(), String> {
    let output = Command::new("lsblk")
        .args(["--json", "--output", "NAME,PATH,MOUNTPOINTS"])
        .output().map_err(|_| "caduceus-hard-drive-test-preflight-unavailable".to_string())?;
    if !output.status.success() {
        return Err("caduceus-hard-drive-test-preflight-failed".into());
    }
    let tree: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "caduceus-hard-drive-test-preflight-invalid".to_string())?;
    let nodes = tree.get("blockdevices").and_then(Value::as_array)
        .ok_or_else(|| "caduceus-hard-drive-test-preflight-invalid".to_string())?;
    let node = find_device(nodes, device)
        .ok_or_else(|| "caduceus-hard-drive-test-device-not-found".to_string())?;
    if test_type != "smart" && mounted(node) {
        return Err("caduceus-hard-drive-test-device-mounted".into());
    }
    Ok(())
}

pub fn start_json(device: &str, test_type: &str, dry_run: bool) -> Result<Value, String> {
    if let Err(signal) = validate_test_type(test_type) {
        return Ok(native_refusal(&signal, json!({"mode": TEST_TYPES})));
    }
    let device = match resolve_device_identifier(device) {
        Ok(device) => device,
        Err(signal) => return Ok(native_refusal(&signal, Value::Null)),
    };
    if let Err(signal) = preflight(&device, test_type) {
        return Ok(native_refusal(&signal, Value::Null));
    }
    let stdin_json = test_band_payload(&device, test_type);
    if dry_run {
        let argv = match crate::gate::snake::crossing_argv("storage/disk/test") {
            Ok(argv) => argv,
            Err(signal) => return Ok(native_refusal(&signal, Value::Null)),
        };
        return Ok(json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "storage/disk", "verb": "test"},
            "ok": true, "dryRun": true, "planned": true, "started": false,
            "observed": {"device": device},
            "could_change_to": {"mode": TEST_TYPES},
            "attempt": {"attempted": false, "argv": argv},
            "final_receipt": {"ok": true, "firstMissingSignal": "none"},
            "device": device, "testType": test_type, "argv": argv,
            "command": argv.join(" "), "stdinJson": stdin_json,
            "firstMissingSignal": "none"
        }));
    }
    let walked = match crate::gate::snake::crossing_path_with_timeout(
        "storage/disk/test", &stdin_json, Duration::from_secs(600),
    ) {
        Ok(value) => value,
        Err(signal) => return Ok(native_refusal(&signal, Value::Null)),
    };
    let Some(mut receipt) = walked.get("receiptPayload").cloned().filter(Value::is_object) else {
        let signal = walked.get("firstMissingSignal").and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "none")
            .unwrap_or("caduceus-staff-invalid-receipt");
        return Ok(native_refusal(signal, Value::Null));
    };
    if !crate::routes::leaf_schema::bound(&receipt, "storage/disk/test") {
        if let Some(object) = receipt.as_object_mut() {
            object.insert("doorSignal".into(), json!("caduceus-schema-desync"));
            object.entry("crossedStop").or_insert_with(|| json!("storage/disk/test"));
        }
    } else if walked.get("ok").and_then(Value::as_bool) != Some(true)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false) {
        if let Some(object) = receipt.as_object_mut() {
            object.entry("doorSignal").or_insert_with(|| json!("caduceus-agathodaimon-refused"));
        }
    }
    Ok(receipt)
}

fn valid_device(device: &str) -> bool {
    let Some(name) = device.strip_prefix("/dev/") else { return false; };
    let mut bytes = name.bytes();
    name.len() <= 128 && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

async fn start_route(Json(payload): Json<Value>) -> (StatusCode, Json<Value>) {
    if crate::shared::config::resolved_profile().ok().as_deref() != Some("homeserver") {
        return (StatusCode::FORBIDDEN, Json(native_refusal("caduceus-hard-drive-test-profile-invalid", Value::Null)));
    }
    if !matches!(crate::shared::policy::allows_command("disk test start"), Ok(true)) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(native_refusal("caduceus-carapace-desync", Value::Null)));
    }
    let Some(device) = payload.get("device").and_then(Value::as_str).filter(|s| valid_device(s)) else {
        return (StatusCode::BAD_REQUEST, Json(native_refusal("caduceus-hard-drive-test-device-invalid", json!({"device":"/dev/<name>"}))));
    };
    let device = device.to_string();
    let mode = payload.get("mode").and_then(Value::as_str).unwrap_or("").to_string();
    let dry_run = match payload.get("dry_run") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return (StatusCode::BAD_REQUEST, Json(native_refusal("caduceus-hard-drive-test-dry-run-invalid", Value::Null))),
    };
    let receipt = match crate::gate::blocking_task("disk test start", move || start_json(&device, &mode, dry_run)).await {
        Ok(Ok(receipt)) => receipt,
        Ok(Err(signal)) => native_refusal(&signal, Value::Null),
        Err(_) => native_refusal("caduceus-blocking-task-join-failed", Value::Null),
    };
    (crate::gate::mutation_status(&receipt), Json(receipt))
}

fn refusal(verb: &str, status: StatusCode, signal: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({
        "schema": "caduceus.staff.receipt.v1",
        "stop": {"noun": "storage/disk/test", "verb": verb},
        "ok": false,
        "firstMissingSignal": signal
    })))
}

fn record_verdict(payload: Value) -> (StatusCode, Json<Value>) {
    let invalid = |signal| refusal("record", StatusCode::BAD_REQUEST, signal);
    let Some(required) = crate::routes::leaf_schema::intent_required_payload(RECORD_INTENT) else {
        return refusal("record", StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync");
    };
    if let Some(field) = required.iter().find(|field| payload.get(field.as_str()).is_none()) {
        return refusal("record", StatusCode::BAD_REQUEST,
            &format!("caduceus-hard-drive-test-verdict-{field}-required"));
    }
    let Ok(verdict) = serde_json::from_value::<DiskTestLast>(payload) else {
        return invalid("caduceus-hard-drive-test-verdict-invalid");
    };
    if verdict.drive_id.trim().is_empty() || verdict.signal.trim().is_empty() {
        return invalid("caduceus-hard-drive-test-verdict-invalid");
    }
    if !valid_device(&verdict.last_device) {
        return invalid("caduceus-hard-drive-test-device-invalid");
    }
    if !TEST_TYPES.contains(&verdict.mode.as_str()) {
        return invalid("caduceus-hard-drive-test-mode-invalid");
    }
    if verdict.primitives.is_empty() || !verdict.primitives.iter().all(|p| PRIMITIVES.contains(&p.as_str())) {
        return invalid("caduceus-hard-drive-test-primitives-invalid");
    }
    if verdict.duration_ms < 0 {
        return invalid("caduceus-hard-drive-test-duration-invalid");
    }
    let at = &verdict.tested_at;
    if !matches!(at.as_bytes().get(10), Some(b'T' | b't'))
        || !(at.ends_with('Z') || at.ends_with("+00:00"))
        || chrono::DateTime::parse_from_rfc3339(at).is_err()
    {
        return invalid("caduceus-hard-drive-test-timestamp-invalid");
    }
    let Ok(kept_at) = stats::upsert_disk_test_last(&verdict) else {
        return refusal("record", StatusCode::SERVICE_UNAVAILABLE, "caduceus-hard-drive-test-store-unavailable");
    };

    // Use Hyalos's projection for the local body identity and its normal
    // storage policy. An append error or policy drop does not undo the verdict.
    let deed_recorded = hyalos::project_json(json!({
        "timestamp": at,
        "organ": "sbin", "kind": "disk-test",
        "ok": verdict.ok, "message": "disk test completed",
        "attributes_redacted": {
            "verb": "disk-test",
            "target": verdict.last_device.trim_start_matches("/dev/"),
            "duration_ms": verdict.duration_ms, "signal": verdict.signal,
        }
    }))
    .and_then(|mut projection| hyalos::append_json(projection["event"].take()))
    .is_ok_and(|receipt| receipt["stored"] == "written");

    (StatusCode::OK, Json(json!({
        "schema": "caduceus.staff.receipt.v1",
        "stop": {"noun": "storage/disk/test", "verb": "record"},
        "ok": true, "recorded": kept_at.is_none(), "driveId": verdict.drive_id,
        "testedAt": kept_at.as_deref().unwrap_or(at), "deedRecorded": deed_recorded,
        "firstMissingSignal": "none"
    })))
}

async fn record_route(
    ConnectInfo(peer): ConnectInfo<ConnectionInfo>,
    payload: Result<Json<Value>, JsonRejection>,
) -> (StatusCode, Json<Value>) {
    // The shared gate also admits the staff socket and the listener's own
    // LAN address. This worker door accepts only TCP loopback.
    if !matches!(peer, ConnectionInfo::Tcp(peer) if peer.ip().to_canonical().is_loopback()) {
        return refusal("record", StatusCode::FORBIDDEN, "caduceus-hyalos-write-local-only");
    }
    let Ok(Json(payload)) = payload else {
        return refusal("record", StatusCode::BAD_REQUEST, "caduceus-hard-drive-test-verdict-invalid");
    };
    crate::gate::blocking_task("disk test record", move || record_verdict(payload))
        .await
        .unwrap_or_else(|_| refusal("record", StatusCode::INTERNAL_SERVER_ERROR, "caduceus-blocking-task-join-failed"))
}

fn unit_state() -> Result<(bool, Option<String>, Option<String>), &'static str> {
    const UNOBSERVED: &str = "caduceus-hard-drive-test-unit-state-unavailable";
    let output = match Command::new("systemctl")
        .args(["show", UNIT, "--property=ActiveState", "--property=Description"])
        .output()
    {
        Ok(output) if output.status.success() => output,
        // An installation without systemctl has no unit state to join.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((false, None, None)),
        _ => return Err(UNOBSERVED),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let state = text.lines().find_map(|line| line.strip_prefix("ActiveState="))
        .filter(|state| !state.is_empty()).ok_or(UNOBSERVED)?;
    let active = matches!(state, "activating" | "active" | "deactivating" | "reloading");
    if active {
        if let Some(description) = text.lines().find_map(|line| line.strip_prefix("Description=")) {
            let mut words = description.split_whitespace();
            if let (Some("disk-test"), Some(device), Some(mode), None) =
                (words.next(), words.next(), words.next(), words.next())
            {
                if valid_device(device) && TEST_TYPES.contains(&mode) {
                    return Ok((true, Some(device.to_owned()), Some(mode.to_owned())));
                }
            }
        }
    }
    Ok((active, None, None))
}

fn status_json(drive_id: Option<&str>, device: Option<&str>) -> Result<Value, String> {
    let (active, active_device, mode) = unit_state()?;
    let last_tests = stats::read_disk_test_last(drive_id, device)
        .map_err(|_| "caduceus-hard-drive-test-store-unavailable")?;
    Ok(json!({
        "schema": "caduceus.staff.receipt.v1",
        "stop": {"noun": "storage/disk/test", "verb": "status"},
        "ok": true, "active": active, "unit": UNIT,
        "device": active_device, "mode": mode, "lastTests": last_tests,
        "firstMissingSignal": "none"
    }))
}

#[derive(Deserialize)]
struct StatusQuery {
    drive_id: Option<String>,
    device: Option<String>,
}

async fn status_route(Query(query): Query<StatusQuery>) -> (StatusCode, Json<Value>) {
    match crate::gate::blocking_task("disk test status", move || {
        status_json(query.drive_id.as_deref(), query.device.as_deref())
    }).await {
        Ok(Ok(receipt)) => (StatusCode::OK, Json(receipt)),
        Ok(Err(signal)) => refusal("status", StatusCode::SERVICE_UNAVAILABLE, &signal),
        Err(_) => refusal("status", StatusCode::INTERNAL_SERVER_ERROR, "caduceus-blocking-task-join-failed"),
    }
}

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
        .route(TEST_PATH, axum::routing::post(start_route).get(status_route))
        .route(
            "/api/v1/storage/disk/test/record",
            axum::routing::post(record_route)
                .route_layer(axum::middleware::from_fn(crate::gate::hyalos_local_write_gate)),
        )
}
