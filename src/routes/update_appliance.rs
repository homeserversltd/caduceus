use crate::protocol::receipt_fields::ReceiptFields;
use crate::gate::harmonia;
use crate::shared::{config, receipts};
use serde_json::{json, Value};
use std::time::Instant;

const UPDATE_STATUS_SCHEMA: &str = "caduceus.update.status.v1";

pub fn read_json() -> Result<Value, String> {
    let profile_ok = config::carapace().is_object();
    let state_present = config::harmonia_profile_index_path()
        .map(|profile_path| {
            let path = config::path(&profile_path);
            path.is_file() && std::fs::File::open(path).is_ok()
        })
        .unwrap_or(false);
    let route_ok = harmonia::route("update_now").is_ok();
    let first_missing_signal = if profile_ok && route_ok {
        None
    } else if !profile_ok {
        Some("caduceus-carapace-desync")
    } else {
        Some("caduceus-harmonia-route-missing:update_now")
    };
    let output = json!({
        "schema": UPDATE_STATUS_SCHEMA,
        "profilePresent": profile_ok,
        "statePresent": state_present,
        "routePresent": route_ok,
        "first_missing_signal": first_missing_signal,
        "ok": profile_ok && route_ok
    });
    if !crate::protocol::schema::accepts(UPDATE_STATUS_SCHEMA, &output) {
        return Err("caduceus-schema-desync".to_owned());
    }
    Ok(output)
}

pub fn invoke_now_json(rest: &[String]) -> Value {
    let dry_run = rest.iter().any(|arg| arg == "--dry-run");
    if dry_run {
        let flags: Vec<String> = rest
            .iter()
            .filter(|arg| *arg != "--dry-run")
            .cloned()
            .collect();
        let (code, body) = harmonia::invoke("update_now", &flags, true);
        return harmonia::invoke_body_to_json("update_now", code, &body);
    }

    let started = Instant::now();
    #[cfg(leaf_pid2)]
    let response = match crate::pid2::schedule::request_appliance_update() {
        Ok(crate::pid2::schedule::ApplianceUpdateRequest::Started(fire)) => json!({
            "schema":"caduceus.harmonia.invoke.v1", "route":"update_now", "ok":true,
            "state":"started", "coalesced":false, "invocationId":fire, "first_missing_signal":null
        }),
        Ok(crate::pid2::schedule::ApplianceUpdateRequest::Coalesced) => return json!({
            "schema":"caduceus.harmonia.invoke.v1", "route":"update_now", "ok":true,
            "state":"coalesced", "coalesced":true, "first_missing_signal":null
        }),
        Err(signal) => return json!({
            "schema":"caduceus.harmonia.invoke.v1", "route":"update_now", "ok":false,
            "state":"failed", "coalesced":false, "first_missing_signal":signal
        }),
    };
    #[cfg(not(leaf_pid2))]
    let response = {
        if matches!(
            harmonia::live_harmonia_engine_pid(),
            Ok(harmonia::EngineLockObservation::Live(_))
        ) {
            return json!({
                "schema":"caduceus.harmonia.invoke.v1", "route":"update_now", "ok":true,
                "state":"coalesced", "coalesced":true, "first_missing_signal":null
            });
        }
        harmonia::start_update_now_json()
    };
    let receipt_body = match (
        response.get("state").and_then(Value::as_str),
        response.get("ok").and_then(Value::as_bool),
    ) {
        (Some("started"), _) | (Some("unknown"), Some(true)) => {
            let mut body =
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute=update_now\n".to_string();
            if let Some(invocation_id) = response.get("invocationId").and_then(Value::as_str) {
                body.push_str(&format!("correlation_id={invocation_id}\n"));
            }
            if let Some(signal) = response.receipt_signal() {
                body.push_str(&format!("first_missing_signal={signal}\n"));
            }
            body
        }
        _ => response
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    };
    let _ = receipts::write_latest_with_duration(
        &receipt_body,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    crate::routes::harmonia_posture::refresh_now();
    response
}

pub fn invoke_check_json(rest: &[String]) -> Value {
    let dry_run = rest.iter().any(|arg| arg == "--dry-run");
    if !dry_run {
        return crate::stats::run_update_check();
    }
    let flags: Vec<String> = rest
        .iter()
        .filter(|arg| *arg != "--dry-run")
        .cloned()
        .collect();
    let (code, body) = harmonia::invoke("update_check", &flags, dry_run);
    harmonia::invoke_body_to_json("update_check", code, &body)
}

fn update_timer_name() -> Result<String, String> {
    let profile = harmonia::load_profile_value()?;
    profile
        .get("services")
        .and_then(|services| services.get("update"))
        .and_then(|update| update.get("timer"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "caduceus-update-timer-missing".to_string())
}

pub(crate) fn service_bound(value: &Value) -> bool {
    value.get("schema").and_then(Value::as_str) == Some("caduceus.staff.receipt.v1")
        && matches!(
            (
                value.pointer("/stop/noun").and_then(Value::as_str),
                value.pointer("/stop/verb").and_then(Value::as_str),
            ),
            (Some("update"), Some("service"))
                | (Some("update/service"), Some("status" | "on" | "off" | "toggle"))
        )
}

pub(crate) fn service_native(action: &str, signal: &str, attempted: bool, step: &str) -> Value {
    let mut answer = json!({
        "schema": "caduceus.staff.receipt.v1", "stop": {"noun": "update", "verb": "service"},
        "observed": {"words": ["update", "service", action], "path": "update/service"},
        "could_change_to": if matches!(action, "on" | "off") { json!({"state": action}) } else { Value::Null },
        "attempt": {"attempted": attempted, "step": step},
        "final_receipt": {"ok": false, "first_missing_signal": signal},
        "ok": false, "first_missing_signal": signal
    });
    if action != "status" {
        answer["requestedState"] = if matches!(action, "on" | "off") { json!(action) } else { Value::Null };
        answer["mutation"] = if attempted { Value::Null } else { json!(false) };
    }
    answer
}

fn update_service_receipt(action: &str) -> (Value, bool) {
    match crate::gate::snake::crossing_path_with_timeout(
        &format!("update/service/{action}"), &json!({}), std::time::Duration::from_secs(30),
    ) {
        Ok(walked) => match walked.get("receiptPayload") {
            Some(receipt) if receipt.is_object() => (receipt.clone(), true),
            _ => (service_native(action, "caduceus-snake-receipt-missing", true, "receipt"), false),
        },
        Err(signal) => {
            // The executor's error is only a string: it cannot distinguish a
            // pre-spawn refusal from a failure after the crossing started.
            let mut receipt = service_native(action, signal.wire_message(), false, "crossing");
            receipt["attempt"]["attempted"] = Value::Null;
            if action != "status" {
                receipt["mutation"] = Value::Null;
            }
            (receipt, false)
        }
    }
}

fn enabled_state(receipt: &Value) -> Option<bool> {
    let enabled = receipt.get("enabled")?;
    if let Some(enabled) = enabled.as_bool() {
        return Some(enabled);
    }
    let state = enabled.as_str()?.trim().to_ascii_lowercase();
    match state.as_str() {
        "enabled" | "enabled-runtime" => Some(true),
        "disabled" | "masked" | "masked-runtime" | "linked" | "linked-runtime" | "static"
        | "alias" | "indirect" | "generated" | "transient" => Some(false),
        _ => None,
    }
}

fn known_active_state(state: &str) -> bool {
    matches!(
        state,
        "active"
            | "reloading"
            | "inactive"
            | "failed"
            | "activating"
            | "deactivating"
            | "maintenance"
            | "refreshing"
    )
}

fn active_state_from_output(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let state = line.strip_prefix("is-active stdout:")?.trim();
        let token = state.split_whitespace().next()?;
        known_active_state(token).then(|| token.to_string())
    })
}

fn timer_state(receipt: &Value) -> Option<String> {
    if let Some(state) = receipt.get("timerState").and_then(Value::as_str) {
        if known_active_state(state.trim()) {
            return Some(state.to_string());
        }
    }
    receipt
        .get("output")
        .and_then(Value::as_str)
        .and_then(active_state_from_output)
        .or_else(|| {
            receipt.get("active").and_then(Value::as_bool).map(|active| {
                if active { "active" } else { "inactive" }.to_string()
            })
        })
}

pub fn service_status_json() -> Result<Value, String> {
    if let Err(signal) = update_timer_name() {
        return Ok(service_native("status", &signal, false, "timer"));
    }
    let (receipt, crossed) = update_service_receipt("status");
    if !crossed { return Ok(receipt); }
    let mut response = receipt.clone();
    let enabled = enabled_state(&receipt);
    let timer_state = timer_state(&receipt);
    let first_missing_signal = if !service_bound(&receipt) {
        "caduceus-schema-desync"
    } else if enabled.is_none() {
        "caduceus-update-service-enabled-state-unobserved"
    } else if timer_state.is_none() {
        "caduceus-update-service-timer-state-unobserved"
    } else {
        "none"
    };
    if let Some(object) = response.as_object_mut() {
        object.entry("enabledBool").or_insert(json!(enabled));
        object.entry("timerState").or_insert(json!(timer_state));
        if first_missing_signal != "none" {
            crate::protocol::receipt_fields::record_door_refusal(object, &first_missing_signal);
        }
    }
    Ok(response)
}

pub(crate) fn service_toggle_state(state: Option<&Value>) -> Result<&str, &'static str> {
    match state {
        None | Some(Value::Null) => service_toggle_argument(""),
        Some(Value::String(state)) => service_toggle_argument(state),
        Some(_) => Err("update-service-action-invalid"),
    }
}

fn service_toggle_argument(state: &str) -> Result<&str, &'static str> {
    match state {
        "on" | "off" => Ok(state),
        state if state.trim().is_empty() => Err("caduceus-one-name-required-field-missing"),
        _ => Err("update-service-action-invalid"),
    }
}

pub fn service_toggle_json(state: &str, rest: &[String]) -> Result<Value, String> {
    if let Err(signal) = service_toggle_argument(state) {
        return Ok(service_native("toggle", signal, false, "input"));
    }
    if let Err(signal) = update_timer_name() {
        return Ok(service_native(state, &signal, false, "timer"));
    }
    let dry_run = rest.iter().any(|arg| arg == "--dry-run");
    if dry_run {
        return Ok(json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "update", "verb": "service"},
            "ok": true,
            "mutation": false,
            "requestedState": state,
            "first_missing_signal": null,
            "observed": {"words": ["update", "service", "toggle"], "path": "update/service"},
            "attempt": {"attempted": false, "step": "dry-run"},
            "final_receipt": {"ok": true, "first_missing_signal": null},
            "could_change_to": {
                "band": format!("update/service/{state}"),
                "stdinPayload": {}
            }
        }));
    }

    let (mut response, crossed) = update_service_receipt(state);
    crate::routes::harmonia_posture::refresh_now();
    if !crossed { return Ok(response); }
    let enabled = enabled_state(&response);
    let timer = timer_state(&response);
    let signal = if !service_bound(&response) {
        "caduceus-schema-desync"
    } else if enabled.is_none() { "caduceus-update-service-enabled-state-unobserved" }
      else if timer.is_none() { "caduceus-update-service-timer-state-unobserved" }
      else { "none" };
    let mutation = if service_bound(&response) && response.get("ok").and_then(Value::as_bool) == Some(true) {
        Some(true)
    } else {
        None
    };
    if let Some(object) = response.as_object_mut() {
        object.entry("enabledBool").or_insert(json!(enabled));
        object.entry("timerState").or_insert(json!(timer));
        if signal != "none" {
            crate::protocol::receipt_fields::record_door_refusal(object, &signal);
        }
        object.entry("mutation").or_insert(json!(mutation));
        object.entry("requestedState").or_insert(json!(state));
    }
    Ok(response)
}

pub fn status() -> i32 {
    match read_json() {
        Ok(value) => {
            println!("schema=caduceus.update.status.v1");
            println!("profile_present={}", value["profilePresent"]);
            println!("state_present={}", value["statePresent"]);
            println!("route_present={}", value["routePresent"]);
            println!("first_missing_signal={}", value.receipt_signal_field().unwrap_or(&Value::Null));
            if value["ok"].as_bool() == Some(true) {
                0
            } else {
                1
            }
        }
        Err(err) => {
            eprintln!("caduceus-update-status-failed: {err}");
            1
        }
    }
}

pub fn now(rest: &[String]) -> i32 {
    let value = invoke_now_json(rest);
    print_invoke_cli(&value);
    invoke_exit_code(&value)
}

pub fn check(rest: &[String]) -> i32 {
    let value = invoke_check_json(rest);
    print_invoke_cli(&value);
    invoke_exit_code(&value)
}

pub fn service_status() -> i32 {
    let value = service_status_json().unwrap_or_else(|signal| service_native("status", &signal, false, "status"));
    println!("schema={}", value.get("schema").and_then(Value::as_str).unwrap_or(""));
    println!("receipt={value}");
    if value["ok"].as_bool() == Some(true) && service_bound(&value) && !value.receipt_door_blocked() { 0 } else { 1 }
}

pub fn service_toggle(state: &str, rest: &[String]) -> i32 {
    let value = service_toggle_json(state, rest).unwrap_or_else(|signal| service_native(state, &signal, false, "toggle"));
    let success = value["ok"].as_bool() == Some(true) && service_bound(&value) && !value.receipt_door_blocked();
    if success {
        println!("schema={}", value["schema"].as_str().unwrap_or(""));
        println!("mutation={}", value["mutation"]);
        println!("receipt={value}");
        0
    } else {
        eprintln!("schema={}", value["schema"].as_str().unwrap_or(""));
        eprintln!("receipt={value}");
        1
    }
}

fn print_invoke_cli(value: &Value) {
    if let Some(body) = value.get("body").and_then(Value::as_str) {
        print!("{body}");
        return;
    }
    println!(
        "schema={}",
        value.get("schema").and_then(Value::as_str).unwrap_or("")
    );
    if let Some(route) = value.get("route").and_then(Value::as_str) {
        println!("route={route}");
    }
    if let Some(ok) = value.get("ok") {
        println!("ok={ok}");
    }
    if let Some(signal) = value.receipt_signal() {
        println!("first_missing_signal={signal}");
    }
}

fn invoke_exit_code(value: &Value) -> i32 {
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        0
    } else {
        1
    }
}
