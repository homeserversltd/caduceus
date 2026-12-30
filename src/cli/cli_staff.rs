//! Short-lived CLI client of the running actuator's existing staff socket.
use crate::shared::paths;
use crate::error::CaduceusError;
use axum::body::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{client::conn::http1, header, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::net::UnixStream;

const INPUT_LIMIT: u64 = 1024 * 1024;
const INPUT_TOO_LARGE: &str = "caduceus-cli-envelope-too-large";
const RESPONSE_LIMIT: usize = 32 * 1024 * 1024;

fn input(required: bool) -> Result<Option<Vec<u8>>, CaduceusError> {
    let mut bytes = Vec::new();
    io::stdin().take(INPUT_LIMIT + 1).read_to_end(&mut bytes)
        .map_err(|error| CaduceusError::unavailable("caduceus-cli-stdin-unreadable").caused_by(error))?;
    if bytes.len() as u64 > INPUT_LIMIT { return Err(CaduceusError::refusal(hyper::StatusCode::PAYLOAD_TOO_LARGE, INPUT_TOO_LARGE)); }
    if bytes.is_empty() && !required { return Ok(None); }
    Ok(Some(bytes))
}

// The terminal mode guard restores echo on every ordinary error path.
struct EchoGuard { tty: std::fs::File, saved: libc::termios }
impl Drop for EchoGuard {
    fn drop(&mut self) { unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, &self.saved); } }
}
fn prompt_pin() -> Result<Option<String>, CaduceusError> {
    let mut tty = match std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(tty) => tty,
        Err(_) => return Ok(None),
    };
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), saved.as_mut_ptr()) } != 0 {
        return Err(CaduceusError::unavailable("caduceus-cli-terminal-unavailable"));
    }
    let saved = unsafe { saved.assume_init() };
    let mut hidden = saved;
    hidden.c_lflag &= !libc::ECHO;
    let guard = EchoGuard { tty: tty.try_clone().map_err(|error| CaduceusError::unavailable("caduceus-cli-terminal-unavailable").caused_by(error))?, saved };
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &hidden) } != 0 {
        return Err(CaduceusError::unavailable("caduceus-cli-terminal-unavailable"));
    }
    // Use a separate handle so the guard always restores this same tty.
    let mut reader = tty.try_clone().map_err(|error| CaduceusError::unavailable("caduceus-cli-terminal-unavailable").caused_by(error))?;
    tty.write_all(b"Appliance PIN: ").map_err(|error| CaduceusError::unavailable("caduceus-cli-terminal-unavailable").caused_by(error))?;
    tty.flush().map_err(|error| CaduceusError::unavailable("caduceus-cli-terminal-unavailable").caused_by(error))?;
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if reader.read(&mut byte).map_err(|error| CaduceusError::unavailable("caduceus-cli-terminal-unavailable").caused_by(error))? == 0 { break; }
        if byte[0] == b'\n' || byte[0] == b'\r' { break; }
        if bytes.len() == 512 { return Err(CaduceusError::bad_request("exousia-pin-invalid")); }
        bytes.push(byte[0]);
    }
    drop(guard);
    let _ = tty.write_all(b"\n");
    String::from_utf8(bytes).map(Some).map_err(|_| CaduceusError::bad_request("exousia-pin-invalid"))
}

fn pin_required() -> bool {
    crate::shared::attendance::pin_mode_checked().unwrap_or(true)
}
fn attendance_input() -> Result<Option<Vec<u8>>, CaduceusError> {
    if pin_required() && std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_err() {
        input(false)
    } else {
        Ok(None)
    }
}
fn attend(body: &mut Value) -> Result<bool, CaduceusError> {
    if !pin_required() {
        return Ok(false);
    }
    let Some(pin) = prompt_pin()? else { return Ok(false); };
    let object = body.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?;
    let flags = object.entry("flags").or_insert_with(|| json!({}));
    let flags = flags.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?;
    let exousia = flags.entry("exousia").or_insert_with(|| json!({}));
    exousia.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?.insert("pin".into(), Value::String(pin));
    Ok(true)
}
fn parse_input(bytes: Option<&[u8]>) -> Result<Value, CaduceusError> {
    match bytes {
        None => Ok(json!({})),
        Some(bytes) => {
            let value: Value = serde_json::from_slice(bytes).map_err(|error| CaduceusError::bad_request("caduceus-cli-envelope-invalid").caused_by(error))?;
            if !value.is_object() { return Err(CaduceusError::bad_request("caduceus-cli-envelope-invalid")); }
            Ok(value)
        }
    }
}

fn exchange(method: &str, path: &str, body: &[u8], timeout: Duration) -> Result<(u16, Bytes), CaduceusError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    runtime.block_on(async {
        tokio::time::timeout(timeout, exchange_http1(method, path, body))
            .await
            .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?
    })
}

async fn exchange_http1(method: &str, path: &str, body: &[u8]) -> Result<(u16, Bytes), CaduceusError> {
    let path_socket = std::env::var_os("CADUCEUS_STAFF_SOCKET")
        .unwrap_or_else(|| paths::STAFF_SOCKET.into());
    let stream = UnixStream::connect(path_socket)
        .await
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    let response = async move {
        let reply = sender.send_request(request).await.map_err(|error| {
            if error.is_parse() || error.is_incomplete_message() {
                CaduceusError::bad_gateway("caduceus-serve-response-invalid").caused_by(error)
            } else {
                CaduceusError::unavailable("caduceus-serve-unavailable")
            }
        })?;
        let status = reply.status().as_u16();
        let body = Limited::new(reply.into_body(), RESPONSE_LIMIT)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<LengthLimitError>() {
                    CaduceusError::bad_gateway("caduceus-serve-response-too-large")
                } else {
                    CaduceusError::unavailable("caduceus-serve-unavailable")
                }
            })?;
        Ok((status, body.to_bytes()))
    };
    // Poll both halves under the same deadline. Once the driver stops, the
    // response future can drain buffered frames or report the transport error.
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        _ = connection => response.await,
    }
}
fn output(result: Result<(u16, Bytes), CaduceusError>, noun: &str, verb: &str, walked: &[&str]) -> i32 {
    match result {
        Err(error) => {
            let signal = error.signal();
            // The exchange was attempted; a missing reply cannot establish whether the act ran.
            println!("{}", json!({
                "schema": "caduceus.staff.receipt.v1", "ok": false,
                "firstMissingSignal": signal, "doorSignal": signal,
                "stop": {"noun": noun, "verb": verb},
                "observed": {"words": walked, "walked": walked, "stopped_at": "exchange"},
                "could_change_to": null,
                "attempt": {"attempted": true, "step": "exchange"},
                "final_receipt": {"ok": false, "firstMissingSignal": signal}
            }));
            1
        }
        Ok((status, body)) => {
            let receipt: Option<Value> = serde_json::from_slice(&body).ok();
            let ok = receipt.as_ref().map(|value| {
                value.get("ok").and_then(Value::as_bool)
                    .or_else(|| value.pointer("/receiptPayload/ok").and_then(Value::as_bool))
                    .unwrap_or(true)
                    && value.get("converged").and_then(Value::as_bool) != Some(false)
                    && value.pointer("/receiptPayload/converged").and_then(Value::as_bool) != Some(false)
            }).unwrap_or(false);
            if io::stdout().write_all(&body).is_err() { return 1; }
            if (200..300).contains(&status) && ok { 0 } else { 1 }
        }
    }
}
fn refusal(signal: &str, noun: &str, verb: &str, walked: &[&str], stopped_at: &str, step: &str, could_change_to: Value) -> i32 {
    let words: Vec<String> = walked.iter().map(|word| (*word).to_owned()).collect();
    let mut guidance = if could_change_to.is_object() { could_change_to } else { json!({"guidance": could_change_to}) };
    guidance["next_commands"] = json!([format!("caduceus {} --help", walked.join(" "))]);
    println!("{}", super::cli_refusal(signal, noun, verb, &words, walked, None, stopped_at, step, guidance));
    2
}
fn input_refusal(signal: &str, noun: &str, verb: &str, walked: &[&str], step: &str) -> i32 {
    let stopped_at = if step == "envelope-parse" { "envelope-parse" } else { "input" };
    refusal(signal, noun, verb, walked, stopped_at, step, json!({"stdin": "one JSON object, the request payload"}))
}
/// Speak the universal door's request without altering the legacy clients.
pub(super) fn one_name(namespace: &str, path: &str, declaration: &Value, exousia: bool, binding: Option<(&str, &str)>) -> i32 {
    use std::io::IsTerminal;
    let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
    let walked: Vec<&str> = namespace.split('/').collect();
    let no_body = matches!(declaration.get("body").and_then(Value::as_str), Some("none" | "forbidden"));
    if no_body && binding.is_some() {
        return refusal("caduceus-cli-arguments-invalid", noun, verb, &walked, "input", "positional-needs-body", Value::Null);
    }
    if exousia && pin_required() && no_body {
        return refusal("caduceus-cli-pin-needs-body", noun, verb, &walked, "pin", "pin-prompt", Value::Null);
    }
    let mut raw = Vec::new();
    if !io::stdin().is_terminal() {
        if io::stdin().take(INPUT_LIMIT + 1).read_to_end(&mut raw).is_err() {
            return input_refusal("caduceus-cli-stdin-unreadable", noun, verb, &walked, "input-read");
        }
        if raw.len() as u64 > INPUT_LIMIT {
            return input_refusal(INPUT_TOO_LARGE, noun, verb, &walked, "input-read");
        }
    }
    if !no_body {
        let mut value = if raw.is_empty() { json!({}) } else {
            match serde_json::from_slice::<Value>(&raw) {
                Ok(value) if value.is_object() => value,
                _ => return input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse"),
            }
        };
        if let Some((field, word)) = binding {
            // Positional input is the payload; piped JSON may supply only
            // the Exousia carrier, never a second payload or dry-run flag.
            let Some(object) = value.as_object_mut() else {
                return input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse");
            };
            let flags_valid = object.get("flags").is_none_or(|flags| {
                flags.as_object().is_some_and(|flags| flags.keys().all(|key| key == "exousia"))
            });
            if object.keys().any(|key| key != "flags") || !flags_valid || field == "flags" {
                return input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse");
            }
            object.insert(field.to_owned(), Value::String(word.to_owned()));
        }
        let mut serialize = binding.is_some();
        if exousia && pin_required() {
            match attend(&mut value) {
                Ok(changed) => serialize |= changed,
                Err(signal) => return refusal(signal.signal(), noun, verb, &walked, "pin", "pin-prompt", Value::Null),
            }
        }
        if serialize {
            raw = value.to_string().into_bytes();
        }
    }
    let mut seconds = declaration.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).max(30);
    if let Some(stages) = declaration.get("serve").and_then(Value::as_array) {
        for stage in stages { seconds = seconds.max(stage.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(0)); }
    }
    let method = declaration.get("http_method").and_then(Value::as_str).unwrap_or("POST").to_ascii_uppercase();
    output(exchange(&method, path, &raw, Duration::from_secs(seconds.saturating_add(30))), noun, verb, &walked)
}

fn mutation(path: &str, mut value: Value, original: Option<Vec<u8>>, timeout: Duration, noun: &str, verb: &str, walked: &[&str]) -> i32 {
    let changed = match attend(&mut value) { Ok(changed) => changed, Err(signal) => {
        if signal.signal() == "caduceus-cli-envelope-invalid" {
            return input_refusal(signal.signal(), noun, verb, walked, "envelope-parse");
        }
        let could_change_to = if signal.signal() == "exousia-pin-invalid" { json!({"pin": "typed at the terminal prompt; UTF-8; at most 512 bytes"}) } else { Value::Null };
        return refusal(signal.signal(), noun, verb, walked, "pin", "pin-prompt", could_change_to);
    } };
    let body = if !changed { original.unwrap_or_else(|| value.to_string().into_bytes()) } else { value.to_string().into_bytes() };
    output(exchange("POST", path, &body, timeout), noun, verb, walked)
}
pub(crate) fn swap() -> i32 {
    let walked = ["storage", "nas", "role", "swap"];
    let raw = match attendance_input() { Ok(raw) => raw, Err(signal) => return input_refusal(signal.signal(), "storage/nas/role", "swap", &walked, "input-read") };
    let value = match parse_input(raw.as_deref()) { Ok(value) => value, Err(signal) => return input_refusal(signal.signal(), "storage/nas/role", "swap", &walked, "envelope-parse") };
    mutation("/api/v1/storage/nas/role/swap", value, raw, Duration::from_secs(1900), "storage/nas/role", "swap", &walked)
}
#[cfg(leaf_pid2)]
pub(super) fn print_pid2_help(verb: &str) -> bool {
    // Availability is checked by the caller against the compiled native CLI paths.
    let (description, operand) = match verb {
        "disable" => ("Disable the named routine registration.", " <routine-id>"),
        "enable" => ("Enable a routine from its registration envelope on stdin.", " < registration.json"),
        "hold" => ("Hold the named routine.", " <routine-id>"),
        "list" => ("List routine registrations and unit programs.", ""),
        "release" => ("Release the named held routine.", " <routine-id>"),
        "status" => ("Show the state of the named routine.", " <routine-id>"),
        #[cfg(carapace_feature_pid2_unit)]
        "restart" => ("Queue a restart of the named unit.", " <unit>"),
        #[cfg(carapace_feature_pid2_unit)]
        "start" => ("Queue a start of the named unit.", " <unit>"),
        #[cfg(carapace_feature_pid2_unit)]
        "stop" => ("Queue a stop of the named unit.", " <unit>"),
        _ => return false,
    };
    println!("{description}\nUsage: caduceus {verb}{operand}");
    if verb != "list" {
        println!("Find registered targets: caduceus list");
    }
    true
}

#[cfg(leaf_pid2)]
pub(crate) fn pid2(args: &[String]) -> i32 {
    match args {
        [verb] if verb == "list" => output(exchange("POST", "/api/v1/appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs", b"{}", Duration::from_secs(300)), "pid2", "list", &["list"]),
        [verb, id] if verb == "status" => output(exchange("POST", "/api/v1/appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id", json!({"id": id}).to_string().as_bytes(), Duration::from_secs(300)), "pid2", "status", &["status"]),
        [verb] if verb == "enable" => {
            let walked = ["pid2", "enable"];
            let raw = match input(true) { Ok(raw) => raw, Err(signal) => return input_refusal(signal.signal(), "pid2", verb, &walked, "input-read") };
            let value = match parse_input(raw.as_deref()) { Ok(value) => value, Err(signal) => return input_refusal(signal.signal(), "pid2", verb, &walked, "envelope-parse") };
            mutation("/api/v1/appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope", value, raw, Duration::from_secs(300), "pid2", verb, &walked)
        }
        [verb, id] if ["disable", "start", "stop", "restart", "hold", "release"].contains(&verb.as_str()) => {
            let walked = ["pid2", verb.as_str()];
            let raw = match attendance_input() { Ok(raw) => raw, Err(signal) => return input_refusal(signal.signal(), "pid2", verb, &walked, "input-read") };
            let supplied = match parse_input(raw.as_deref()) { Ok(value) => value, Err(signal) => return input_refusal(signal.signal(), "pid2", verb, &walked, "envelope-parse") };
            let mut body = json!({
                "schema": crate::protocol::SCHEMA_ID,
                "intent_id": format!("cli:pid2:{verb}"),
                "transition": format!("pid2-{verb}"),
                "version": env!("CARGO_PKG_VERSION"),
                "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "origin_of_intent": "near",
                "payload": {}
            });
            if let Some(object) = supplied.as_object() {
                for (key, value) in object { body[key] = value.clone(); }
            }
            if !body["payload"].is_object() { return input_refusal("caduceus-cli-envelope-invalid", "pid2", verb, &walked, "envelope-parse"); }
            let field = if ["start", "stop", "restart"].contains(&verb.as_str()) { "unit" } else { "routine_id" };
            body["payload"][field] = json!(id);
            let path = match verb.as_str() {
                "disable" => "/api/v1/appliance/caduceus-pid2-routines/disable-one-routine-by-its-routine-id",
                "hold" => "/api/v1/appliance/caduceus-pid2-routines/hold-one-routine-by-its-routine-id",
                "release" => "/api/v1/appliance/caduceus-pid2-routines/release-one-held-routine-by-its-routine-id",
                "start" => "/api/v1/appliance/caduceus-pid2-unit-programs/start-one-unit-by-queuing-its-run-intent-by-its-unit-name",
                "stop" => "/api/v1/appliance/caduceus-pid2-unit-programs/stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name",
                "restart" => "/api/v1/appliance/caduceus-pid2-unit-programs/restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name",
                _ => unreachable!(),
            };
            mutation(path, body, None, Duration::from_secs(300), "pid2", verb, &walked)
        }
        _ => {
            // The native CLI has already resolved the verb, not the argument words.
            let verb = args.first().map(String::as_str).unwrap_or("front-door");
            let next_commands = [format!("caduceus {verb} --help")];
            println!("{}", super::cli_refusal(
                "pid2-arguments-invalid", "pid2", verb, args, &[verb], None,
                "arguments", "argument-walk", json!({"next_commands": next_commands}),
            ));
            2
        }
    }
}
