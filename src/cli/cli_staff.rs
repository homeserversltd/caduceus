//! Short-lived CLI client of the running actuator's existing staff socket.
use crate::shared::paths;
use crate::error::CaduceusError;
use axum::body::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{client::conn::http1, header, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::net::UnixStream;

const INPUT_LIMIT: u64 = 1024 * 1024;
const INPUT_TOO_LARGE: &str = "caduceus-cli-envelope-too-large";
const RESPONSE_LIMIT: usize = 32 * 1024 * 1024;
const GATE: &str = "/api/v1/access/gate";
const OPEN_ATTENDANCE: &str = "/api/v1/appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id";
const INVALIDATE_ATTENDANCE: &str = "/api/v1/appliance/exousia-attendance/reset-the-exousia-attendance-posture-by-ending-the-current-attendance";
const ATTENDANCE_DEADLINE: Duration = Duration::from_secs(10);

fn input(required: bool) -> Result<Option<Vec<u8>>, CaduceusError> {
    bounded_input(required, INPUT_LIMIT)
}

fn bounded_input(required: bool, limit: u64) -> Result<Option<Vec<u8>>, CaduceusError> {
    let mut bytes = Vec::new();
    io::stdin().take(limit.saturating_add(1)).read_to_end(&mut bytes)
        .map_err(|error| CaduceusError::unavailable("caduceus-cli-stdin-unreadable").caused_by(error))?;
    if bytes.len() as u64 > limit { return Err(CaduceusError::refusal(hyper::StatusCode::PAYLOAD_TOO_LARGE, INPUT_TOO_LARGE)); }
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

pub(crate) fn pin_required() -> Result<bool, CaduceusError> {
    let (status, body) = exchange("GET", GATE, &[], ATTENDANCE_DEADLINE, None)?;
    let unreadable = || CaduceusError::unavailable("exousia-config-unreadable");
    let value: Value = serde_json::from_slice(&body).map_err(|_| unreadable())?;
    if !(200..300).contains(&status) || value.pointer("/pin/readable") != Some(&Value::Bool(true)) {
        return Err(unreadable());
    }
    value.pointer("/pin/pin_required").and_then(Value::as_bool).ok_or_else(unreadable)
}

pub(crate) fn attendance_input() -> Result<Option<Vec<u8>>, CaduceusError> {
    if io::stdin().is_terminal() { Ok(None) } else { input(false) }
}

fn valid_pin(pin: &str) -> bool {
    !pin.is_empty() && pin.len() <= 512 && pin != crate::protocol::ADMINISTRATIVE_PIN_REDACTED
}

pub(crate) fn pin_for(value: &Value) -> Result<String, CaduceusError> {
    if let Some(pin) = value.pointer("/flags/exousia/pin").and_then(Value::as_str).filter(|pin| valid_pin(pin)) {
        return Ok(pin.to_owned());
    }
    prompt_pin()?.filter(|pin| valid_pin(pin))
        .ok_or_else(|| CaduceusError::bad_request("exousia-pin-required"))
}

fn attend(body: &mut Value) -> Result<(), CaduceusError> {
    let pin = pin_for(body)?;
    let object = body.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?;
    let flags = object.entry("flags").or_insert_with(|| json!({}));
    let flags = flags.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?;
    let exousia = flags.entry("exousia").or_insert_with(|| json!({}));
    exousia.as_object_mut().ok_or_else(|| CaduceusError::bad_request("caduceus-cli-envelope-invalid"))?.insert("pin".into(), Value::String(pin));
    Ok(())
}
pub(crate) fn parse_input(bytes: Option<&[u8]>) -> Result<Value, CaduceusError> {
    match bytes {
        None => Ok(json!({})),
        Some(bytes) => {
            let value: Value = serde_json::from_slice(bytes).map_err(|error| CaduceusError::bad_request("caduceus-cli-envelope-invalid").caused_by(error))?;
            if !value.is_object() { return Err(CaduceusError::bad_request("caduceus-cli-envelope-invalid")); }
            Ok(value)
        }
    }
}

fn exchange(method: &str, path: &str, body: &[u8], timeout: Duration, attendance: Option<(&str, &str)>) -> Result<(u16, Bytes), CaduceusError> {
    exchange_as(method, path, body, "application/json", timeout, attendance)
}

fn exchange_as(method: &str, path: &str, body: &[u8], content_type: &str, timeout: Duration, attendance: Option<(&str, &str)>) -> Result<(u16, Bytes), CaduceusError> {
    exchange_bounded(method, path, body, content_type, timeout, attendance, RESPONSE_LIMIT, &mut false)
}

// The caller may fall back to another transport only before any request can
// have reached the daemon. Share Hyper's framing and the same whole-call bound.
pub(crate) fn exchange_unix(
    method: &str, path: &str, body: &[u8], timeout: Duration, reply_limit: usize, dispatch_started: &mut bool,
) -> Result<(u16, Bytes), CaduceusError> {
    exchange_bounded(method, path, body, "application/json", timeout, None, reply_limit, dispatch_started)
}

fn exchange_bounded(
    method: &str, path: &str, body: &[u8], content_type: &str, timeout: Duration,
    attendance: Option<(&str, &str)>, reply_limit: usize, dispatch_started: &mut bool,
) -> Result<(u16, Bytes), CaduceusError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    runtime.block_on(async {
        tokio::time::timeout(timeout, exchange_http1(method, path, body, content_type, attendance, reply_limit, dispatch_started))
            .await
            .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?
    })
}

async fn exchange_http1(
    method: &str, path: &str, body: &[u8], content_type: &str, attendance: Option<(&str, &str)>,
    reply_limit: usize, dispatch_started: &mut bool,
) -> Result<(u16, Bytes), CaduceusError> {
    let path_socket = std::env::var_os("CADUCEUS_STAFF_SOCKET")
        .unwrap_or_else(|| paths::STAFF_SOCKET.into());
    let stream = UnixStream::connect(path_socket)
        .await
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close");
    if let Some((document, token)) = attendance {
        request = request.header("x-caduceus-document", document)
            .header("x-caduceus-attendance", token);
    }
    let request = request.body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| CaduceusError::unavailable("caduceus-serve-unavailable").caused_by(error))?;
    *dispatch_started = true;
    let response = async move {
        let reply = sender.send_request(request).await.map_err(|error| {
            if error.is_parse() || error.is_incomplete_message() {
                CaduceusError::bad_gateway("caduceus-serve-response-invalid").caused_by(error)
            } else {
                CaduceusError::unavailable("caduceus-serve-unavailable")
            }
        })?;
        let status = reply.status().as_u16();
        let body = Limited::new(reply.into_body(), reply_limit)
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
                "first_missing_signal": signal, "door_signal": signal,
                "stop": {"noun": noun, "verb": verb},
                "observed": {"words": walked, "walked": walked, "stopped_at": "exchange"},
                "could_change_to": null,
                "attempt": {"attempted": true, "step": "exchange"},
                "final_receipt": {"ok": false, "first_missing_signal": signal}
            }));
            1
        }
        Ok((status, body)) => {
            let receipt: Option<Value> = serde_json::from_slice(&body).ok();
            let ok = receipt.as_ref().is_some_and(|value| {
                let envelope = matches!(value["schema"].as_str(),
                    Some("caduceus.staff.receipt.v1" | "caduceus.chord.receipt.v1"));
                (!envelope || value["ok"] == true)
                    && !["/ok", "/success", "/converged", "/receiptPayload/ok",
                         "/receiptPayload/success", "/receiptPayload/converged"]
                        .iter().any(|pointer| value.pointer(pointer) == Some(&Value::Bool(false)))
            });
            let mut stdout = io::stdout().lock();
            if stdout.write_all(&body).is_err()
                || (receipt.is_some() && !body.ends_with(b"\n") && stdout.write_all(b"\n").is_err())
            {
                return 1;
            }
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

fn attendance_only(body: &Value) -> bool {
    fn only<'a>(value: &'a Value, key: &str) -> Option<Option<&'a Value>> {
        let fields = value.as_object()?;
        if fields.is_empty() { Some(None) }
        else if fields.len() == 1 { fields.get(key).map(Some) }
        else { None }
    }
    match only(body, "flags") {
        Some(None) => true,
        Some(Some(flags)) => match only(flags, "exousia") {
            Some(None) => true,
            Some(Some(exousia)) => only(exousia, "pin").is_some(),
            None => false,
        },
        None => false,
    }
}

fn bodyless_exchange(method: &str, path: &str, pin: &str, timeout: Duration) -> Result<(u16, Bytes), CaduceusError> {
    ephemeral_exchange(pin, |attendance| exchange(method, path, &[], timeout, Some(attendance)))
}

fn ephemeral_exchange(pin: &str, request: impl FnOnce((&str, &str)) -> Result<(u16, Bytes), CaduceusError>) -> Result<(u16, Bytes), CaduceusError> {
    let document = format!("cli-ephemeral-{}", uuid::Uuid::new_v4());
    let open = json!({"documentId": document, "documentIncarnation": document, "pin": pin}).to_string();
    let reply = exchange("POST", OPEN_ATTENDANCE, open.as_bytes(), ATTENDANCE_DEADLINE, None);
    drop(open);
    let (status, bytes) = reply?;
    let invalid = || CaduceusError::bad_gateway("caduceus-serve-response-invalid");
    let opened: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let accepted = (200..300).contains(&status) && opened.get("ok") == Some(&Value::Bool(true));
    let token = opened.get("attendance").and_then(Value::as_str).filter(|token| !token.is_empty());
    let Some(token) = token else {
        if opened.get("attendance").is_none()
            && (!(200..300).contains(&status) || opened.get("ok") == Some(&Value::Bool(false)))
        {
            return Ok((status, bytes));
        }
        return Err(invalid());
    };

    // A recoverable token must be invalidated even if the open verdict is
    // inconsistent or the target fails. Never return a token-bearing reply.
    let result = if accepted {
        request((&document, token))
    } else {
        Err(invalid())
    };
    let invalidate = json!({"attendance": token, "documentId": document, "documentIncarnation": document}).to_string();
    let unconfirmed = || CaduceusError::bad_gateway("caduceus-attendance-invalidation-unconfirmed");
    let cleanup = exchange("POST", INVALIDATE_ATTENDANCE, invalidate.as_bytes(), ATTENDANCE_DEADLINE, None)
        .map_err(|error| unconfirmed().caused_by(error))
        .and_then(|(status, bytes)| {
            if (200..300).contains(&status) && serde_json::from_slice::<Value>(&bytes)
                .is_ok_and(|reply| reply.get("ok") == Some(&Value::Bool(true)))
            {
                Ok(())
            } else {
                Err(unconfirmed())
            }
        });
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => Err(error.caused_by(cleanup)),
        (_, Err(cleanup)) => Err(cleanup),
        (result, Ok(())) => result,
    }
}

fn hyalos_read_waived(namespace: &str) -> bool {
    // Same three native Hyalos read seats waived by the Unix admission gate.
    matches!(namespace,
        "appliance/hyalos-appliance-log/read-the-appliance-log-level"
        | "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit"
        | "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok"
    )
}

fn root_pin_reset_waived(namespace: &str) -> bool {
    namespace == "appliance/exousia-attendance/reset-the-household-pin-to-the-factory-default"
        && crate::shared::os::effective_uid() == 0
}

/// Speak the universal door's request without altering the legacy clients.
pub(super) fn one_name(namespace: &str, path: &str, declaration: &Value, exousia: bool, binding: Option<(&str, &str)>) -> i32 {
    let payload = binding.map(|(field, word)| [(field.to_owned(), json!(word))].into_iter().collect());
    seated_request(namespace, path, declaration, exousia, payload)
}

pub(super) fn config_write(namespace: &str, path: &str, declaration: &Value, payload: serde_json::Map<String, Value>) -> i32 {
    seated_request(namespace, path, declaration, true, Some(payload))
}

fn seated_request(namespace: &str, path: &str, declaration: &Value, exousia: bool, payload: Option<serde_json::Map<String, Value>>) -> i32 {
    let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
    let walked: Vec<&str> = namespace.split('/').collect();
    let no_body = matches!(declaration.get("body").and_then(Value::as_str), Some("none" | "forbidden"));
    let raw_body = declaration["body"] == "raw";
    if (no_body || raw_body) && payload.is_some() {
        return refusal("caduceus-cli-arguments-invalid", noun, verb, &walked, "input", "positional-needs-body", Value::Null);
    }
    let root_pin_reset = root_pin_reset_waived(namespace);
    let required = if exousia && !hyalos_read_waived(namespace) && !root_pin_reset {
        match pin_required() {
            Ok(required) => required,
            Err(error) => return refusal(error.signal(), noun, verb, &walked, "pin", "pin-posture", Value::Null),
        }
    } else { false };
    let envelope_refused = || input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse");
    let mut seconds = declaration.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).max(30);
    if let Some(stages) = declaration.get("serve").and_then(Value::as_array) {
        for stage in stages { seconds = seconds.max(stage.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(0)); }
    }
    let method = declaration.get("http_method").and_then(Value::as_str).unwrap_or("POST").to_ascii_uppercase();
    let timeout = Duration::from_secs(seconds.saturating_add(30));
    let pin_refused = |error: CaduceusError| refusal(error.signal(), noun, verb, &walked, "pin", "pin-prompt", Value::Null);

    if no_body && !required {
        return output(exchange(&method, path, &[], timeout, None), noun, verb, &walked);
    }
    if raw_body {
        // Raw stdin belongs solely to the body. A PIN, if required by a raw
        // door, must come from the terminal and use header attendance.
        let pin = if required {
            match pin_for(&Value::Null) { Ok(pin) => Some(pin), Err(error) => return pin_refused(error) }
        } else { None };
        let limit = declaration["raw_body_limit"].as_u64().unwrap_or(INPUT_LIMIT);
        let bytes = match bounded_input(false, limit) {
            Ok(bytes) => bytes.unwrap_or_default(),
            Err(error) => return refusal(error.signal(), noun, verb, &walked, "input", "input-read", json!({"raw_body_limit": limit})),
        };
        let reply = match pin {
            Some(pin) => ephemeral_exchange(&pin, |attendance| {
                exchange_as(&method, path, &bytes, "application/octet-stream", timeout, Some(attendance))
            }),
            None => exchange_as(&method, path, &bytes, "application/octet-stream", timeout, None),
        };
        return output(reply, noun, verb, &walked);
    }
    let raw = match attendance_input() {
        Ok(raw) => raw,
        Err(error) => return input_refusal(error.signal(), noun, verb, &walked, "input-read"),
    };
    if no_body {
        let value = match parse_input(raw.as_deref()) {
            Ok(value) if attendance_only(&value) => value,
            _ => return envelope_refused(),
        };
        let pin = match pin_for(&value) { Ok(pin) => pin, Err(error) => return pin_refused(error) };
        return output(bodyless_exchange(&method, path, &pin, timeout), noun, verb, &walked);
    }
    let mut raw = raw.unwrap_or_default();
    if !no_body {
        let mut value = match parse_input((!raw.is_empty()).then_some(raw.as_slice())) {
            Ok(value) => value,
            Err(_) => return envelope_refused(),
        };
        let bound = payload.is_some();
        if let Some(payload) = payload {
            // Positional input is the payload; piped JSON may supply only
            // the Exousia carrier, never a second payload or dry-run flag.
            let Some(object) = value.as_object_mut() else {
                return input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse");
            };
            let flags_valid = object.get("flags").is_none_or(|flags| {
                flags.as_object().is_some_and(|flags| flags.keys().all(|key| key == "exousia"))
            });
            if object.keys().any(|key| key != "flags") || !flags_valid || payload.contains_key("flags") {
                return input_refusal("caduceus-cli-envelope-invalid", noun, verb, &walked, "envelope-parse");
            }
            object.extend(payload);
        }
        if required {
            if let Err(error) = attend(&mut value) { return pin_refused(error); }
        }
        if bound || required || (root_pin_reset && raw.is_empty()) {
            raw = value.to_string().into_bytes();
        }
    }
    output(exchange(&method, path, &raw, timeout, None), noun, verb, &walked)
}

fn mutation(path: &str, mut value: Value, original: Option<Vec<u8>>, timeout: Duration, noun: &str, verb: &str, walked: &[&str]) -> i32 {
    let required = match pin_required() {
        Ok(required) => required,
        Err(error) => return refusal(error.signal(), noun, verb, walked, "pin", "pin-posture", Value::Null),
    };
    if let Err(signal) = if required { attend(&mut value) } else { Ok(()) } {
        if signal.signal() == "caduceus-cli-envelope-invalid" {
            return input_refusal(signal.signal(), noun, verb, walked, "envelope-parse");
        }
        let could_change_to = if signal.signal() == "exousia-pin-invalid" { json!({"pin": "typed at the terminal prompt; UTF-8; at most 512 bytes"}) } else { Value::Null };
        return refusal(signal.signal(), noun, verb, walked, "pin", "pin-prompt", could_change_to);
    }
    let body = if required { value.to_string().into_bytes() } else { original.unwrap_or_else(|| value.to_string().into_bytes()) };
    output(exchange("POST", path, &body, timeout, None), noun, verb, walked)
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
        [verb] if verb == "list" => output(exchange("POST", "/api/v1/appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs", b"{}", Duration::from_secs(300), None), "pid2", "list", &["list"]),
        [verb, id] if verb == "status" => output(exchange("POST", "/api/v1/appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id", json!({"id": id}).to_string().as_bytes(), Duration::from_secs(300), None), "pid2", "status", &["status"]),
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
