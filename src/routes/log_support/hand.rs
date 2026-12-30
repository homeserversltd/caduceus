//! Native argument verbs are clients of the same Hyalos doors as the face.
use crate::cli::{attendance_input, parse_input, pin_for, pin_required};
use crate::shared::{hyalos, paths};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const REPLY_LIMIT: u64 = 16 * 1024;
const SOCKET_UNAVAILABLE: &str = "caduceus-serve-unavailable";

fn ask(
    method: &str, path: &str, mut body: Value, require_pin: bool, dispatch_started: &mut bool,
) -> Result<bool, String> {
    // This read chooses the carrier only. Serve owns admission.
    if require_pin && pin_required().map_err(|error| error.signal().to_owned())? {
        let raw = attendance_input().map_err(|error| error.signal().to_owned())?;
        let supplied = parse_input(raw.as_deref()).map_err(|error| error.signal().to_owned())?;
        // Stdin provides attendance only, never arguments for the native verb.
        let pin = pin_for(&supplied).map_err(|error| error.signal().to_owned())?;
        body["flags"]["exousia"] = json!({"pin": pin});
    }
    let body = body.to_string();
    let socket = std::env::var_os("CADUCEUS_STAFF_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(paths::STAFF_SOCKET));
    let mut stream = UnixStream::connect(socket).map_err(|_| SOCKET_UNAVAILABLE)?;
    let timeout = Some(Duration::from_secs(300));
    stream.set_read_timeout(timeout).map_err(|_| SOCKET_UNAVAILABLE)?;
    stream.set_write_timeout(timeout).map_err(|_| SOCKET_UNAVAILABLE)?;
    // Once writing starts, a transport failure no longer proves that nothing ran.
    *dispatch_started = true;
    write!(stream, "{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .map_err(|_| SOCKET_UNAVAILABLE)?;
    drop(body);
    let mut response = Vec::new();
    stream.take(REPLY_LIMIT + 1).read_to_end(&mut response).map_err(|_| SOCKET_UNAVAILABLE)?;
    if response.len() as u64 > REPLY_LIMIT { return Err("caduceus-serve-response-too-large".into()); }
    let invalid = "caduceus-serve-response-invalid";
    let split = response.windows(4).position(|w| w == b"\r\n\r\n").ok_or(invalid)?;
    let headers = std::str::from_utf8(&response[..split]).map_err(|_| invalid)?;
    let status: u16 = headers.lines().next().and_then(|line| line.split_whitespace().nth(1))
        .and_then(|word| word.parse().ok()).ok_or(invalid)?;
    let bytes = &response[split + 4..];
    let reply: Value = serde_json::from_slice(bytes).map_err(|_| invalid)?;
    let ok = reply["ok"].as_bool().ok_or(invalid)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes).and_then(|_| stdout.write_all(b"\n"))
        .map_err(|_| "caduceus-cli-stdout-unavailable")?;
    Ok((200..300).contains(&status) && ok)
}

pub(crate) fn command(
    verb: &str, method: &str, path: &str, request: Result<Value, &'static str>, require_pin: bool,
) -> i32 {
    let mut dispatch_started = false;
    match request.map_err(str::to_owned).and_then(|body| ask(method, path, body, require_pin, &mut dispatch_started)) {
        Ok(ok) => i32::from(!ok),
        Err(signal) => {
            let attempted = (!dispatch_started).then_some(false);
            println!(
                "{}",
                super::stamp_refusal(verb, hyalos::door_error(&signal), attempted)
            );
            if signal == "exousia-pin-required" { 2 } else { 1 }
        }
    }
}
