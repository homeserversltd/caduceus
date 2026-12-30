//! Native argument verbs are clients of the same Hyalos doors as the face.
use crate::cli::{attendance_input, cli_staff::exchange_unix, parse_input, pin_for, pin_required};
use crate::shared::hyalos;
use serde_json::{json, Value};
use std::io::{self, Write};
use std::time::Duration;

const REPLY_LIMIT: usize = 16 * 1024;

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
    let (status, bytes) = exchange_unix(
        method, path, body.as_bytes(), Duration::from_secs(300), REPLY_LIMIT, dispatch_started,
    ).map_err(|error| error.signal().to_owned())?;
    let invalid = "caduceus-serve-response-invalid";
    let reply: Value = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
    let ok = reply["ok"].as_bool().ok_or(invalid)?;
    let mut stdout = io::stdout().lock();
    let output = (|| -> io::Result<()> {
        stdout.write_all(&bytes)?;
        if !bytes.ends_with(b"\n") { stdout.write_all(b"\n")?; }
        Ok(())
    })();
    output.map_err(|_| "caduceus-cli-stdout-unavailable")?;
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
            let mut refusal = hyalos::door_error(&signal);
            refusal["next_commands"] = json!([format!("caduceus hyalos {verb} --help")]);
            println!(
                "{}",
                super::stamp_refusal(verb, refusal, attempted)
            );
            if signal == "exousia-pin-required" { 2 } else { 1 }
        }
    }
}
