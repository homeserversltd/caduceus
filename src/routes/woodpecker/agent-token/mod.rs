use axum::{
    extract::rejection::JsonRejection,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const LIMIT: usize = 64 * 1024;
const TOKEN_LIMIT: usize = 256;

// Secret-bearing allocations used for the crossing are wiped on every exit.
struct Secret(Vec<u8>);
impl Drop for Secret {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

fn refusal(signal: &'static str) -> Value {
    json!({"ok": false, "firstMissingSignal": signal})
}

fn request(mut body: Value) -> Result<(Secret, Secret), &'static str> {
    let token = body.as_object_mut().and_then(|body| body.remove("token"));
    let Some(Value::String(token)) = token else {
        return Err("woodpecker-agent-token-request-invalid");
    };
    let secret = Secret(token.into_bytes());
    if crate::protocol::selected::selected_declaration("woodpecker/agent-token").is_none() {
        return Err("caduceus-public-action-not-allowed");
    }
    if secret.0.is_empty() || secret.0.len() > TOKEN_LIMIT || secret.0.contains(&0) {
        return Err("woodpecker-agent-token-request-invalid");
    }
    let envelope = crate::gate::snake::crossing_envelope("woodpecker/agent-token", &json!({}));
    let (mut envelope, raw) = crate::gate::snake::prepare_envelope(&envelope)
        .map_err(|_| "woodpecker-agent-token-request-invalid")?;
    let fields = envelope.as_object_mut().ok_or("woodpecker-agent-token-request-invalid")?;
    fields.remove("payload");
    let token = std::str::from_utf8(&secret.0)
        .map_err(|_| "woodpecker-agent-token-request-invalid")?;
    #[derive(serde::Serialize)]
    struct Payload<'a> { token: &'a str }
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        #[serde(flatten)]
        fields: &'a serde_json::Map<String, Value>,
        payload: Payload<'a>,
    }
    // raw already includes an empty payload. Six bytes per secret byte and
    // the field-name allowance cover every JSON escape before the first write.
    let mut input = Secret(Vec::with_capacity(raw.len() + secret.0.len() * 6 + 13));
    serde_json::to_writer(&mut input.0, &Envelope { fields, payload: Payload { token } })
        .map_err(|_| "woodpecker-agent-token-request-invalid")?;
    Ok((secret, input))
}

fn project(value: Value, exited_ok: bool, secret: &Secret) -> Result<Value, &'static str> {
    let object = value.as_object().ok_or("woodpecker-agent-token-staff-receipt-invalid")?;
    let mut result = serde_json::Map::new();
    if let Some(ok) = object.get("ok").and_then(Value::as_bool) {
        result.insert("ok".into(), json!(ok && exited_ok));
    } else {
        return Err("woodpecker-agent-token-staff-receipt-invalid");
    }
    if let Some(restarted) = object.get("restarted") {
        if !restarted.is_boolean() {
            return Err("woodpecker-agent-token-staff-receipt-invalid");
        }
        result.insert("restarted".into(), restarted.clone());
    }
    if let Some(signal) = object.get("firstMissingSignal") {
        if !signal.is_null() {
            let signal = signal.as_str().ok_or("woodpecker-agent-token-staff-receipt-invalid")?;
            if signal.len() > 160
                || !(signal == "none" || signal.starts_with("woodpecker-"))
                || !signal.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
                || signal.as_bytes().windows(secret.0.len()).any(|bytes| bytes == secret.0)
            {
                return Err("woodpecker-agent-token-staff-receipt-invalid");
            }
        }
        result.insert("firstMissingSignal".into(), signal.clone());
    }
    if !exited_ok {
        result.insert("ok".into(), json!(false));
        if !result.get("firstMissingSignal").is_some_and(|v| v.as_str().is_some_and(|s| s != "none")) {
            result.insert("firstMissingSignal".into(), json!("woodpecker-agent-token-staff-refused"));
        }
    }
    Ok(Value::Object(result))
}

async fn invoke(secret: Secret, input: Secret) -> Result<Value, &'static str> {
    let mut command = crate::gate::snake::staff_command();
    use crate::shared::command::{run_async, RunError, Stream};
    command.args(["woodpecker", "agent-token"]);
    let output = run_async(command, Some(&input.0), Instant::now() + Duration::from_secs(60),
        Stream::Sensitive(LIMIT), Stream::Discard, None).await.map_err(|error| match error {
            RunError::Spawn(_) => "woodpecker-agent-token-staff-unavailable",
            _ => "woodpecker-agent-token-staff-timeout",
        })?;
    let status = output.status;
    let written = output.stdin;
    let bytes = output.stdout.map_err(|_| "woodpecker-agent-token-staff-output-invalid")?;
    if bytes.truncated() { return Err("woodpecker-agent-token-staff-output-too-large"); }
    let value = serde_json::from_slice(bytes.as_bytes()).map_err(|_| "woodpecker-agent-token-staff-receipt-invalid")?;
    if !crate::protocol::schema::bound(&value, "woodpecker/agent-token") {
        return Err("woodpecker-agent-token-staff-receipt-invalid");
    }
    let value = project(value, status.success(), &secret)?;
    if written.is_err() && status.success() { return Err("woodpecker-agent-token-staff-stdin-failed"); }
    Ok(value)
}

async fn set(body: Result<Json<Value>, JsonRejection>) -> Response {
    let result = match body {
        Ok(Json(body)) => match request(body) {
            Ok((secret, input)) => match tokio::spawn(invoke(secret, input)).await {
                Ok(Ok(value)) => value,
                Ok(Err(signal)) => refusal(signal),
                Err(_) => refusal("woodpecker-agent-token-staff-task-failed"),
            },
            Err(signal) => refusal(signal),
        },
        Err(_) => refusal("woodpecker-agent-token-request-invalid"),
    };
    let status = if result["ok"] == true { StatusCode::OK }
        else if result["firstMissingSignal"] == "woodpecker-agent-token-request-invalid" { StatusCode::BAD_REQUEST }
        else if result["firstMissingSignal"] == "caduceus-public-action-not-allowed" { StatusCode::FORBIDDEN }
        else { StatusCode::SERVICE_UNAVAILABLE };
    (status, Json(result)).into_response()
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/woodpecker/agent-token", axum::routing::post(set))
}
