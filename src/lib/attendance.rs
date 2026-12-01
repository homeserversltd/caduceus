use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const ATTENDANCE_INACTIVITY_LIMIT: Duration = Duration::from_secs(15 * 60);

pub fn inactivity_limit_seconds() -> u64 {
    ATTENDANCE_INACTIVITY_LIMIT.as_secs()
}

const AGENT_SERVICE_DOCUMENT_TARGETS: &[(&str, &str)] = &[
    ("status", "/api/v1/appliance/service/{service}/status"),
    ("start", "/api/v1/appliance/service/{service}/start"),
    ("stop", "/api/v1/appliance/service/{service}/stop"),
    ("restart", "/api/v1/appliance/service/{service}/restart"),
    ("enable", "/api/v1/appliance/service/{service}/enable"),
    ("disable", "/api/v1/appliance/service/{service}/disable"),
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttendanceOrigin {
    BrowserUnix,
    DirectPin,
    AgentPin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Attendance {
    document_id: String,
    document_incarnation: String,
    origin: AttendanceOrigin,
    created_at: Instant,
    last_touch: Instant,
}

#[derive(Default)]
struct AttendanceState {
    current: HashMap<String, Attendance>,
}

static STATE: OnceLock<Mutex<AttendanceState>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn state() -> &'static Mutex<AttendanceState> {
    STATE.get_or_init(|| Mutex::new(AttendanceState::default()))
}

fn expired(attendance: &Attendance, now: Instant) -> bool {
    let last_touch = attendance.last_touch.max(attendance.created_at);
    now.saturating_duration_since(last_touch) >= ATTENDANCE_INACTIVITY_LIMIT
}

fn evict_expired(current: &mut HashMap<String, Attendance>, now: Instant) {
    current.retain(|_, attendance| !expired(attendance, now));
}

pub(crate) fn text(body: &Value, field: &str) -> Result<String, String> {
    let value = body
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 512)
        .ok_or_else(|| format!("caduceus-attendance-{field}-missing"))?;
    Ok(value.to_string())
}

fn envelope(ok: bool, code: &'static str) -> Value {
    json!({
        "schema": "caduceus.attendance.v1",
        "ok": ok,
        "code": code,
        "firstMissingSignal": if ok { "none" } else { code },
    })
}

/// Interpret the household switch for all administrative readers.
fn pin_mode_value() -> Result<Option<bool>, String> {
    let path = crate::shared::config::path("/etc/appliance/config.json");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match fs::symlink_metadata(&path) {
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Err("exousia-config-unreadable".into()),
            };
        }
        Err(_) => return Err("exousia-config-unreadable".into()),
    };
    let document: Value = serde_json::from_str(&text)
        .map_err(|_| "exousia-config-unreadable".to_string())?;
    match document.pointer("/global/admin/pin_required") {
        None => Ok(None),
        Some(value) => value.as_bool().map(Some).ok_or_else(|| "exousia-config-unreadable".into()),
    }
}

pub(crate) fn pin_mode_checked() -> Result<bool, String> {
    pin_mode_value().map(|value| value.unwrap_or(false))
}

pub(crate) fn pin_mode_read() -> Result<bool, String> {
    // Existing callers treat Err as false; project untrusted state as required,
    // but preserve their readability indication for absent files and keys.
    match pin_mode_value() {
        Err(_) => Ok(true),
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err("caduceus-access-pin-mode-unreadable".into()),
    }
}

pub fn pin_mode_json() -> Value {
    let mode = pin_mode_checked();
    let pin_required = mode.as_ref().copied().unwrap_or(true);
    json!({
        "schema": "caduceus.access.pin.mode.v1",
        "ok": true,
        "pin_required": pin_required,
        "firstMissingSignal": mode.err().unwrap_or_else(|| "none".to_string()),
    })
}

pub fn set_pin_mode_json(body: &Value) -> Result<Value, String> {
    let object = body
        .as_object()
        .filter(|object| object.len() == 1)
        .ok_or_else(|| "caduceus-access-pin-mode-invalid".to_string())?;
    let pin_required = object
        .get("pin_required")
        .and_then(Value::as_bool)
        .ok_or_else(|| "caduceus-access-pin-mode-invalid".to_string())?;
    crate::shared::config::patch_json(json!({
        "global": {"admin": {"pin_required": pin_required}}
    }))
    .map_err(|_| "caduceus-access-pin-mode-unavailable".to_string())?;
    Ok(pin_mode_json())
}

pub fn sudo_mode_json() -> Value {
    let passwordless_sudo = crate::shared::config::get_json("global.admin.passwordless_sudo")
        .ok()
        .and_then(|value| value.get("value").and_then(Value::as_bool))
        .unwrap_or(false);
    json!({
        "schema": "caduceus.access.sudo.mode.v1",
        "ok": true,
        "passwordless_sudo": passwordless_sudo,
        "firstMissingSignal": "none",
    })
}

fn sudo_mode_refusal(mut receipt: Value, signal: &str) -> (bool, Value) {
    receipt
        .as_object_mut()
        .expect("staff receipt is an object")
        .entry("doorSignal")
        .or_insert_with(|| json!(signal));
    (false, receipt)
}

pub fn set_sudo_mode_json(body: &Value) -> Result<(bool, Value), String> {
    let object = body
        .as_object()
        .filter(|object| object.len() == 1)
        .ok_or_else(|| "caduceus-access-sudo-mode-invalid".to_string())?;
    let passwordless_sudo = object
        .get("passwordless_sudo")
        .and_then(Value::as_bool)
        .ok_or_else(|| "caduceus-access-sudo-mode-invalid".to_string())?;
    crate::shared::config::patch_json(json!({
        "global": {"admin": {"passwordless_sudo": passwordless_sudo}}
    }))
    .map_err(|_| "caduceus-access-sudo-mode-unavailable".to_string())?;

    // Keep the local switch even when the staff band refuses; the next POST retries it.
    let band = "appliance/sudo-passwordless";
    let envelope = json!({
        "schema": crate::protocol::SCHEMA_ID,
        "intent_id": format!("caduceus-{band}"),
        "transition": band,
        "origin_of_intent": "near",
        "payload": {"passwordless": passwordless_sudo},
    });
    let wrapper = crate::gate::snake::run(band, &envelope)?;
    const DESYNC: &str = "caduceus-schema-desync";
    let binding = |received: Option<&Value>| {
        json!({"expectedStop": band, "receivedStop": received})
    };
    let Some(mut receipt) = wrapper
        .get("receiptPayload")
        .filter(|value| value.is_object())
        .cloned()
    else {
        // No stop receipt to pass through. Do not echo arbitrary child stdout.
        let refusal = json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "access/sudo", "verb": "mode"},
            "ok": false,
            "observed": null,
            "could_change_to": null,
            "attempt": {"attempted": true},
            "final_receipt": {"ok": false, "firstMissingSignal": DESYNC},
            "firstMissingSignal": DESYNC,
            "sudoMode": binding(None),
        });
        return Ok(sudo_mode_refusal(refusal, DESYNC));
    };

    if !crate::routes::leaf_schema::bound(&receipt, band) {
        let mismatch = binding(receipt.get("stop"));
        receipt
            .as_object_mut()
            .expect("staff receipt is an object")
            .entry("sudoMode")
            .or_insert(mismatch);
        return Ok(sudo_mode_refusal(receipt, DESYNC));
    }
    if wrapper.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("ok").and_then(Value::as_bool) != Some(true)
    {
        let signal = wrapper
            .get("firstMissingSignal")
            .and_then(Value::as_str)
            .filter(|signal| !signal.is_empty() && *signal != "none")
            .unwrap_or("caduceus-sudo-passwordless-result-unobserved");
        return Ok(sudo_mode_refusal(receipt, signal));
    }

    let verdict = (|| {
        let echoed_passwordless = receipt
            .get("passwordless")
            .and_then(Value::as_bool)
            .ok_or("caduceus-sudo-passwordless-switch-unobserved")?;
        if echoed_passwordless != passwordless_sudo {
            return Err("caduceus-sudo-passwordless-switch-mismatch");
        }
        let fragment_present = receipt
            .get("fragment_present")
            .and_then(Value::as_bool)
            .ok_or("caduceus-sudo-passwordless-fragment-presence-unobserved")?;
        if fragment_present != passwordless_sudo {
            return Err("caduceus-sudo-passwordless-fragment-presence-mismatch");
        }
        let changed = receipt
            .get("changed")
            .and_then(Value::as_bool)
            .ok_or("caduceus-sudo-passwordless-change-unobserved")?;
        Ok(json!({
            "passwordless_sudo": passwordless_sudo,
            "fragment_present": fragment_present,
            "changed": changed,
        }))
    })();
    let verdict = match verdict {
        Ok(verdict) => verdict,
        Err(signal) => return Ok(sudo_mode_refusal(receipt, signal)),
    };
    let object = receipt.as_object_mut().expect("staff receipt is an object");
    if object.contains_key("sudoMode") || object.contains_key("doorSignal") {
        return Ok(sudo_mode_refusal(
            receipt,
            "caduceus-sudo-mode-projection-collision",
        ));
    }
    object.insert("sudoMode".into(), verdict);
    Ok((true, receipt))
}

const PIN_NOT_PROVISIONED: &str = "exousia-pin-not-yet-provisioned";
const PIN_DEFAULT_RESET_FAILED: &str = "exousia-pin-default-reset-failed";

/// Read the live PIN seat for each operation; never cache or delegate verification.
fn configured_pin() -> Result<String, String> {
    pin_mode_checked()?;
    let value = crate::shared::config::get_json("global.admin.pin")
        .map_err(|_| PIN_NOT_PROVISIONED.to_string())?;
    value
        .get("value")
        .and_then(Value::as_str)
        .filter(|pin| !pin.is_empty() && pin.len() <= 512)
        .map(str::to_string)
        .ok_or_else(|| PIN_NOT_PROVISIONED.to_string())
}

fn pin_matches(pin: &str) -> Result<bool, String> {
    if pin == crate::gate::ADMINISTRATIVE_PIN_REDACTED {
        return Err("exousia-pin-required".to_string());
    }
    Ok(pin == configured_pin()?)
}

/// Startup posture is the live config seat, independent of staff or signer material.
pub fn bind() {
    let (posture, signal) = if configured_pin().is_ok() {
        ("BOUND", "none")
    } else {
        ("UNBOUND", PIN_NOT_PROVISIONED)
    };
    eprintln!(
        "{}",
        json!({
            "event": "caduceus-access-bind",
            "posture": posture,
            "firstMissingSignal": signal,
        })
    );
}

pub(crate) fn verify_administrative_pin(pin: &str) -> Result<(), String> {
    if pin.is_empty() || pin.len() > 512 {
        return Err("exousia-pin-required".to_string());
    }
    if pin_matches(pin)? {
        Ok(())
    } else {
        Err("exousia-pin-wrong".to_string())
    }
}

fn open_verified_json(body: &Value, origin: AttendanceOrigin) -> Result<Value, String> {
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let pin = text(body, "pin").map_err(|_| "exousia-pin-required".to_string())?;
    if !pin_matches(&pin)? {
        return Ok(envelope(false, "exousia-pin-wrong"));
    }
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    evict_expired(&mut guard.current, now);
    let attendance = format!("attendance-{}", NEXT_ID.fetch_add(1, Ordering::Relaxed));
    guard.current.insert(
        attendance.clone(),
        Attendance {
            document_id: document_id.clone(),
            document_incarnation: document_incarnation.clone(),
            origin,
            created_at: now,
            last_touch: now,
        },
    );
    let mut result = envelope(true, "none");
    result["attendance"] = Value::String(attendance);
    result["documentId"] = Value::String(document_id);
    result["documentIncarnation"] = Value::String(document_incarnation);
    Ok(result)
}

pub fn open_json(body: &Value) -> Result<Value, String> {
    open_verified_json(body, AttendanceOrigin::DirectPin)
}

fn agent_target(body: &Value) -> Result<(String, String, String, String), String> {
    let envelope = crate::protocol::Envelope::parse(body.clone())?;
    if envelope.transition() != "exousia.open" {
        return Err("caduceus-attendance-transition-invalid".to_string());
    }
    let target = body
        .get("target")
        .and_then(Value::as_object)
        .ok_or_else(|| "caduceus-attendance-target-missing".to_string())?;
    let document = target
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| "caduceus-attendance-target-document-missing".to_string())?;
    let service = target
        .get("service")
        .and_then(Value::as_str)
        .filter(|value| crate::routes::control_service::safe_service_name(value))
        .ok_or_else(|| "caduceus-attendance-target-service-invalid".to_string())?;
    let action = target
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "caduceus-attendance-target-action-missing".to_string())?;
    let canonical = AGENT_SERVICE_DOCUMENT_TARGETS
        .iter()
        .find(|(candidate, _)| *candidate == action)
        .map(|(_, document)| *document)
        .ok_or_else(|| "caduceus-attendance-target-action-invalid".to_string())?;
    if document != canonical {
        return Err("caduceus-attendance-target-document-invalid".to_string());
    }
    let pin = body
        .pointer("/flags/exousia/pin")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 512 && *value != crate::gate::ADMINISTRATIVE_PIN_REDACTED
        })
        .ok_or_else(|| "exousia-pin-required".to_string())?;
    Ok((
        document.to_string(),
        service.to_string(),
        action.to_string(),
        pin.to_string(),
    ))
}

pub fn open_request_json(body: &Value) -> Result<Value, String> {
    if body.get("schema").and_then(Value::as_str) == Some("caduceus.staff.v1") {
        let (document, service, action, pin) = agent_target(body)?;
        if !pin_matches(&pin)? {
            return Ok(envelope(false, "exousia-pin-wrong"));
        }
        let now = Instant::now();
        let mut guard = state()
            .lock()
            .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
        evict_expired(&mut guard.current, now);
        let attendance = format!("attendance-{}", NEXT_ID.fetch_add(1, Ordering::Relaxed));
        guard.current.insert(
            attendance.clone(),
            Attendance {
                document_id: document.clone(),
                document_incarnation: document.clone(),
                origin: AttendanceOrigin::AgentPin,
                created_at: now,
                last_touch: now,
            },
        );
        let mut result = envelope(true, "none");
        result["attendance"] = Value::String(attendance);
        result["documentId"] = Value::String(document.clone());
        result["documentIncarnation"] = Value::String(document);
        result["target"] = json!({"service": service, "action": action});
        Ok(result)
    } else {
        open_verified_json(body, AttendanceOrigin::BrowserUnix)
    }
}

pub fn validate_json(body: &Value) -> Result<Value, String> {
    // Validation is observation only: background transport must not renew human activity.
    // Only touch_json advances last_touch.
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    evict_expired(&mut guard.current, Instant::now());
    let Some(current) = guard.current.get(&attendance) else {
        return Ok(envelope(false, "caduceus-attendance-not-current"));
    };
    if current.document_id != document_id || current.document_incarnation != document_incarnation {
        return Ok(envelope(
            false,
            "caduceus-attendance-document-incarnation-mismatch",
        ));
    }
    Ok(envelope(true, "none"))
}

pub fn touch_json(body: &Value) -> Result<Value, String> {
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    evict_expired(&mut guard.current, now);
    let Some(current) = guard.current.get_mut(&attendance) else {
        return Ok(envelope(false, "caduceus-attendance-not-current"));
    };
    if current.document_id != document_id || current.document_incarnation != document_incarnation {
        return Ok(envelope(
            false,
            "caduceus-attendance-document-incarnation-mismatch",
        ));
    }
    current.last_touch = now;
    Ok(envelope(true, "none"))
}

pub fn change_pin_json(body: &Value) -> Result<Value, String> {
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let attendance = text(body, "attendance")?;
    let current_pin = text(body, "currentPin").map_err(|_| "exousia-pin-required".to_string())?;
    let new_pin = text(body, "newPin").map_err(|_| "exousia-pin-new-required".to_string())?;
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    evict_expired(&mut guard.current, now);
    let Some(current) = guard.current.get(&attendance) else {
        return Ok(envelope(false, "caduceus-attendance-not-current"));
    };
    if current.document_id != document_id || current.document_incarnation != document_incarnation {
        return Ok(envelope(
            false,
            "caduceus-attendance-document-incarnation-mismatch",
        ));
    }
    if !pin_matches(&current_pin)? {
        return Ok(envelope(false, "exousia-pin-wrong"));
    }
    if crate::shared::config::set_json("global.admin.pin", Value::String(new_pin)).is_err() {
        return Ok(envelope(false, "caduceus-attendance-change-failed"));
    }

    guard.current.retain(|key, _| key == &attendance);
    if let Some(current) = guard.current.get_mut(&attendance) {
        current.last_touch = now;
    }
    Ok(envelope(true, "none"))
}

fn provisioned_default_pin() -> Result<String, String> {
    let path = crate::shared::config::path("/etc/appliance/config.factory");
    let text = fs::read_to_string(path).map_err(|_| PIN_DEFAULT_RESET_FAILED.to_string())?;
    let document: Value =
        serde_json::from_str(&text).map_err(|_| PIN_DEFAULT_RESET_FAILED.to_string())?;
    document
        .pointer("/global/admin/pin")
        .and_then(Value::as_str)
        .filter(|pin| !pin.is_empty() && pin.len() <= 512)
        .map(str::to_string)
        .ok_or_else(|| PIN_DEFAULT_RESET_FAILED.to_string())
}

pub fn reset_default_pin_json(_body: &Value) -> Result<Value, String> {
    // The request shape remains; the provisioned factory seat is the only reset value.
    let default_pin = provisioned_default_pin()?;
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    crate::shared::config::set_json("global.admin.pin", Value::String(default_pin))
        .map_err(|_| PIN_DEFAULT_RESET_FAILED.to_string())?;
    guard.current.clear();
    Ok(envelope(true, "none"))
}

pub fn invalidate_json(body: &Value) -> Result<Value, String> {
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let mut guard = state()
        .lock()
        .map_err(|_| "caduceus-attendance-unavailable".to_string())?;
    evict_expired(&mut guard.current, Instant::now());
    let Some(current) = guard.current.get(&attendance) else {
        return Ok(envelope(false, "caduceus-attendance-not-current"));
    };
    if current.document_id != document_id || current.document_incarnation != document_incarnation {
        return Ok(envelope(
            false,
            "caduceus-attendance-document-incarnation-mismatch",
        ));
    }
    guard.current.remove(&attendance);
    Ok(envelope(true, "none"))
}

pub fn admits(attendance: &str, document_id: &str, document_incarnation: &str) -> bool {
    state().lock().ok().is_some_and(|mut guard| {
        evict_expired(&mut guard.current, Instant::now());
        guard.current.get(attendance).is_some_and(|current| {
            current.document_id == document_id
                && current.document_incarnation == document_incarnation
        })
    })
}

/// Admit an exact document target for a standalone Caduceus mutation.
/// The attendance was already PIN-verified when opened and remains inactivity-bounded.
pub fn admits_target(attendance: &str, document_id: &str) -> bool {
    state().lock().ok().is_some_and(|mut guard| {
        evict_expired(&mut guard.current, Instant::now());
        guard
            .current
            .get(attendance)
            .is_some_and(|current| current.document_id == document_id)
    })
}

pub fn posture_json() -> Result<Value, String> {
    let bound = configured_pin().is_ok();
    let posture = if bound { "BOUND" } else { "UNBOUND" };
    // These schema fields describe retired signer-derived verifier material and stay false.
    Ok(json!({
        "schema": "caduceus.exousia.posture.v1",
        "ok": true,
        "posture": posture,
        "bound": bound,
        "storedVerifierPresent": false,
        "currentPresent": false,
        "epochMatches": false,
    }))
}

pub fn reset_for_tests() {
    if let Ok(mut guard) = state().lock() {
        guard.current.clear();
    }
}
