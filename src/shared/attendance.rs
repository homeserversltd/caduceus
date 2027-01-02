use crate::shared::paths;
use crate::error::CaduceusError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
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
#[derive(Clone, Debug, PartialEq, Eq)]
struct Attendance {
    document_id: String,
    document_incarnation: String,
    origin: Option<String>,
    created_at: Instant,
    last_touch: Instant,
}

impl Attendance {
    fn origin_matches(&self, origin: Option<&str>) -> bool {
        self.origin.as_deref().is_none_or(|bound| origin == Some(bound))
    }
}

#[derive(Default)]
struct AttendanceState {
    current: HashMap<String, Attendance>,
}

static STATE: OnceLock<Mutex<AttendanceState>> = OnceLock::new();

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

pub(crate) fn text(body: &Value, field: &str) -> Result<String, CaduceusError> {
    let value = body
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 512)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-field-missing").with_wire_message(format!("caduceus-attendance-{field}-missing")))?;
    Ok(value.to_string())
}

fn envelope(ok: bool, code: &'static str) -> Value {
    json!({
        "schema": "caduceus.attendance.v1",
        "ok": ok,
        "code": code,
        "first_missing_signal": (!ok).then_some(code),
    })
}

/// Only an explicit boolean can disable the switch. Missing and unreadable
/// configuration both refuse admission and project as PIN required.
pub(crate) fn pin_mode_checked() -> Result<bool, CaduceusError> {
    read_live_admin_config()?.pin_required()
}

// Request-local snapshot only; never retain PIN or PIN mode across requests.
pub(crate) struct LiveAdminConfig(Value);

pub(crate) fn read_live_admin_config() -> Result<LiveAdminConfig, CaduceusError> {
    let path = crate::shared::config::path(paths::APPLIANCE_CONFIG);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match fs::symlink_metadata(&path) {
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {
                    Err(CaduceusError::unavailable("caduceus-access-pin-mode-unreadable"))
                }
                _ => Err(CaduceusError::unavailable("exousia-config-unreadable")),
            };
        }
        Err(_) => return Err(CaduceusError::unavailable("exousia-config-unreadable")),
    };
    let document: Value = serde_json::from_str(&text)
        .map_err(|error| CaduceusError::unavailable("exousia-config-unreadable").caused_by(error))?;
    Ok(LiveAdminConfig(document))
}

impl LiveAdminConfig {
    pub(crate) fn pin_required(&self) -> Result<bool, CaduceusError> {
        match self.0.pointer("/global/admin/pin_required") {
            None => Err(CaduceusError::unavailable("caduceus-access-pin-mode-unreadable")),
            Some(value) => value.as_bool().ok_or_else(|| CaduceusError::unavailable("exousia-config-unreadable")),
        }
    }
}

pub fn pin_mode_json() -> Value {
    let mode = pin_mode_checked();
    let pin_required = mode.as_ref().copied().unwrap_or(true);
    json!({
        "schema": "caduceus.access.pin.mode.v1",
        "ok": mode.is_ok(),
        "pin_required": pin_required,
        "first_missing_signal": mode.as_ref().err().map(CaduceusError::wire_message),
    })
}

pub fn set_pin_mode_json(body: &Value) -> Result<Value, CaduceusError> {
    let object = body
        .as_object()
        .filter(|object| object.len() == 1)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-access-pin-mode-invalid"))?;
    let pin_required = object
        .get("pin_required")
        .and_then(Value::as_bool)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-access-pin-mode-invalid"))?;
    crate::shared::config::patch_json(json!({
        "global": {"admin": {"pin_required": pin_required}}
    }))
    .map_err(|_| CaduceusError::unavailable("caduceus-access-pin-mode-unavailable"))?;
    Ok(pin_mode_json())
}

const PIN_NOT_PROVISIONED: &str = "exousia-pin-not-yet-provisioned";
const PIN_DEFAULT_RESET_FAILED: &str = "exousia-pin-default-reset-failed";

/// Read the live PIN seat for each operation; never cache or delegate verification.
fn configured_pin() -> Result<String, CaduceusError> {
    let config = read_live_admin_config()?;
    config.pin_required()?;
    config.pin().map(str::to_owned)
}

impl LiveAdminConfig {
    fn pin(&self) -> Result<&str, CaduceusError> {
        // Retain the profile validity check previously made by config::get_json.
        crate::shared::config::resolved_profile()
            .map_err(|_| CaduceusError::unavailable(PIN_NOT_PROVISIONED))?;
        self.0.pointer("/global/admin/pin")
            .and_then(Value::as_str)
            .filter(|pin| !pin.is_empty() && pin.len() <= 512)
            .ok_or_else(|| CaduceusError::unavailable(PIN_NOT_PROVISIONED))
    }

    pub(crate) fn verify_administrative_pin(&self, pin: &str, peer: Option<&str>) -> Result<(), CaduceusError> {
        verify_pin_with(pin, peer, || self.pin().map(str::to_owned))
    }
}

fn pin_matches(pin: &str, configured: impl FnOnce() -> Result<String, CaduceusError>) -> Result<bool, CaduceusError> {
    if pin == crate::protocol::ADMINISTRATIVE_PIN_REDACTED {
        return Err(CaduceusError::unauthorized("exousia-pin-required"));
    }
    let candidate = Sha256::digest(pin.as_bytes());
    let configured = Sha256::digest(configured()?.as_bytes());
    let diff = candidate.iter().zip(configured.iter()).fold(0u8, |diff, (a, b)| diff | (a ^ b));
    Ok(std::hint::black_box(diff) == 0)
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
            "first_missing_signal": (signal != "none").then_some(signal),
        })
    );
}

const FREE_PIN_FAILURES: u8 = 5;
const MAX_PIN_FAILURES: u8 = FREE_PIN_FAILURES + 6;
pub(crate) const PIN_RATE_LIMITED: &str = "exousia-pin-rate-limited";

#[derive(Default)]
struct PinFailures {
    count: u8,
    retry_at: Option<Instant>,
}

pub(crate) fn pin_rate_limited() -> CaduceusError {
    CaduceusError::refusal(axum::http::StatusCode::TOO_MANY_REQUESTS, PIN_RATE_LIMITED)
}

pub(crate) fn pin_matches_for_peer(pin: &str, peer: Option<&str>) -> Result<bool, CaduceusError> {
    pin_matches_for_peer_with(pin, peer, configured_pin)
}

fn pin_matches_for_peer_with(
    pin: &str,
    peer: Option<&str>,
    configured: impl FnOnce() -> Result<String, CaduceusError>,
) -> Result<bool, CaduceusError> {
    let Some(peer) = peer else { return pin_matches(pin, configured); };
    static FAILURES: OnceLock<Mutex<HashMap<String, PinFailures>>> = OnceLock::new();
    let mut peers = FAILURES.get_or_init(|| Mutex::new(HashMap::new())).lock()
        .map_err(|_| CaduceusError::unavailable("exousia-pin-throttle-unavailable"))?;
    // Serialize the cooldown check and attempt so concurrent requests cannot
    // all pass the same peer's admission check before failures are counted.
    if peers.get(peer).and_then(|state| state.retry_at).is_some_and(|retry_at| Instant::now() < retry_at) {
        return Err(pin_rate_limited());
    }
    let matched = pin_matches(pin, configured)?;
    if matched {
        peers.remove(peer);
    } else {
        let state = peers.entry(peer.to_owned()).or_default();
        state.count = (state.count + 1).min(MAX_PIN_FAILURES);
        if state.count > FREE_PIN_FAILURES {
            let seconds = (1u64 << (state.count - FREE_PIN_FAILURES - 1)).min(30);
            state.retry_at = Some(Instant::now() + Duration::from_secs(seconds));
        }
    }
    Ok(matched)
}

pub(crate) fn verify_administrative_pin(pin: &str, peer: Option<&str>) -> Result<(), CaduceusError> {
    verify_pin_with(pin, peer, configured_pin)
}

fn verify_pin_with(
    pin: &str,
    peer: Option<&str>,
    configured: impl FnOnce() -> Result<String, CaduceusError>,
) -> Result<(), CaduceusError> {
    if pin.is_empty() || pin.len() > 512 {
        return Err(CaduceusError::unauthorized("exousia-pin-required"));
    }
    if pin_matches_for_peer_with(pin, peer, configured)? {
        Ok(())
    } else {
        Err(CaduceusError::unauthorized("exousia-pin-wrong"))
    }
}

fn mint_attendance() -> String {
    format!("attendance-{}", uuid::Uuid::new_v4().simple())
}

fn open_verified_json(body: &Value, origin: Option<&str>, peer: Option<&str>) -> Result<Value, CaduceusError> {
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let pin = text(body, "pin").map_err(|_| CaduceusError::unauthorized("exousia-pin-required"))?;
    if !pin_matches_for_peer(&pin, peer)? {
        return Ok(envelope(false, "exousia-pin-wrong"));
    }
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
    evict_expired(&mut guard.current, now);
    let attendance = mint_attendance();
    guard.current.insert(
        attendance.clone(),
        Attendance {
            document_id: document_id.clone(),
            document_incarnation: document_incarnation.clone(),
            origin: origin.map(str::to_owned),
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

fn agent_target(body: &Value) -> Result<(String, String, String, String), CaduceusError> {
    let envelope = crate::protocol::Envelope::parse(body.clone()).map_err(|message| CaduceusError::bad_request("caduceus-envelope-invalid").with_wire_message(message))?;
    if envelope.transition() != "exousia.open" {
        return Err(CaduceusError::bad_request("caduceus-attendance-transition-invalid"));
    }
    let target = body
        .get("target")
        .and_then(Value::as_object)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-target-missing"))?;
    let document = target
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-target-document-missing"))?;
    let service = target
        .get("service")
        .and_then(Value::as_str)
        .filter(|value| crate::shared::service_name::safe_service_name(value))
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-target-service-invalid"))?;
    let action = target
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-target-action-missing"))?;
    let canonical = AGENT_SERVICE_DOCUMENT_TARGETS
        .iter()
        .find(|(candidate, _)| *candidate == action)
        .map(|(_, document)| *document)
        .ok_or_else(|| CaduceusError::bad_request("caduceus-attendance-target-action-invalid"))?;
    if document != canonical {
        return Err(CaduceusError::bad_request("caduceus-attendance-target-document-invalid"));
    }
    let pin = body
        .pointer("/flags/exousia/pin")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 512 && *value != crate::protocol::ADMINISTRATIVE_PIN_REDACTED
        })
        .ok_or_else(|| CaduceusError::unauthorized("exousia-pin-required"))?;
    Ok((
        document.to_string(),
        service.to_string(),
        action.to_string(),
        pin.to_string(),
    ))
}

pub(crate) fn open_request_json(body: &Value, origin: Option<&str>, peer: Option<&str>) -> Result<Value, CaduceusError> {
    if body.get("transition").and_then(Value::as_str) == Some("exousia.open") {
        let (document, service, action, pin) = agent_target(body)?;
        if !pin_matches_for_peer(&pin, peer)? {
            return Ok(envelope(false, "exousia-pin-wrong"));
        }
        let now = Instant::now();
        let mut guard = state()
            .lock()
            .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
        evict_expired(&mut guard.current, now);
        let attendance = mint_attendance();
        guard.current.insert(
            attendance.clone(),
            Attendance {
                document_id: document.clone(),
                document_incarnation: document.clone(),
                origin: origin.map(str::to_owned),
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
        open_verified_json(body, origin, peer)
    }
}

pub fn validate_json(body: &Value) -> Result<Value, CaduceusError> {
    // Validation is observation only: background transport must not renew human activity.
    // Only touch_json advances last_touch.
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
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

pub fn touch_json(body: &Value) -> Result<Value, CaduceusError> {
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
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

pub fn change_pin_json(
    body: &Value,
    origin: Option<&str>,
    peer: Option<&str>,
) -> Result<Value, CaduceusError> {
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let attendance = text(body, "attendance")?;
    let current_pin = text(body, "currentPin").map_err(|_| CaduceusError::unauthorized("exousia-pin-required"))?;
    let new_pin = text(body, "newPin").map_err(|_| CaduceusError::bad_request("exousia-pin-new-required"))?;
    let now = Instant::now();
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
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
    if !current.origin_matches(origin) {
        return Ok(envelope(false, "caduceus-attendance-not-current"));
    }
    if !pin_matches_for_peer(&current_pin, peer)? {
        return Ok(envelope(false, "exousia-pin-wrong"));
    }
    if new_pin == crate::protocol::ADMINISTRATIVE_PIN_REDACTED {
        return Err(CaduceusError::bad_request("exousia-pin-new-invalid"));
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

fn provisioned_default_pin() -> Result<String, CaduceusError> {
    let path = crate::shared::config::path(paths::APPLIANCE_FACTORY_CONFIG);
    let text = fs::read_to_string(path).map_err(|_| CaduceusError::unavailable(PIN_DEFAULT_RESET_FAILED))?;
    let document: Value =
        serde_json::from_str(&text).map_err(|_| CaduceusError::unavailable(PIN_DEFAULT_RESET_FAILED))?;
    document
        .pointer("/global/admin/pin")
        .and_then(Value::as_str)
        .filter(|pin| !pin.is_empty() && pin.len() <= 512)
        .map(str::to_string)
        .ok_or_else(|| CaduceusError::unavailable(PIN_DEFAULT_RESET_FAILED))
}

pub fn reset_default_pin_json(_body: &Value) -> Result<Value, CaduceusError> {
    // The request shape remains; the provisioned factory seat is the only reset value.
    let default_pin = provisioned_default_pin()?;
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
    crate::shared::config::set_json("global.admin.pin", Value::String(default_pin))
        .map_err(|_| CaduceusError::unavailable(PIN_DEFAULT_RESET_FAILED))?;
    guard.current.clear();
    Ok(envelope(true, "none"))
}

pub fn invalidate_json(body: &Value) -> Result<Value, CaduceusError> {
    let attendance = text(body, "attendance")?;
    let document_id = text(body, "documentId")?;
    let document_incarnation = text(body, "documentIncarnation")?;
    let mut guard = state()
        .lock()
        .map_err(|_| CaduceusError::unavailable("caduceus-attendance-unavailable"))?;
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

/// Admit an exact document target for a standalone Caduceus mutation.
/// The attendance was already PIN-verified when opened and remains inactivity-bounded.
pub fn admits_target(
    attendance: &str,
    document_id: &str,
    document_incarnation: &str,
    origin: Option<&str>,
) -> bool {
    state().lock().ok().is_some_and(|mut guard| {
        evict_expired(&mut guard.current, Instant::now());
        guard
            .current
            .get(attendance)
            .is_some_and(|current| {
                current.document_id == document_id
                    && current.document_incarnation == document_incarnation
                    && current.origin_matches(origin)
            })
    })
}

pub fn posture_json() -> Result<Value, CaduceusError> {
    let bound = configured_pin().is_ok();
    let posture = if bound { "BOUND" } else { "UNBOUND" };
    Ok(json!({
        "schema": "caduceus.exousia.posture.v1",
        "ok": true,
        "posture": posture,
        "bound": bound,
    }))
}

