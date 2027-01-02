//! Exousia attendance, administrative route policy, and ingress admission.
use super::connection::{is_local_connection, request_connection, ConnectionInfo};
use super::declared_routes::{declared_http_route, intent_seat_administrative, record_admission_refusal};
use super::redaction::{redact_administrative_pin, scan_raw_carrier};
use super::{api_error_signal, ApiErrorBody, VAULT_ATTENDANCE_COMMAND};
use super::ADMINISTRATIVE_PIN_REDACTED;
use crate::error::CaduceusError;
use crate::shared::attendance;
use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::{net::IpAddr, time::Instant};

fn attendance_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, CaduceusError> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let Some(value) = values.next() else { return Ok(None); };
    if values.next().is_some() {
        return Err(CaduceusError::unauthorized("caduceus-attendance-not-current"));
    }
    value.to_str().ok().filter(|value| !value.trim().is_empty())
        .map(Some).ok_or_else(|| CaduceusError::unauthorized("caduceus-attendance-not-current"))
}

pub(crate) fn attendance_origin(headers: &HeaderMap) -> Result<Option<&str>, CaduceusError> {
    attendance_header(headers, "origin")
}

pub(crate) fn document_attendance_admits(headers: &HeaderMap) -> Result<(), CaduceusError> {
    let missing = || CaduceusError::unauthorized("caduceus-attendance-not-current");
    let document = attendance_header(headers, "x-caduceus-document")?.ok_or_else(missing)?;
    let token = attendance_header(headers, "x-caduceus-attendance")?.ok_or_else(missing)?;
    let incarnation = attendance_header(headers, "x-caduceus-document-incarnation")?
        .unwrap_or(document);
    let origin = attendance_origin(headers)?;
    if attendance::admits_target(token, document, incarnation, origin) {
        Ok(())
    } else {
        Err(missing())
    }
}

pub(super) fn administrative_routes_match(method: &str, path: &str) -> bool {
    intent_seat_administrative(method, path)
        .or_else(|| declared_http_route(method, path)?.get("administrative")?.as_bool())
        .unwrap_or(false)
}

fn administrative_pin_required() -> Result<bool, CaduceusError> {
    crate::shared::attendance::pin_mode_checked()
}

fn administrative_attendance_admits(headers: &HeaderMap) -> bool {
    document_attendance_admits(headers).is_ok()
}

fn administrative_credentials_admit(
    headers: &HeaderMap,
    candidate: Option<&str>,
    is_local: bool,
    peer: Option<&str>,
) -> Result<(), CaduceusError> {
    let config = attendance::read_live_admin_config()?;
    let pin_required = config.pin_required()?;
    if (is_local && !pin_required) || administrative_attendance_admits(headers) {
        return Ok(());
    }
    let pin = candidate.filter(|pin| !pin.is_empty() && pin.len() <= 512 && *pin != ADMINISTRATIVE_PIN_REDACTED)
        .ok_or_else(|| CaduceusError::forbidden("exousia-pin-required"))?;
    config.verify_administrative_pin(pin, peer)
}

fn inline_administrative_pin(body: &Value) -> Option<&str> {
    body.pointer("/flags/exousia/pin").and_then(Value::as_str)
}

// Raw JSON can contain a PIN in a duplicate member hidden by the parsed value.
// If there is no parsed value to sanitize, never forward a detected carrier.
fn redacted_body(bytes: &[u8], parsed: Option<Value>) -> Result<Option<Vec<u8>>, ()> {
    let pin_carried = scan_raw_carrier(bytes).is_some_and(|scan| scan.pin_carried);
    let Some(mut body) = parsed else {
        return if pin_carried { Err(()) } else { Ok(None) };
    };
    let stripped = redact_administrative_pin(&mut body);
    if pin_carried || stripped {
        serde_json::to_vec(&body).map(Some).map_err(|_| ())
    } else {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedActor(pub(crate) &'static str);

const INTERNAL_ADMIN_GATE_HEADER: &str = "x-caduceus-internal-administrative-gate";
const ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES: usize = 2 * 1024 * 1024;

fn hermes_unix_uid() -> Option<u32> {
    crate::shared::os::passwd_ids_by_name(c"hermes")
        .ok()
        .flatten()
        .map(|(uid, _)| uid)
}

fn loopback_or_unix(peer: Option<ConnectionInfo>) -> bool {
    match peer {
        Some(ConnectionInfo::Unix { .. }) => true,
        Some(ConnectionInfo::Tcp(addr)) => addr.ip().to_canonical().is_loopback(),
        None => false,
    }
}

fn rfc1918_peer(peer: Option<ConnectionInfo>) -> bool {
    matches!(peer, Some(ConnectionInfo::Tcp(addr))
        if matches!(addr.ip().to_canonical(), IpAddr::V4(ip) if ip.is_private()))
}

async fn reject_unused_pin(request: Request<Body>) -> Result<Request<Body>, CaduceusError> {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES).await.map_err(|_| {
        CaduceusError::refusal(StatusCode::PAYLOAD_TOO_LARGE, "caduceus-request-body-too-large")
    })?;
    // Universal doors can forward both the envelope and its payload. The raw
    // scan also sees overwritten top-level members.
    if scan_raw_carrier(&bytes).is_some_and(|scan| scan.pin_carried || scan.nested_pin_carried)
    {
        return Err(CaduceusError::bad_request("caduceus-unused-exousia-pin"));
    }
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

fn nested_pin_error() -> CaduceusError {
    CaduceusError::bad_request("caduceus-unused-exousia-pin")
}

async fn reject_nested_pin(
    request: Request<Body>,
    reject_duplicate_top_level_pin: bool,
) -> Result<Request<Body>, CaduceusError> {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES).await.map_err(|_| {
        CaduceusError::refusal(StatusCode::PAYLOAD_TOO_LARGE, "caduceus-request-body-too-large")
    })?;
    if scan_raw_carrier(&bytes).is_some_and(|scan| {
        scan.nested_pin_carried || (reject_duplicate_top_level_pin && scan.duplicate_top_level_pin)
    }) {
        return Err(nested_pin_error());
    }
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

pub(crate) fn administrative_admits(
    headers: &HeaderMap,
    body: &Value,
    method: &str,
    route: &str,
) -> Result<(), CaduceusError> {
    if !administrative_routes_match(method, route) {
        return Ok(());
    }
    if body.pointer("/payload/flags/exousia/pin").is_some() {
        return Err(nested_pin_error());
    }
    if headers.contains_key(INTERNAL_ADMIN_GATE_HEADER) {
        return Ok(());
    }
    administrative_credentials_admit(headers, inline_administrative_pin(body), false, None)
}

pub(super) async fn administrative_route_gate(mut request: Request<Body>, next: middleware::Next) -> Response {
    request.headers_mut().remove(INTERNAL_ADMIN_GATE_HEADER);
    request.extensions_mut().remove::<VerifiedActor>();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let administrative = administrative_routes_match(&method, &path);
    let declaration = declared_http_route(&method, &path);
    let peer_info = request_connection(&request);
    let actor = match peer_info {
        Some(ConnectionInfo::Unix { uid, .. }) if uid != 0 => {
            match super::blocking_task("administrative route gate", move || {
                hermes_unix_uid().is_some_and(|hermes_uid| uid == hermes_uid)
            }).await {
                Ok(true) => "hermes",
                _ => "owner",
            }
        }
        _ => "owner",
    };
    request.extensions_mut().insert(VerifiedActor(actor));

    let household_peer_required = declaration.as_ref().is_some_and(|route| route["household_peer_required"] == true);
    let local_only = declaration.as_ref().is_some_and(|route| route["local_only"] == true);
    let hyalos_write = matches!(path.as_str(),
        "/api/v1/appliance/hyalos-appliance-log/add-one-reflection-deed-to-the-appliance-log-by-offering-it"
        | "/api/v1/appliance/hyalos-appliance-log/add-one-schema-stamped-channel-event-to-the-appliance-log-by-appending-it");
    if hyalos_write {
        if !is_local_connection(&request) {
            return api_error_signal("hyalos write", "caduceus-hyalos-write-local-only").into_response();
        }
    } else if local_only && !loopback_or_unix(peer_info) {
        return api_error_signal("route transport gate", "caduceus-local-only").into_response();
    }
    if household_peer_required && !loopback_or_unix(peer_info) && !rfc1918_peer(peer_info) {
        return api_error_signal("route transport gate", "caduceus-household-peer-required").into_response();
    }
    // This single native door always verifies Exousia itself, like pair/accept.
    // The ordinary Admin Mode gate can waive verification and redacts the PIN
    // before dispatch. Keep the PIN on this native-only route, never on a snake step.
    if administrative && method == "POST"
        && declaration.as_ref().is_some_and(|route| {
            route["native_exousia_passthrough"] == true
                && route["namespace"].as_str().is_some_and(|namespace| {
                    path.strip_prefix("/api/v1/") == Some(namespace)
                        && crate::gate::door::is_registered_namespace(namespace)
                        && route["serve"] == serde_json::json!([{"rust": namespace}])
                })
                && ["rescue", "finally"].into_iter().all(|key| {
                    route.get(key).is_none_or(|steps| steps.as_array().is_some_and(Vec::is_empty))
                })
                && route.get("ouroboros").is_none()
        })
    {
        return match reject_nested_pin(request, false).await {
            Ok(request) => next.run(request).await,
            Err(error) => super::api_error_from("administrative route gate", error).into_response(),
        };
    }
    let hyalos_read = administrative && declaration.as_ref().is_some_and(|declaration| {
        matches!(
            declaration["namespace"].as_str(),
            Some("appliance/hyalos-appliance-log/read-the-appliance-log-level"
                | "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit"
                | "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok")
        )
    });
    if !administrative || hyalos_read {
        // The staff socket keeps its original read path. Off it the log
        // requires current Admin Mode, even where ordinary doors waive the PIN.
        if hyalos_read && !matches!(request_connection(&request), Some(ConnectionInfo::Unix { .. })) {
            // Existing attendance cannot make an untrusted config trustworthy.
            let mode = match super::blocking_task("administrative route gate", administrative_pin_required).await {
                Ok(mode) => mode,
                Err(error) => return error.into_response(),
            };
            if let Err(signal) = mode {
                return api_error_signal("administrative route gate", signal.wire_message()).into_response();
            }
            if !administrative_attendance_admits(request.headers()) {
                return api_error_signal(
                    "administrative route gate",
                    "caduceus-hyalos-read-admin-required",
                )
                .into_response();
            }
        }
        // Leave raw streaming doors and unrelated non-JSON POST bodies alone.
        // Workflow doors check the carrier even with an incorrect media type.
        let json_body = request.headers().get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            .is_some_and(|value| value.eq_ignore_ascii_case("application/json")
                || value.to_ascii_lowercase().ends_with("+json"));
        // Ruyi Road carries the PIN to its native verifier on the target.
        if hyalos_read {
            let (mut parts, body) = request.into_parts();
            let bytes = match to_bytes(body, ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES).await {
                Ok(bytes) => bytes,
                Err(_) => return super::api_error_from("route admission gate", CaduceusError::refusal(
                    StatusCode::PAYLOAD_TOO_LARGE, "caduceus-administrative-request-too-large",
                )).into_response(),
            };
            if scan_raw_carrier(&bytes).is_some_and(|scan| scan.nested_pin_carried) {
                return super::api_error_from("administrative route gate", nested_pin_error()).into_response();
            }
            let body = match redacted_body(&bytes, serde_json::from_slice(&bytes).ok()) {
                Ok(Some(redacted)) => {
                    parts.headers.remove("content-length");
                    Body::from(redacted)
                }
                Ok(None) => Body::from(bytes),
                Err(()) => return api_error_signal(
                    "administrative route gate", "caduceus-administrative-request-invalid",
                ).into_response(),
            };
            request = Request::from_parts(parts, body);
        } else if method == "POST" && matches!(path.as_str(),
            "/api/v1/storage/backup/pair/accept"
            | "/api/v1/storage/nas-ingress-upload-session/start-a-chunked-upload-session-for-a-named-filename-total-size-and-target-directory")
        {
            // These native handlers verify their own PIN. Keep exactly the
            // top-level carrier for them; receipts still use the door scrubber.
            request = match reject_nested_pin(request, true).await {
                Ok(request) => request,
                Err(error) => return super::api_error_from("route admission gate", error).into_response(),
            };
        } else if !administrative && method == "POST" && (json_body || local_only || household_peer_required)
            && path != "/api/v1/ruyi/road"
            && path != "/api/v1/appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id"
            && !declaration.as_ref().is_some_and(|route| route["body"] == "raw")
        {
            request = match reject_unused_pin(request).await {
                Ok(request) => request,
                Err(error) => return super::api_error_from("route admission gate", error).into_response(),
            };
        }
        request.headers_mut().insert(
            INTERNAL_ADMIN_GATE_HEADER,
            axum::http::HeaderValue::from_static("1"),
        );
        return next.run(request).await;
    }

    if matches!(peer_info, Some(ConnectionInfo::Unix { uid: 0, .. })) {
        // The raw streaming surface does not carry a JSON envelope.
        if !declaration.as_ref().is_some_and(|route| route["body"] == "raw") {
            request = match reject_nested_pin(request, false).await {
                Ok(request) => request,
                Err(error) => return super::api_error_from("administrative route gate", error).into_response(),
            };
        }
        request.headers_mut().insert(
            INTERNAL_ADMIN_GATE_HEADER,
            axum::http::HeaderValue::from_static("1"),
        );
        return next.run(request).await;
    }

    let started = Instant::now();
    let is_local = is_local_connection(&request);
    let peer = peer_info.map(ConnectionInfo::pin_peer_key);
    let (mut parts, body) = request.into_parts();
    let bytes = match to_bytes(body, ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            record_admission_refusal(&method, &path,
                "caduceus-administrative-request-too-large", started, actor);
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiErrorBody {
                    ok: false,
                    command: "administrative route gate".into(),
                    first_missing_signal: "caduceus-administrative-request-too-large".into(),
                }),
            )
                .into_response();
        }
    };
    let scan = scan_raw_carrier(&bytes);
    if scan.as_ref().is_some_and(|scan| scan.nested_pin_carried) {
        let error = nested_pin_error();
        record_admission_refusal(&method, &path, error.wire_message(), started, actor);
        return super::api_error_from("administrative route gate", error).into_response();
    }
    let headers = parts.headers.clone();
    let admission_bytes = bytes.clone();
    let (parsed_body, admitted) = match super::blocking_task("administrative route gate", move || {
        let parsed = serde_json::from_slice::<Value>(&admission_bytes).ok();
        let candidate = parsed.as_ref().and_then(inline_administrative_pin);
        let admitted = administrative_credentials_admit(&headers, candidate, is_local, peer.as_deref());
        (parsed, admitted)
    }).await {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    if let Err(signal) = admitted {
        record_admission_refusal(&method, &path, signal.wire_message(), started, actor);
        return if signal.status_code() == StatusCode::TOO_MANY_REQUESTS {
            super::api_error_from("administrative route gate", signal)
        } else {
            api_error_signal("administrative route gate", signal.wire_message())
        }.into_response();
    }

    let forwarded = match redacted_body(&bytes, parsed_body) {
        Ok(Some(redacted)) => {
            parts.headers.remove("content-length");
            Body::from(redacted)
        }
        Ok(None) => Body::from(bytes),
        Err(()) => {
            record_admission_refusal(&method, &path,
                "caduceus-administrative-request-invalid", started, actor);
            return api_error_signal(
                "administrative route gate", "caduceus-administrative-request-invalid",
            ).into_response();
        }
    };
    parts.headers.insert(
        INTERNAL_ADMIN_GATE_HEADER,
        axum::http::HeaderValue::from_static("1"),
    );
    next.run(Request::from_parts(parts, forwarded))
        .await
}

pub(crate) fn vault_attendance_admits(
    headers: &HeaderMap,
    body: &Value,
    method: &str,
    route: &str,
) -> Result<(), (StatusCode, Json<ApiErrorBody>)> {
    super::administrative_admits(headers, body, method, route)
        .map_err(|signal| api_error_signal(VAULT_ATTENDANCE_COMMAND, signal.wire_message()))
}
