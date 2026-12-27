//! Exousia attendance, administrative route policy, and ingress admission.
use crate::shared::paths;
use super::connection::{is_local_connection, request_connection, ConnectionInfo};
use super::declared_routes::{declared_http_route, intent_seat_administrative, record_admission_refusal, route_matches};
use super::redaction::{lay_redaction_literal, redact_administrative_pin, scan_raw_carrier, ADMINISTRATIVE_PIN_REDACTED};
use super::{api_error_signal, ApiErrorBody, VAULT_ATTENDANCE_COMMAND};
use crate::error::CaduceusError;
use crate::shared::{attendance, os};
use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{fd::{AsFd, OwnedFd}, unix::{ffi::OsStrExt, fs::OpenOptionsExt}},
    path::{Component, Path},
    sync::OnceLock,
    time::Instant,
};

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

const ADMINISTRATIVE_PROFILE_MAX_BYTES: usize = 16 * 1024;
const ADMINISTRATIVE_ROUTES_MAX_BYTES: usize = 64 * 1024;

fn open_nofollow_shelf_file(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "administrative shelf path must be absolute",
        ));
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => components.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "administrative shelf path contains a non-normal component",
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "administrative shelf path has no file component",
        ));
    }

    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    let mut parent: OwnedFd = root.into();
    for (index, component) in components.iter().enumerate() {
        let name = CString::new(component.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in administrative shelf path",
            )
        })?;
        let last = index + 1 == components.len();
        let opened = os::open_readonly_at_nofollow(parent.as_fd(), &name, !last)?;
        if last {
            return Ok(File::from(opened));
        }
        parent = opened;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "administrative shelf path has no file component",
    ))
}

fn bounded_json_nofollow(path: &Path, limit: usize) -> Result<Option<Value>, CaduceusError> {
    let file = match open_nofollow_shelf_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(CaduceusError::forbidden("caduceus-administrative-config-unavailable")),
    };
    if !file
        .metadata()
        .map_err(|_| CaduceusError::forbidden("caduceus-administrative-config-unavailable"))?
        .is_file()
    {
        return Err(CaduceusError::forbidden("caduceus-administrative-config-invalid"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CaduceusError::forbidden("caduceus-administrative-config-unavailable"))?;
    if bytes.len() > limit {
        return Err(CaduceusError::forbidden("caduceus-administrative-config-invalid"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| CaduceusError::forbidden("caduceus-administrative-config-invalid"))
}

fn administrative_profile() -> Result<String, CaduceusError> {
    let path = crate::shared::config::path(paths::APPLIANCE_PROFILE);
    let Some(value) = bounded_json_nofollow(&path, ADMINISTRATIVE_PROFILE_MAX_BYTES)? else {
        return Ok("specula".to_string());
    };
    let Some(profile) = value.get("profile") else {
        return Ok("specula".to_string());
    };
    let profile = profile
        .as_str()
        .filter(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .ok_or_else(|| CaduceusError::forbidden("caduceus-administrative-profile-invalid"))?;
    Ok(profile.to_string())
}

pub(super) fn configured_administrative_routes() -> Result<Option<Vec<String>>, CaduceusError> {
    static ROUTES: OnceLock<Option<Vec<String>>> = OnceLock::new();
    if let Some(routes) = ROUTES.get() {
        return Ok(routes.clone());
    }
    let routes = load_configured_administrative_routes()?;
    let _ = ROUTES.set(routes.clone());
    Ok(ROUTES.get().cloned().unwrap_or(routes))
}

fn load_configured_administrative_routes() -> Result<Option<Vec<String>>, CaduceusError> {
    let profile = administrative_profile()?;
    let path = crate::shared::config::path(&paths::agathodaimon_crossings(&profile));
    let Some(value) = bounded_json_nofollow(&path, ADMINISTRATIVE_ROUTES_MAX_BYTES)? else {
        return Ok(None);
    };
    let Some(routes) = value.pointer("/administrative/routes") else {
        return Ok(None);
    };
    let routes = routes
        .as_array()
        .ok_or_else(|| CaduceusError::forbidden("caduceus-administrative-routes-invalid"))?;
    routes
        .iter()
        .map(|route| {
            if let Some(route) = route.as_str() {
                Ok(route.to_string())
            } else {
                let method = route
                    .get("method")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CaduceusError::forbidden("caduceus-administrative-routes-invalid"))?;
                let path = route
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CaduceusError::forbidden("caduceus-administrative-routes-invalid"))?;
                Ok(format!("{method} {path}"))
            }
        })
        .collect::<Result<Vec<_>, CaduceusError>>()
        .map(Some)
}

pub(super) fn administrative_routes_match(method: Option<&str>, path: &str) -> Result<bool, CaduceusError> {
    if let Some(answer) = method.and_then(|method| intent_seat_administrative(method, path)) {
        return Ok(answer);
    }
    // The compiled leaf owns its classification. An older staff mirror cannot
    // turn a newly declared administrative deed into an unattended request.
    if let Some(answer) = method.and_then(|method| declared_http_route(method, path))
        .and_then(|declaration| declaration["administrative"].as_bool())
    {
        return Ok(answer);
    }

    Ok(configured_administrative_routes()?.is_some_and(|routes| {
        routes.iter().any(|entry| route_matches(entry, method, path))
    }))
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

const INTERNAL_ADMIN_GATE_HEADER: &str = "x-caduceus-internal-administrative-gate";
const ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES: usize = 2 * 1024 * 1024;
pub(crate) fn administrative_admits(
    headers: &HeaderMap,
    body: &Value,
    route: &str,
) -> Result<(), CaduceusError> {
    if headers.contains_key(INTERNAL_ADMIN_GATE_HEADER) {
        return Ok(());
    }
    if !administrative_routes_match(None, route)? {
        return Ok(());
    }
    administrative_credentials_admit(headers, inline_administrative_pin(body), false, None)
}

pub(super) async fn administrative_route_gate(mut request: Request<Body>, next: middleware::Next) -> Response {
    request.headers_mut().remove(INTERNAL_ADMIN_GATE_HEADER);
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let administrative = match administrative_routes_match(Some(&method), &path) {
        Ok(administrative) => administrative,
        Err(signal) => {
            return api_error_signal("administrative route gate", signal.wire_message()).into_response();
        }
    };
    let declaration = administrative
        .then(|| declared_http_route(&method, &path))
        .flatten();
    // This single native door always verifies Exousia itself, like pair/accept.
    // The ordinary Admin Mode gate can waive verification and redacts the PIN
    // before dispatch. Keep the PIN on this native-only route, never on a snake step.
    const LINK_FOLDER: &str = "storage/backup-box-pairing/link-one-lan-box-for-folder-backup";
    if method == "POST" && path.strip_prefix("/api/v1/") == Some(LINK_FOLDER)
        && declaration.as_ref().is_some_and(|route| {
            route["namespace"] == LINK_FOLDER
                && route["serve"] == serde_json::json!([{"rust": LINK_FOLDER}])
        })
    {
        return next.run(request).await;
    }
    if matches!(path.as_str(),
        "/api/v1/appliance/hyalos-appliance-log/add-one-reflection-deed-to-the-appliance-log-by-offering-it"
        | "/api/v1/appliance/hyalos-appliance-log/add-one-schema-stamped-channel-event-to-the-appliance-log-by-appending-it")
        && !is_local_connection(&request)
    {
        return api_error_signal("hyalos write", "caduceus-hyalos-write-local-only").into_response();
    }
    let hyalos_read = declaration.as_ref().is_some_and(|declaration| {
        matches!(
            declaration["namespace"].as_str(),
            Some("log/read" | "log/tail"
                | "appliance/hyalos-appliance-log/read-the-appliance-log-level"
                | "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit"
                | "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok")
        ) || (declaration["namespace"].as_str() == Some("log/level")
            && matches!(method.as_str(), "GET" | "HEAD"))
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
        request.headers_mut().insert(
            INTERNAL_ADMIN_GATE_HEADER,
            axum::http::HeaderValue::from_static("1"),
        );
        return next.run(request).await;
    }

    if matches!(request_connection(&request), Some(ConnectionInfo::Unix { uid: 0, .. })) {
        request.headers_mut().insert(
            INTERNAL_ADMIN_GATE_HEADER,
            axum::http::HeaderValue::from_static("1"),
        );
        return next.run(request).await;
    }

    let started = Instant::now();
    let is_local = is_local_connection(&request);
    let peer = request_connection(&request).map(ConnectionInfo::pin_peer_key);
    let (mut parts, body) = request.into_parts();
    let bytes = match to_bytes(body, ADMINISTRATIVE_REQUEST_BODY_MAX_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            record_admission_refusal(&method, &path,
                "caduceus-administrative-request-too-large", started);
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
        record_admission_refusal(&method, &path, signal.wire_message(), started);
        return if signal.status_code() == StatusCode::TOO_MANY_REQUESTS {
            super::api_error_from("administrative route gate", signal)
        } else {
            api_error_signal("administrative route gate", signal.wire_message())
        }.into_response();
    }

    let mut stripped_pin = false;
    // The parsed value keeps only the last of a key held twice, so the raw
    // bytes can carry a PIN the parsed value hides: a body that carried the
    // PIN in any member is forwarded re-serialized with the literal in the
    // carrier, never as the caller's bytes; one that carried it and has no
    // parsed value to re-serialize is refused.
    let pin_carried = scan_raw_carrier(&bytes).is_some_and(|scan| scan.pin_carried);
    let forwarded_bytes = if let Some(mut body) = parsed_body {
        stripped_pin = redact_administrative_pin(&mut body);
        if pin_carried && !stripped_pin {
            lay_redaction_literal(&mut body);
        }
        stripped_pin |= pin_carried;
        if stripped_pin {
            match serde_json::to_vec(&body) {
                Ok(bytes) => bytes,
                Err(_) => {
                    record_admission_refusal(&method, &path,
                        "caduceus-administrative-request-invalid", started);
                    return api_error_signal(
                        "administrative route gate",
                        "caduceus-administrative-request-invalid",
                    )
                    .into_response();
                }
            }
        } else {
            bytes.to_vec()
        }
    } else if pin_carried {
        record_admission_refusal(&method, &path,
            "caduceus-administrative-request-invalid", started);
        return api_error_signal(
            "administrative route gate",
            "caduceus-administrative-request-invalid",
        )
        .into_response();
    } else {
        bytes.to_vec()
    };
    if stripped_pin {
        parts.headers.remove("content-length");
    }
    parts.headers.insert(
        INTERNAL_ADMIN_GATE_HEADER,
        axum::http::HeaderValue::from_static("1"),
    );
    next.run(Request::from_parts(parts, Body::from(forwarded_bytes)))
        .await
}

pub(crate) fn vault_attendance_admits(
    headers: &HeaderMap,
    body: &Value,
    route: &str,
) -> Result<(), (StatusCode, Json<ApiErrorBody>)> {
    super::administrative_admits(headers, body, route)
        .map_err(|signal| api_error_signal(VAULT_ATTENDANCE_COMMAND, signal.wire_message()))
}
