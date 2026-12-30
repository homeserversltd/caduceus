//! Generic HTTP gate kernel and live receiver.
//! Route bodies live in selected route leaves.

use crate::shared::paths;
pub(crate) mod harmonia;
mod maintenance;
pub(crate) mod settings;
mod runtime;
pub(crate) use runtime::{install_runtime_effects, RuntimeEffects, Serve};
#[cfg(leaf_pid2)]
pub(crate) use runtime::Pid2Effects;

use crate::error::CaduceusError;
use crate::shared::{attendance, policy};
use axum::serve::IncomingStream;
use axum::{
    body::Body,
    extract::connect_info::ConnectInfo,
    http::{header::CONTENT_TYPE, HeaderMap, Request, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    env,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::OnceLock,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    signal::unix::{signal, SignalKind},
    sync::watch,
    time::timeout,
};
use tower::ServiceBuilder;

mod connection;
mod declared_routes;
mod exousia;
mod redaction;
mod staff_socket;

use connection::TcpLocalIp;
use exousia::administrative_route_gate;
#[cfg(leaf_pid2)]
use exousia::administrative_routes_match;
use staff_socket::serve_unix;

pub use connection::ConnectionInfo;
use staff_socket::{cleanup_staff_socket, prepare_staff_socket};
pub(crate) use connection::extensions_are_local;
pub(crate) use declared_routes::roster_allows;
pub(crate) use exousia::{administrative_admits, attendance_origin, document_attendance_admits, vault_attendance_admits, VerifiedActor};
pub(crate) use crate::protocol::ADMINISTRATIVE_PIN_REDACTED;
pub(crate) use redaction::strip_administrative_flags;

pub mod keyman;
pub mod snake;
pub mod door;


pub(crate) struct ApiErrorBody {
    pub(crate) ok: bool,
    pub(crate) command: String,
    pub(crate) first_missing_signal: String,
}

impl Serialize for ApiErrorBody {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        crate::shared::load_trace::serialize_api_error(
            crate::shared::load_trace::ApiErrorBodyFields {
                ok: self.ok,
                command: &self.command,
                first_missing_signal: &self.first_missing_signal,
            },
            serializer,
        )
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LivenessBody {
    schema: &'static str,
    ok: bool,
    service: &'static str,
    #[serde(rename = "build_sha", skip_serializing_if = "Option::is_none")]
    build_sha: Option<&'static str>,
}
const CADUCEUS_BUILD_SHA: Option<&str> = option_env!("CADUCEUS_BUILD_SHA");
#[used]
static CADUCEUS_LIVENESS_MARKER: &str = env!("CADUCEUS_LIVENESS_MARKER");

pub(crate) struct RouteRefusalProjection {
    pub(crate) status: StatusCode,
    pub(crate) first_missing_signal: String,
}

/// Project a typed domain refusal at the HTTP boundary without losing its status or legacy wire text.
pub(crate) fn project_route_refusal(error: CaduceusError) -> RouteRefusalProjection {
    RouteRefusalProjection {
        status: error.status_code(),
        first_missing_signal: error.wire_message().to_owned(),
    }
}

/// The legacy staff envelope used by routes that predate ApiErrorBody.
#[cfg(any(leaf_portals, leaf_network_tailscale_up, leaf_network_tailscale_down, leaf_network_tailscale_authkey, leaf_network_tailscale_tailnet))]
pub(crate) fn staff_refusal_fields(
    command: &str,
    stop: (&str, &str),
    observed: serde_json::Value,
    error: CaduceusError,
) -> (StatusCode, serde_json::Map<String, serde_json::Value>) {
    let refusal = project_route_refusal(error);
    let signal = refusal.first_missing_signal;
    let fields = serde_json::Map::from_iter([
        ("schema".into(), serde_json::json!("caduceus.staff.receipt.v1")),
        ("ok".into(), serde_json::Value::Bool(false)),
        ("stop".into(), serde_json::json!({"noun": stop.0, "verb": stop.1})),
        ("observed".into(), observed),
        ("could_change_to".into(), serde_json::Value::Null),
        ("attempt".into(), serde_json::Value::Null),
        ("final_receipt".into(), serde_json::json!({"ok": false, "firstMissingSignal": signal, "stamps": []})),
        ("command".into(), serde_json::json!(command)),
        ("firstMissingSignal".into(), serde_json::Value::String(signal)),
    ]);
    (refusal.status, fields)
}

pub(crate) fn api_error_from(command: &str, error: CaduceusError) -> (StatusCode, Json<ApiErrorBody>) {
    let refusal = project_route_refusal(error);
    (
        refusal.status,
        Json(ApiErrorBody {
            ok: false,
            command: command.into(),
            first_missing_signal: refusal.first_missing_signal,
        }),
    )
}
pub(crate) fn api_error_signal(command: &str, signal: &str) -> (StatusCode, Json<ApiErrorBody>) {
    api_error_from(command, CaduceusError::refusal(StatusCode::FORBIDDEN, signal.to_owned()))
}
pub(crate) fn api_error(command: &str) -> (StatusCode, Json<ApiErrorBody>) {
    api_error_from(command, CaduceusError::forbidden("caduceus-public-action-not-allowed"))
}
// Compatibility only for untouched readers that still return free-form diagnostics.
pub(crate) fn missing_signal(err: &str) -> &'static str {
    if err == "caduceus-pjlink-catalog-import-required" {
        "caduceus-pjlink-catalog-import-required"
    } else if err.contains("identity") {
        "caduceus-identity-missing"
    } else {
        "caduceus-operation-failed"
    }
}
pub(crate) fn legacy_read_error(message: String) -> CaduceusError {
    CaduceusError::unavailable(missing_signal(&message)).caused_by(message)
}

pub(crate) fn service_unavailable(command: &str, signal: &str) -> (StatusCode, Json<ApiErrorBody>) {
    api_error_from(command, CaduceusError::unavailable(signal.to_owned()))
}
pub(crate) async fn gated_json(
    command: &str,
    read: fn() -> Result<Value, CaduceusError>,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command(command) {
        Ok(true) => {
            let context = crate::shared::load_trace::current();
            let invocation = context
                .as_ref()
                .map(crate::shared::load_trace::begin_invocation);
            let result = blocking_task(command, read).await;
            if let (Some(context), Some(invocation)) = (context, invocation) {
                let ok = result
                    .as_ref()
                    .is_ok_and(|value| crate::shared::load_trace::outcome_for_result(value));
                crate::shared::load_trace::record_native_completion(
                    &context, command, invocation, ok,
                );
            }
            match result {
                Ok(Ok(mut value)) => {
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(Json(value))
                }
                Ok(Err(error)) => Err(api_error_from(command, error)),
                Err(error) => Err(error),
            }
        }
        Ok(false) => Err(api_error(command)),
        Err(_) => Err(api_error_signal(command, "caduceus-carapace-desync")),
    }
}
pub fn receipt_succeeded(value: &Value) -> bool {
    value.get("ok").and_then(Value::as_bool) == Some(true)
        && value.get("doorSignal").is_none()
}

pub(crate) fn mutation_status(value: &Value) -> StatusCode {
    if snake::staff_invocation_failed(value) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else if receipt_succeeded(value) {
        StatusCode::OK
    } else if snake::staff_client_input_refused(value) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
pub(crate) const VAULT_ATTENDANCE_COMMAND: &str = "staff intent";

pub(crate) fn access_attendance_admits(
    headers: &HeaderMap,
    body: &Value,
    method: &str,
    route: &str,
) -> Result<(), (StatusCode, Json<ApiErrorBody>)> {
    vault_attendance_admits(headers, body, method, route)
}

pub(crate) async fn blocking_task<T, F>(
    command: &str,
    run: F,
) -> Result<T, (StatusCode, Json<ApiErrorBody>)>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let context = crate::shared::load_trace::current();
    let task = if let Some(context) = context {
        tokio::task::spawn_blocking(move || {
            crate::shared::load_trace::with_blocking_context(Some(context), run)
        })
    } else {
        tokio::task::spawn_blocking(run)
    };
    task.await.map_err(|error| {
        api_error_from(command, CaduceusError::unavailable("caduceus-blocking-task-join-failed").caused_by(error))
    })
}

// Deed reflection is synchronous; Drop callers cannot await it.
pub(crate) fn reflect_deed(deed: Value) {
    let reflect = move || {
        let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(deed);
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(reflect);
    } else {
        reflect();
    }
}

async fn self_telemetry_route(request: Request<Body>, next: middleware::Next) -> Response {
    let path = request.uri().path().to_owned();
    let started = Instant::now();
    let response = next.run(request).await;
    crate::shared::door_stats::record_request(
        &path,
        response.status(),
        started.elapsed(),
    );
    response
}

async fn health_route() -> Json<LivenessBody> {
    std::hint::black_box(CADUCEUS_LIVENESS_MARKER);
    Json(LivenessBody {
        schema: "caduceus.liveness.v1",
        ok: true,
        service: "caduceus",
        build_sha: CADUCEUS_BUILD_SHA,
    })
}
pub(crate) fn doors_readback() -> serde_json::Value {
    use crate::protocol::selected::{SELECTED_DISCOVERY, SELECTED_DOOR_DESCRIPTORS};
    static DOORS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let doors = DOORS.get_or_init(|| serde_json::from_str(SELECTED_DOOR_DESCRIPTORS)
        .expect("build-generated door descriptors are valid JSON"));
    serde_json::json!({
        "schema": "caduceus.doors.readback.v1",
        "ok": true,
        "profile": crate::protocol::profile_routes::ACTIVE_PROFILE,
        "routes": SELECTED_DISCOVERY,
        "doors": doors,
    })
}

async fn doors_route() -> Result<Response, (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command("doors read") {
        Ok(true) => {
            let body = doors_readback();
            Ok((
                [(CONTENT_TYPE, "application/json")],
                Body::from(body.to_string()),
            )
                .into_response())
        }
        Ok(false) => Err(api_error("doors read")),
        Err(_) => Err(api_error_signal("doors read", "caduceus-carapace-desync")),
    }
}

type PrimitiveFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, CaduceusError>> + Send + 'a>>;
type PrimitiveExecute = for<'a> fn(&'a str, &'a Value) -> PrimitiveFuture<'a>;

struct PrimitiveRuntime {
    has_command: fn(&str) -> bool,
    execute: PrimitiveExecute,
}

static PRIMITIVE_RUNTIME: OnceLock<PrimitiveRuntime> = OnceLock::new();
const PRIMITIVE_UNAVAILABLE: &str = "caduceus-serve-rust-primitive-unavailable";

/// Install the native dispatcher from the crate composition root before serving.
pub(crate) fn install_primitives(has_command: fn(&str) -> bool, execute: PrimitiveExecute) {
    PRIMITIVE_RUNTIME.get_or_init(|| PrimitiveRuntime { has_command, execute });
}

async fn execute_primitive(name: &str, envelope: &Value) -> Result<Value, CaduceusError> {
    let runtime = PRIMITIVE_RUNTIME
        .get()
        .ok_or_else(|| CaduceusError::unavailable(PRIMITIVE_UNAVAILABLE))?;
    (runtime.execute)(name, envelope).await
}

fn audit_native_commands() -> Result<(), CaduceusError> {
    for namespace in crate::protocol::selected::SELECTED_UNIVERSAL_DOORS {
        let source = crate::protocol::selected::selected_declaration(namespace)
            .ok_or_else(|| CaduceusError::unavailable("caduceus-schema-desync").with_wire_message(format!("{namespace}: declaration missing")))?;
        let declaration: serde_json::Value = serde_json::from_str(source)
            .map_err(|error| CaduceusError::unavailable("caduceus-schema-desync").with_wire_message(format!("{namespace}: declaration invalid: {error}")))?;
        for group in door::ARPEGGIO_PARTS {
            // The ring is an object, not a flat group of steps.
            if group == door::ARPEGGIO_OUROBOROS {
                continue;
            }
            if let Some(steps) = declaration.get(group).and_then(serde_json::Value::as_array) {
                for step in steps {
                    if let Some(name) = step.get("rust").and_then(serde_json::Value::as_str) {
                        if !PRIMITIVE_RUNTIME
                            .get()
                            .is_some_and(|runtime| (runtime.has_command)(name))
                        {
                            return Err(CaduceusError::unavailable(PRIMITIVE_UNAVAILABLE).with_wire_message(format!("{namespace}: native command unavailable: {name}")));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn audit_doors() -> Result<(), CaduceusError> {
    if crate::protocol::selected::SELECTED_DISCOVERY
        .iter()
        .filter(|route| **route == "/api/v1/beam")
        .count()
        != 1
    {
        return Err(CaduceusError::unavailable("beam-door-bijection-failed"));
    }
    if crate::protocol::selected::SELECTED_DISCOVERY
        .iter()
        .filter(|route| **route == "/api/v1/ruyi")
        .count()
        != 1
    {
        return Err(CaduceusError::unavailable("ruyi-door-bijection-failed"));
    }
    Ok(())
}
#[cfg(leaf_pid2)]
pub(crate) mod pid2_route;

// Answer non-JSON client refusals at the gate, before the receipt stamp.
// Only the first KiB is inspected; extractor diagnostics can contain input.
async fn answer_client_refusal(request: Request<Body>, next: middleware::Next) -> Response {
    use axum::{extract::MatchedPath, http::Method};
    use futures_util::StreamExt;

    let path = request.uri().path();
    let raw = matches!(*request.method(), Method::GET | Method::HEAD)
        && (matches!(path, "/health" | "/api/v1/schema" | "/api/v1/carapace"
            | "/api/v1/log/tail" | "/api/v1/hyalos/tail")
            || path.starts_with("/api/v1/schema/")
            || (path.starts_with("/api/v1/docs/") && !matches!(path, "/api/v1/docs/seal" | "/api/v1/docs/search")));
    let command = request.extensions().get::<MatchedPath>()
        .map(|matched| matched.as_str())
        .unwrap_or(path)
        .trim_start_matches("/api/v1/")
        .to_owned();
    let response = next.run(request).await;
    let status = response.status();
    let json = response.headers().get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            let mime = mime.trim();
            mime.eq_ignore_ascii_case("application/json")
                || mime.rsplit_once('+').is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json"))
        });
    if raw || !status.is_client_error() || matches!(status, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED) || json {
        return response;
    }

    let mut stream = response.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let mut complete = false;
    while bytes.len() <= 1024 {
        match stream.next().await {
            Some(Ok(chunk)) => {
                let remaining = 1024 - bytes.len();
                bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                if chunk.len() > remaining { break; }
            }
            Some(Err(_)) => break,
            None => { complete = true; break; }
        }
    }
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]);
    let word = text.trim();
    let is_word = complete && word.len() <= 128 && word.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && word.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._:-".contains(&c));
    let (answer_status, signal) = if is_word {
        (status, word)
    } else if status == StatusCode::UNPROCESSABLE_ENTITY && text.starts_with("Failed to deserialize the JSON body into the target type")
        || status == StatusCode::BAD_REQUEST && text.starts_with("Failed to parse the request body as JSON") {
        (StatusCode::BAD_REQUEST, "caduceus-request-body-invalid")
    } else if status == StatusCode::UNSUPPORTED_MEDIA_TYPE && text.starts_with("Expected request with `Content-Type: application/json`") {
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, "caduceus-request-content-type-invalid")
    } else if status == StatusCode::PAYLOAD_TOO_LARGE && text.starts_with("Failed to buffer the request body") {
        (StatusCode::PAYLOAD_TOO_LARGE, "caduceus-request-body-too-large")
    } else if status == StatusCode::BAD_REQUEST && text.starts_with("Failed to deserialize query string") {
        (StatusCode::BAD_REQUEST, "caduceus-request-query-invalid")
    } else if status == StatusCode::BAD_REQUEST && (text.starts_with("Invalid URL: ") || text.starts_with("Invalid UTF-8 in `")) {
        (StatusCode::BAD_REQUEST, "caduceus-request-path-invalid")
    } else {
        (status, "caduceus-request-invalid")
    };
    (answer_status, Json(ApiErrorBody { ok: false, command, first_missing_signal: signal.to_owned() })).into_response()
}

fn router(register: runtime::RegisterRoutes) -> Result<Router, CaduceusError> {
    let router = register(
        Router::new()
            .route("/health", get(health_route))
            .route("/api/v1/doors", get(doors_route)),
    )?;

    Ok(router
        .layer(middleware::from_fn(administrative_route_gate))
        .layer(middleware::from_fn(answer_client_refusal))
        .layer(middleware::from_fn(self_telemetry_route))
        .layer(middleware::from_fn(crate::shared::load_trace::stamp_door_answer))
        .layer(middleware::from_fn(
            crate::shared::load_trace::http_boundary,
        )))
}

async fn wait_for_shutdown(mut stop: watch::Receiver<bool>) {
    while stop.changed().await.is_ok() && !*stop.borrow() {}
}

#[cfg(leaf_storage_shares_converge)]
fn rebuild_shares_at_start() -> Value {
    const STOP: &str = "storage/shares/converge";
    let refusal = |signal: &str| {
        serde_json::json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "storage/shares", "verb": "converge"},
            "ok": false,
            "firstMissingSignal": signal,
            "observed": null,
            "could_change_to": null,
            "attempt": {"attempted": false},
            "final_receipt": {"ok": false, "firstMissingSignal": signal, "stamps": []}
        })
    };
    let (mut receipt, crossing_ok) = match crate::gate::snake::crossing_path_with_timeout(
        STOP,
        &serde_json::json!({}),
        std::time::Duration::from_secs(120),
    ) {
        Ok(crossing) => (
            crossing
                .get("receiptPayload")
                .cloned()
                .filter(Value::is_object)
                .unwrap_or_else(|| refusal("caduceus-staff-invalid-receipt")),
            crossing.get("ok").and_then(Value::as_bool) == Some(true),
        ),
        Err(error) => (refusal(error.wire_message()), false),
    };

    let bound = crate::protocol::schema::bound(&receipt, STOP);
    if let Some(object) = receipt.as_object_mut() {
        if !bound {
            object
                .entry("doorSignal")
                .or_insert_with(|| serde_json::json!("caduceus-schema-desync"));
            object.entry("crossedStop").or_insert_with(|| serde_json::json!(STOP));
        } else if !crossing_ok && object.get("ok").and_then(Value::as_bool) != Some(false) {
            object
                .entry("doorSignal")
                .or_insert_with(|| serde_json::json!("caduceus-agathodaimon-refused"));
        }
    }
    receipt
}

async fn run_async(serve: Serve) -> i32 {
    if let Err(error) = audit_native_commands() {
        eprintln!("caduceus-native-audit-failed: {error}");
        return 1;
    }
    match crate::protocol::schema::initialize() {
        Ok(census) => eprintln!("caduceus-seats: {census}"),
        Err(error) => { eprintln!("{error}"); return 1; }
    }
    #[cfg(leaf_pid2)]
    let pid2_gate_ok = match (serve.reset_pid2)() {
        Ok(_) => true,
        Err(error) => { eprintln!("pid2-reset-gate-failed: {error}"); false }
    };
    let mut ctrl_c = match signal(SignalKind::interrupt()) {
        Ok(signal) => signal,
        Err(error) => {
            eprintln!("caduceus-signal-handler-failed: {error}");
            return 1;
        }
    };
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(signal) => signal,
        Err(error) => {
            eprintln!("caduceus-signal-handler-failed: {error}");
            return 1;
        }
    };
    if let Err(error) = audit_doors() {
        eprintln!("caduceus-doors-audit-failed: {error}");
        return 1;
    }
    let app = match router(serve.register) {
        Ok(app) => app,
        Err(error) => { eprintln!("caduceus-router-init-failed: {error}"); return 1; }
    };
    declared_routes::initialize();
    let addr = match crate::shared::config::declared_bind() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let socket_path = PathBuf::from(
        env::var("CADUCEUS_STAFF_SOCKET").unwrap_or_else(|_| paths::STAFF_SOCKET.into()),
    );
    if let Some(import) = serve.import_projector_catalog {
        import();
    }
    let tcp = match TcpListener::bind(addr).await {
        Ok(value) => value,
        Err(error) => {
            eprintln!("caduceus-bind-failed: {error}");
            return 1;
        }
    };
    let (uds, identity) = match prepare_staff_socket(&socket_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("caduceus-staff-socket-failed: {error}");
            return 1;
        }
    };
    #[cfg(leaf_storage_shares_converge)]
    tokio::task::spawn_blocking(|| {
        let receipt = rebuild_shares_at_start();
        let outcome = if let Some(signal) = receipt.get("doorSignal") {
            signal.as_str().unwrap_or("caduceus-agathodaimon-refused")
        } else if receipt.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            "ok"
        } else {
            receipt.get("firstMissingSignal").and_then(serde_json::Value::as_str)
                .unwrap_or("caduceus-staff-invalid-receipt")
        };
        let outcome = outcome.split(char::is_control).next()
            .filter(|value| !value.is_empty())
            .unwrap_or("caduceus-staff-invalid-receipt");
        let outcome = if !receipt_succeeded(&receipt) && outcome == "ok" {
            "caduceus-agathodaimon-refused"
        } else {
            outcome
        };
        eprintln!("caduceus-shares-rebuild-start: {outcome}");
    });
    attendance::bind();
    (serve.start_stats)();
    #[cfg(leaf_pid2)]
    let pid2_task = pid2_gate_ok.then(serve.start_pid2);
    let (tx, rx) = watch::channel(false);
    let mut maintenance_task = maintenance::start(rx.clone());
    let tcp_app = app.clone();
    let tcp_shutdown = wait_for_shutdown(rx.clone());
    let tcp_task = tokio::spawn(async move {
        let make_tcp_app = tower::service_fn(move |stream: IncomingStream<'_>| {
            // Use the accepted stream, not the listener's possibly wildcard bind.
            let local = TcpLocalIp(stream.local_addr().ok().map(|address| address.ip()));
            let peer = ConnectInfo(ConnectionInfo::Tcp(stream.remote_addr()));
            let service = ServiceBuilder::new()
                .layer(axum::Extension(peer))
                .layer(axum::Extension(local))
                .service(tcp_app.clone());
            std::future::ready(Ok::<_, std::convert::Infallible>(service))
        });
        axum::serve(tcp, make_tcp_app)
            .with_graceful_shutdown(tcp_shutdown)
            .await
            .map_err(|error| CaduceusError::unavailable("caduceus-tcp-serve-failed").with_wire_message(error.to_string()).caused_by(error))
    });
    let uds_task = tokio::spawn(serve_unix(uds, app, rx));
    let mut tcp_task = tcp_task;
    let mut uds_task = uds_task;
    let mut result = 1;
    let report =
        |label: &str, outcome: Result<Result<(), CaduceusError>, tokio::task::JoinError>| match outcome {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                eprintln!("caduceus-{label}-serve-failed: {error}");
                false
            }
            Err(error) => {
                eprintln!("caduceus-{label}-serve-task-failed: {error}");
                false
            }
        };
    tokio::select! {
        tcp_result = &mut tcp_task => {
            if !report("tcp", tcp_result) { result = 1; }
            let _ = tx.send(true);
            if !report("uds", uds_task.await) { result = 1; }
        }
        uds_result = &mut uds_task => {
            if !report("uds", uds_result) { result = 1; }
            let _ = tx.send(true);
            if !report("tcp", tcp_task.await) { result = 1; }
        }
        _ = ctrl_c.recv() => {
            let _ = tx.send(true);
            result = 0;
            match timeout(Duration::from_secs(1), &mut tcp_task).await {
                Ok(tcp_result) => {
                    if !report("tcp", tcp_result) { result = 1; }
                }
                Err(_) => {
                    tcp_task.abort();
                    eprintln!("caduceus-tcp-shutdown-timeout");
                }
            }
            if !report("uds", uds_task.await) { result = 1; }
        }
        _ = terminate.recv() => {
            let _ = tx.send(true);
            result = 0;
            match timeout(Duration::from_secs(1), &mut tcp_task).await {
                Ok(tcp_result) => {
                    if !report("tcp", tcp_result) { result = 1; }
                }
                Err(_) => {
                    tcp_task.abort();
                    eprintln!("caduceus-tcp-shutdown-timeout");
                }
            }
            if !report("uds", uds_task.await) { result = 1; }
        }
    }
    #[cfg(leaf_pid2)]
    if let Some(task) = pid2_task { task.abort(); }
    match timeout(Duration::from_millis(500), &mut maintenance_task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            eprintln!("caduceus-maintenance-stop-failed: {error}");
            result = 1;
        }
        Err(_) => {
            maintenance_task.abort();
            eprintln!("caduceus-maintenance-shutdown-timeout");
        }
    }
    match timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(serve.stop_stats),
    )
    .await
    {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            eprintln!("caduceus-stats-stop-failed: {error}");
            result = 1;
        }
        Ok(Err(error)) => {
            eprintln!("caduceus-stats-stop-failed: {error}");
            result = 1;
        }
        Err(_) => {
            eprintln!("caduceus-stats-shutdown-timeout");
        }
    }
    if let Err(error) = cleanup_staff_socket(&socket_path, &identity) {
        eprintln!("caduceus-staff-socket-cleanup-failed: {error}");
        result = 1;
    }
    result
}

pub(crate) fn run(serve: Serve) -> i32 {
    match tokio::runtime::Runtime::new() {
        Ok(rt) => {
            let code = rt.block_on(run_async(serve));
            rt.shutdown_timeout(std::time::Duration::from_secs(1));
            code
        }
        Err(error) => {
            eprintln!("caduceus-serve-runtime-failed: {error}");
            1
        }
    }
}

pub mod admittance;
pub mod discovery;
pub mod receipts;
pub fn receive(
    raw: Value,
    route_set: &[Value],
    declaration: &Value,
    attendance_witness: bool,
) -> Result<Value, CaduceusError> {
    let benchmark_started = if crate::protocol::benchmark_enabled(&raw) {
        Some((Instant::now(), crate::protocol::benchmark_receive_locus().map_err(|message| CaduceusError::unavailable("caduceus-benchmark-locus-unavailable").with_wire_message(message))?))
    } else {
        None
    };
    let envelope = crate::protocol::Envelope::parse(raw).map_err(|message| CaduceusError::bad_request("caduceus-envelope-invalid").with_wire_message(message))?;
    let admittance = admittance::check_declared_admittance(declaration)?;
    let _ = discovery::walk_compiled_route_set(route_set)?;
    let mut receipt =
        receipts::append_stamp(&envelope, admittance, attendance_witness, true, true, None)?;
    if let Some((started, locus)) = benchmark_started {
        receipt["benchmarkStamp"] = serde_json::json!({
            "schema": crate::protocol::BENCHMARK_REPORT_SCHEMA,
            "timings": [crate::protocol::benchmark_timing_row(
                locus,
                started.elapsed(),
                true
            )]
        });
    }
    Ok(receipt)
}

#[cfg(leaf_notifications)]
pub(crate) mod notifications;
#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) mod xenia_store;
