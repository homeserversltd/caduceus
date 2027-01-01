//! Generic HTTP registration for selected route leaves without a Rust `mod.rs`.
//! The declaration remains the route, policy, body, receipt, and response seat.

use crate::protocol::receipt_fields::ReceiptFields;
use crate::error::CaduceusError;
use axum::{
    body::{to_bytes, Body},
    http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, delete, get, head, on, patch, post, put, MethodFilter},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
pub(crate) struct CallerContext {
    pub(crate) headers: HeaderMap,
    pub(crate) peer: Option<crate::gate::ConnectionInfo>,
    pub(crate) raw_body: Option<Arc<Mutex<Option<Body>>>>,
}

tokio::task_local! {
    static CALLER_CONTEXT: CallerContext;
}

pub(crate) fn current_caller() -> Option<CallerContext> {
    CALLER_CONTEXT.try_with(Clone::clone).ok()
}

pub(crate) async fn scope_caller<F: std::future::Future>(caller: CallerContext, fut: F) -> F::Output {
    CALLER_CONTEXT.scope(caller, fut).await
}

const DEFAULT_GATE_DEADLINE: Duration = Duration::from_secs(30);
pub(crate) use crate::protocol::{
    ARPEGGIO_FINALLY, ARPEGGIO_OUROBOROS, ARPEGGIO_PARTS, ARPEGGIO_RESCUE, ARPEGGIO_SERVE,
};
pub(super) const CHORD_RECEIPT_SCHEMA: &str = "caduceus.chord.receipt.v1";
const MAX_CROSSING_DEADLINE: Duration = Duration::from_secs(600);
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
struct DoorFailure {
    error: CaduceusError,
    witness: Option<Value>,
    no_change: bool,
}

struct DoorReply {
    status: StatusCode,
    body: Value,
    receipt: Value,
    changed: Option<bool>,
    record_gate_deed: bool,
    crossing_refused: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionClass {
    PureMemory,
    BlockingSnake,
    Arpeggio,
}

const CHORD_STEP_FIELDS: [&str; 6] = [
    "settles_on", "stage_id", "arguments", "required", "depends_on", "deadline_seconds",
];

struct IncomingRequestBody {
    payload: Value,
    envelope: Option<Value>,
}

struct CompiledDoor {
    declaration: Arc<Value>,
    execution_class: ExecutionClass,
    payload_intent: Option<String>,
}

fn is_arpeggio_declaration(declaration: &Value, serve: &[Value], finally: &[Value]) -> bool {
    serve.len() != 1
        || !finally.is_empty()
        || declaration.get(ARPEGGIO_RESCUE).and_then(Value::as_array).is_some_and(|steps| !steps.is_empty())
        || declaration.get(ARPEGGIO_OUROBOROS).is_some()
        || serve.iter().chain(finally.iter()).any(|step| {
            CHORD_STEP_FIELDS.iter().any(|field| step.get(*field).is_some())
        })
}

fn execution_class(declaration: &Value) -> ExecutionClass {
    let serve = declaration.get(ARPEGGIO_SERVE).and_then(Value::as_array)
        .map(Vec::as_slice).unwrap_or(&[]);
    let finally = declaration.get(ARPEGGIO_FINALLY).and_then(Value::as_array)
        .map(Vec::as_slice).unwrap_or(&[]);
    if is_arpeggio_declaration(declaration, serve, finally) {
        return ExecutionClass::Arpeggio;
    }

    let step = &serve[0];
    if step.get("rust").and_then(Value::as_str).is_some()
        && step.get("snake").is_none()
        && step.get("deadline_from_route").and_then(Value::as_bool) != Some(true)
        && declaration.get("pure_memory").and_then(Value::as_bool) == Some(true)
        && declaration.get("mutation_allowed").and_then(Value::as_bool) == Some(false)
    {
        return ExecutionClass::PureMemory;
    }

    // Only declarations explicitly marked immutable pure_memory run inline.
    ExecutionClass::BlockingSnake
}

struct DeedGuard {
    declaration: Arc<Value>,
    request_id: String,
    actor: &'static str,
    started: Instant,
    attempted: bool,
    recorded: bool,
}

impl DeedGuard {
    fn suppress_abort_record(&mut self) {
        self.recorded = true;
    }

    fn record(&mut self, outcome: &str, signal: &str, witness: Option<&Value>) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        record_deed(
            &self.declaration,
            &self.request_id,
            self.actor,
            self.started.elapsed(),
            outcome,
            signal,
            witness,
        );
    }
}

impl Drop for DeedGuard {
    fn drop(&mut self) {
        if self.attempted {
            self.record("refused", "caduceus-generic-task-aborted", None);
        }
    }
}

impl DoorFailure {
    fn new(status: StatusCode, signal: &'static str) -> Self {
        Self::from_error(CaduceusError::refusal(status, signal))
    }

    fn from_error(error: CaduceusError) -> Self {
        Self { error, witness: None, no_change: true }
    }

    // The generic door has always used 503 for failures after dispatch,
    // independently of the underlying primitive or transport category.
    fn dispatch(error: CaduceusError) -> Self {
        if error.signal() == crate::shared::attendance::PIN_RATE_LIMITED {
            Self::from_error(error)
        } else {
            Self::from_error(error.with_status(StatusCode::SERVICE_UNAVAILABLE))
        }
    }

    fn after_attempt(mut self) -> Self {
        self.no_change = false;
        self
    }

    fn with_witness(mut self, witness: Value, changed: Option<bool>) -> Self {
        self.no_change = changed == Some(false);
        self.witness = Some(witness);
        self
    }
}

/// The compiled router registers only index-less leaves here. This bounded,
/// declaration-only set lets the existing gate recognize defaulted generic
/// paths without reclassifying any handwritten route that also has `serve`.
static GENERIC_HTTP_NAMESPACES: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();

fn register_generic_namespace(namespace: &str) {
    let namespaces = GENERIC_HTTP_NAMESPACES.get_or_init(|| RwLock::new(HashSet::new()));
    namespaces.write().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(namespace.to_owned());
}

pub(crate) fn is_registered_namespace(namespace: &str) -> bool {
    GENERIC_HTTP_NAMESPACES.get().is_some_and(|namespaces| {
        namespaces.read().unwrap_or_else(|poisoned| poisoned.into_inner()).contains(namespace)
    })
}

/// Register one index-less selected leaf using its static declaration.
/// Missing `http_method` and `http_path` mean POST and `/api/v1/<namespace>`.
pub fn register(router: Router, source: &'static str) -> Result<Router, CaduceusError> {
    let declaration: Value = serde_json::from_str(source)
        .map_err(|error| CaduceusError::internal("caduceus-generic-http-declaration-invalid").caused_by(error))?;
    let namespace = declaration.get("namespace").and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::internal("caduceus-generic-http-namespace-missing"))?;
    register_generic_namespace(namespace);
    let method = declaration.get("http_method").and_then(Value::as_str)
        .unwrap_or("POST").to_ascii_uppercase();
    let path = declaration.get("http_path").and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("/api/v1/{namespace}"));

    // Absent body and raw_body_limit retain the existing optional JSON mode.
    let raw_limit = if declaration.get("body").and_then(Value::as_str) == Some("raw") {
        Some(declaration.get("raw_body_limit").and_then(Value::as_u64)
            .and_then(|limit| usize::try_from(limit).ok())
            .ok_or_else(|| CaduceusError::internal("caduceus-generic-raw-body-limit-invalid"))?)
    } else { None };
    let intent_seat = declaration.get("intent_seat").and_then(Value::as_str).unwrap_or(namespace);
    let compiled = Arc::new(CompiledDoor {
        execution_class: execution_class(&declaration),
        payload_intent: (declaration.get("skip_required_payload_check").and_then(Value::as_bool) != Some(true))
            .then(|| intent_seat.to_owned()),
        declaration: Arc::new(declaration),
    });
    let expected_method = method.clone();
    let handler = move |request: Request<Body>| {
        let compiled = Arc::clone(&compiled);
        let expected_method = expected_method.clone();
        async move { handle_request(request, compiled, expected_method).await }
    };

    let method_router = match method.as_str() {
        "GET" => get(handler),
        "HEAD" => head(handler),
        "POST" => post(handler),
        "PUT" => put(handler),
        "PATCH" => patch(handler),
        "DELETE" => delete(handler),
        "OPTIONS" => on(MethodFilter::OPTIONS, handler),
        "CONNECT" => on(MethodFilter::CONNECT, handler),
        "TRACE" => on(MethodFilter::TRACE, handler),
        _ => any(handler),
    };
    let method_router = match raw_limit {
        Some(limit) => method_router.layer(tower_http::limit::RequestBodyLimitLayer::new(limit)),
        None => method_router,
    };
    Ok(router.route(&path, method_router))
}

async fn handle_request(
    request: Request<Body>,
    compiled: Arc<CompiledDoor>,
    expected_method: String,
) -> Response {
    let declaration = Arc::clone(&compiled.declaration);
    let started = Instant::now();
    let namespace = declaration.get("namespace").and_then(Value::as_str).unwrap_or("generic");
    let command = first_command(&declaration).unwrap_or_default();
    let (parts, body) = request.into_parts();
    let method = &parts.method;
    let request_id = request_id(&parts.headers);
    let actor = parts.extensions.get::<crate::gate::VerifiedActor>().map(|a| a.0).unwrap_or("owner");
    let mut deed = DeedGuard {
        declaration: Arc::clone(&declaration), request_id: request_id.clone(), actor, started,
        attempted: false, recorded: false,
    };

    if method.as_str() != expected_method.as_str()
        && !(expected_method == "GET" && method == Method::HEAD)
    {
        let failure = DoorFailure::new(StatusCode::METHOD_NOT_ALLOWED, "caduceus-http-method-not-allowed");
        return finish_failure(namespace, method, &command, "method", failure);
    }

    let receipt_schema = match admit(&declaration, &command, &parts.headers,
        crate::gate::extensions_are_local(&parts.extensions)) {
        Ok(schema) => schema,
        Err((step, failure)) => return finish_failure(namespace, method, &command, step, failure),
    };
    let mut caller_headers = HeaderMap::new();
    for name in [
        "x-caduceus-document",
        "x-caduceus-document-incarnation",
        "x-caduceus-attendance",
        "origin",
    ] {
        for value in parts.headers.get_all(name) {
            caller_headers.append(name, value.clone());
        }
    }
    let raw = declaration.get("body").and_then(Value::as_str) == Some("raw");
    if raw {
        for value in parts.headers.get_all(CONTENT_TYPE) {
            caller_headers.append(CONTENT_TYPE, value.clone());
        }
    }
    let (incoming, raw_body) = if raw {
        let payload = match raw_query_payload(parts.uri.query().unwrap_or_default(), &declaration) {
            Ok(payload) => payload,
            Err(failure) => return finish_failure(namespace, method, &command, "payload", failure),
        };
        (
            IncomingRequestBody {
                payload,
                envelope: None,
            },
            Some(Arc::new(Mutex::new(Some(body)))),
        )
    } else {
        let mut incoming = match read_payload(parts.headers, body, &declaration).await {
            Ok(incoming) => incoming,
            Err(failure) => return finish_failure(namespace, method, &command, "payload", failure),
        };
        // Bodyless reads may declare query fields as their envelope payload.
        if expected_method == "GET"
            && declaration.get("body").and_then(Value::as_str) == Some("none")
            && declaration.get("raw_query_fields").is_some()
        {
            incoming.payload = match raw_query_payload(parts.uri.query().unwrap_or_default(), &declaration) {
                Ok(payload) => payload,
                Err(failure) => return finish_failure(namespace, method, &command, "payload", failure),
            };
        }
        (incoming, None)
    };
    let IncomingRequestBody {
        payload,
        envelope: incoming_envelope,
    } = incoming;
    let caller = CallerContext {
        headers: caller_headers,
        peer: parts.extensions.get::<axum::extract::ConnectInfo<crate::gate::ConnectionInfo>>().map(|c| c.0),
        raw_body,
    };

    if let Some(envelope) = incoming_envelope.as_ref() {
        if let Err(error) = validate_gate_envelope(envelope) {
            return finish_failure(namespace, method, &command, "envelope", DoorFailure::from_error(error));
        }
    }
    // This landed alternate form carries its required inputs in target and
    // flags, not in the legacy payload. Its native stop validates those rooms.
    let agent_attendance = namespace == "appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id"
        && incoming_envelope.as_ref().and_then(|body| body.get("transition"))
            .and_then(Value::as_str) == Some("exousia.open");
    if let Some(intent) = compiled.payload_intent.as_deref().filter(|_| !agent_attendance) {
        match crate::protocol::schema::intent_payload_violation(intent, &payload) {
            Ok(Some(field)) => return missing_field_response(namespace, method, &command, &field),
            Ok(None) => {},
            Err(error) => return finish_failure(namespace, method, &command, "payload", DoorFailure::from_error(error)),
        }
    }

    // For an enveloped request only the envelope can carry operational flags.
    // For a bare request, `payload` is the original top-level HTTP body.
    let benchmark = incoming_envelope.as_ref().unwrap_or(&payload)
        .pointer("/flags/benchmark").and_then(Value::as_bool) == Some(true);
    if compiled.execution_class == ExecutionClass::PureMemory
        && crate::shared::load_trace::current().is_none()
        && !benchmark
    {
        return scope_caller(caller, execute_inline_pure_memory(
            &declaration,
            namespace,
            method,
            &command,
            &request_id,
            payload,
            incoming_envelope,
            receipt_schema.as_deref(),
            &mut deed,
        )).await;
    }

    let reply = execute_gate(
        declaration,
        caller,
        method.clone(),
        command,
        payload,
        incoming_envelope,
        receipt_schema,
        deed,
    ).await;
    match reply.refusal {
        Some(signal) => witness_refusal_response(reply.status, &signal, reply.body),
        None => json_door_response(reply.status, reply.body),
    }
}

// Common declaration/policy admission; HTTP credentials are admitted by the
// ingress middleware, and the Ruyi caller presents its own verified attendance.
fn admit(
    declaration: &Value,
    command: &str,
    headers: &HeaderMap,
    is_local: bool,
) -> Result<Option<String>, (&'static str, DoorFailure)> {
    if command.is_empty() {
        return Err(("command", DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-command-missing")));
    }
    crate::gate::admittance::check_declared_admittance(declaration)
        .map_err(|error| ("admittance", DoorFailure::from_error(error)))?;
    if declaration.get("local_only").and_then(Value::as_bool) == Some(true) && !is_local {
        return Err(("local-only", DoorFailure::new(StatusCode::FORBIDDEN, "caduceus-local-only")));
    }
    match crate::shared::policy::allows_command(command) {
        Ok(true) => {}
        Ok(false) => return Err(("policy", DoorFailure::new(StatusCode::FORBIDDEN, "caduceus-public-action-not-allowed"))),
        Err(_) => return Err(("policy", DoorFailure::new(StatusCode::FORBIDDEN, "caduceus-carapace-desync"))),
    }
    if declaration.get("require_document_attendance").and_then(Value::as_bool) == Some(true) {
        crate::gate::document_attendance_admits(headers)
            .map_err(|error| ("attendance", DoorFailure::from_error(error)))?;
    }
    match receipt_schema(declaration) {
        Some(schema) if crate::protocol::schema::declaration(schema).is_some() => Ok(Some(schema.to_owned())),
        Some(_) => Err(("receipt-schema", DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync"))),
        None => Ok(None),
    }
}

#[cfg(leaf_ruyi)]
pub(crate) struct LocalDriveAttendance(());

#[cfg(leaf_ruyi)]
impl LocalDriveAttendance {
    pub(crate) fn verify(pin: &str, peer: Option<&str>) -> Result<Self, CaduceusError> {
        crate::shared::attendance::verify_administrative_pin(pin, peer)?;
        Ok(Self(()))
    }
}

#[cfg(leaf_ruyi)]
pub(crate) fn execute_local_drive_eject(
    _attendance: LocalDriveAttendance,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = (StatusCode, Value)> + Send>> {
    // Erase the future type: native registration can reach Ruyi from the generic gate.
    Box::pin(async move {
        let method = Method::POST;
        let namespace = "storage/backup/drive/eject";
        let Some(declaration) = crate::gate::declared_routes::selected_route_declarations().get(namespace) else {
            let receipt = routing_refusal_body("caduceus-http-route-not-found", &method, &format!("/api/v1/{namespace}"));
            return (StatusCode::NOT_FOUND, receipt);
        };
        let command = first_command(declaration).unwrap_or_default();
        // The attendance token is scoped to this one declared snake act.
        if declaration.get("http_method").and_then(Value::as_str) != Some("POST")
            || declaration.get(ARPEGGIO_SERVE) != Some(&json!([{"snake": namespace}]))
            || declaration.get("administrative").and_then(Value::as_bool) != Some(true)
            || receipt_schema(declaration) != Some("caduceus.staff.receipt.v1")
        {
            return (StatusCode::SERVICE_UNAVAILABLE, error_body(
                namespace, &method, &command, "caduceus-schema-desync", Some("declaration")));
        }
        let caller = CallerContext::default();
        let receipt_schema = match admit(declaration, &command, &caller.headers, true) {
            Ok(schema) => schema,
            Err((step, failure)) => return (failure.error.status_code(), error_body(
                namespace, &method, &command, failure.error.wire_message(), Some(step))),
        };
        let declaration = Arc::new(declaration.clone());
        let deed = DeedGuard {
            declaration: Arc::clone(&declaration), request_id: request_id(&caller.headers),
            actor: "owner", started: Instant::now(), attempted: false, recorded: false,
        };
        // Ruyi already verified its target PIN. The gate never receives that PIN
        // or synthesizes a Unix peer, attendance header, or credential carrier.
        let reply = execute_gate(declaration, caller, method, command, json!({}), None, receipt_schema, deed).await;
        (reply.status, reply.body)
    })
}

struct GateAnswer {
    status: StatusCode,
    body: Value,
    refusal: Option<String>,
}

async fn execute_gate(
    declaration: Arc<Value>,
    caller: CallerContext,
    method: Method,
    command: String,
    payload: Value,
    incoming_envelope: Option<Value>,
    receipt_schema: Option<String>,
    mut deed: DeedGuard,
) -> GateAnswer {
    // The independent task owns the complete invocation and deed even if
    // either calling transport stops waiting for it.
    let task_declaration = Arc::clone(&declaration);
    let task_command = command.clone();
    let namespace = declaration.get("namespace").and_then(Value::as_str).unwrap_or("generic");
    let task_namespace = namespace.to_owned();
    let task_request_id = deed.request_id.clone();
    let task_method = method.clone();
    let context = crate::shared::load_trace::current();
    let task = tokio::spawn(scope_caller(caller, crate::shared::load_trace::scope_context(context, async move {
        let result = dispatch(&task_declaration, &task_namespace, &task_request_id, payload, incoming_envelope, receipt_schema.as_deref(), &mut deed).await;
        #[cfg(leaf_pid2)]
        let changed = result.as_ref().is_ok_and(|reply| reply.status.is_success() && reply.changed == Some(true) && reply.receipt.get("ok").and_then(Value::as_bool)==Some(true) && reply.receipt.get("converged").and_then(Value::as_bool)!=Some(false));
        let answer = match result {
            Ok(reply) => {
                let ok = !reply.crossing_refused && reply.receipt.get("ok").and_then(Value::as_bool) == Some(true);
                let door_signal = if reply.crossing_refused {
                    reply.receipt.receipt_door_signal()
                } else { None };
                let signal = door_signal.or_else(|| receipt_signal(&reply.receipt))
                    .filter(|signal| ok || *signal != "none")
                    .unwrap_or(if ok { "none" } else { "caduceus-generic-actuator-refused" });
                if reply.record_gate_deed {
                    deed.record(if ok { "success" } else { "refused" }, signal, Some(&reply.receipt));
                } else {
                    deed.suppress_abort_record();
                }
                GateAnswer { status: reply.status, body: reply.body, refusal: None }
            }
            Err(failure) => {
                let signal = failure.error.wire_message();
                if failure.no_change { deed.suppress_abort_record(); }
                else { deed.record("refused", signal, failure.witness.as_ref()); }
                let status = failure.error.status_code();
                match failure.witness {
                    Some(body) => GateAnswer { status, body, refusal: Some(signal.to_owned()) },
                    None => GateAnswer { status, body: error_body(&task_namespace, &task_method, &task_command, signal, None), refusal: None },
                }
            }
        };
        // Only a successful, evidenced change wakes the solver.
        #[cfg(leaf_pid2)]
        if changed {
            if let Ok(pid2) = super::runtime::pid2() { (pid2.notify)(); }
        }
        answer
    })));
    task.await.unwrap_or_else(|_| GateAnswer {
        status: StatusCode::SERVICE_UNAVAILABLE,
        body: error_body(namespace, &method, &command, "caduceus-generic-task-join-failed", None),
        refusal: None,
    })
}

fn json_door_response(status: StatusCode, body: Value) -> Response {
    let stamped = matches!(body.get("schema").and_then(Value::as_str),
        Some("caduceus.staff.receipt.v1" | "caduceus.chord.receipt.v1"));
    let mut response = (status, Json(body)).into_response();
    if stamped {
        response.extensions_mut().insert(crate::shared::load_trace::PreStampedReceipt);
    }
    response
}

pub(super) fn validate_gate_envelope(envelope: &Value) -> Result<(), CaduceusError> {
    crate::protocol::Envelope::parse(envelope.clone()).map(|_| ())
        .map_err(|signal| CaduceusError::bad_request("protocol-envelope-invalid").with_wire_message(signal))
}

// Explicit HTTP envelopes have already been validated before payload handling.
fn prepare_gate_envelope(
    namespace: &str,
    request_id: &str,
    payload: &Value,
    incoming_envelope: Option<Value>,
) -> Result<Value, &'static str> {
    match incoming_envelope {
        Some(mut envelope) => {
            if let Some(context) = crate::shared::load_trace::current() {
                crate::shared::load_trace::attach_to_envelope(&mut envelope, &context, None);
            }
            Ok(envelope)
        }
        None => {
            let mut envelope = crate::gate::snake::route_envelope(namespace, payload);
            let Some(object) = envelope.as_object_mut() else {
                return Err("protocol-envelope-not-object");
            };
            object.insert(
                "intent_id".into(),
                json!(format!("caduceus-{namespace}-{request_id}")),
            );
            Ok(envelope)
        }
    }
}

async fn execute_inline_pure_memory(
    declaration: &Value,
    namespace: &str,
    method: &Method,
    command: &str,
    request_id: &str,
    payload: Value,
    incoming_envelope: Option<Value>,
    receipt_schema: Option<&str>,
    deed: &mut DeedGuard,
) -> Response {
    let Some(primitive) = declaration.get(ARPEGGIO_SERVE).and_then(Value::as_array)
        .and_then(|serve| serve.first())
        .and_then(|step| step.get("rust"))
        .and_then(Value::as_str)
    else {
        let signal = "caduceus-pure-memory-primitive-missing";
        deed.record("refused", signal, None);
        return error_response(StatusCode::SERVICE_UNAVAILABLE, namespace, method, command, signal, None);
    };

    if declaration.get("raw_receipt_read").and_then(Value::as_bool) == Some(true) {
        if let Some(bytes) = payload.get("id").and_then(Value::as_str)
            .and_then(crate::protocol::schema::read_receipt)
        {
            let bytes = axum::body::Bytes::from_static(bytes);
            let mut response = ([(CONTENT_TYPE, "application/json")], bytes).into_response();
            response.extensions_mut().insert(crate::shared::load_trace::PreStampedReceipt);
            return response;
        }
    }

    let envelope = match prepare_gate_envelope(namespace, request_id, &payload, incoming_envelope.clone()) {
        Ok(envelope) => envelope,
        Err(signal) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE, namespace, method, command,
                signal, None,
            );
        }
    };

    deed.attempted = true;
    let mut receipt = match crate::gate::execute_primitive(primitive, &envelope).await {
        Ok(receipt) => receipt,
        Err(error) => {
            let failure = DoorFailure::dispatch(error);
            let signal = failure.error.wire_message();
            deed.record("refused", signal, None);
            return error_response(failure.error.status_code(), namespace, method, command, signal, None);
        }
    };

    project_admitted_envelope(&mut receipt, incoming_envelope.as_ref(), false);
    scrub_door_receipt(declaration, namespace, &mut receipt);
    if let Some(schema) = receipt_schema {
        let valid = if schema == CHORD_RECEIPT_SCHEMA {
            crate::protocol::schema::aggregate_bound(&receipt, namespace)
        } else {
            crate::protocol::schema::bound(&receipt, namespace)
        };
        if !valid {
            return inline_witness_failure(
                deed,
                CaduceusError::unavailable("caduceus-schema-desync"),
                receipt,
            );
        }
    }

    stamp_door_execution(&mut receipt, namespace, incoming_envelope.is_some());
    let status = status_from_declaration(declaration, &receipt)
        .unwrap_or_else(|| crate::gate::mutation_status(&receipt));
    deed.suppress_abort_record();
    json_door_response(status, receipt)
}

fn inline_witness_failure(deed: &mut DeedGuard, error: CaduceusError, witness: Value) -> Response {
    let signal = error.wire_message();
    deed.record("refused", signal, Some(&witness));
    witness_refusal_response(error.status_code(), signal, witness)
}

fn witness_refusal_response(status: StatusCode, signal: &str, witness: Value) -> Response {
    use axum::http::{HeaderName, HeaderValue};
    let mut response = json_door_response(status, witness);
    // The body keeps the full diagnostic; the header may only carry header-safe bytes.
    let header = HeaderValue::from_str(deed_signal(signal))
        .unwrap_or(HeaderValue::from_static("caduceus-refusal"));
    response.headers_mut().insert(HeaderName::from_static("x-caduceus-refusal"), header);
    response
}

fn raw_query_payload(query: &str, declaration: &Value) -> Result<Value, DoorFailure> {
    let invalid_signal = declaration
        .get("raw_query_invalid_signal")
        .and_then(Value::as_str)
        .filter(|signal| !signal.is_empty())
        .unwrap_or("caduceus-request-query-invalid");
    let invalid = || {
        DoorFailure::from_error(CaduceusError::refusal(
            StatusCode::BAD_REQUEST,
            invalid_signal.to_owned(),
        ))
    };
    let Some(fields) = declaration.get("raw_query_fields").and_then(Value::as_object) else {
        return Ok(Value::Object(Map::new()));
    };
    let mut payload = Map::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let Some(kind) = fields.get(key.as_ref()).and_then(Value::as_str) else {
            continue;
        };
        let parsed = match kind {
            "string" => json!(value.as_ref()),
            "u64" => json!(value.parse::<u64>().map_err(|_| invalid())?),
            _ => return Err(invalid()),
        };
        if payload.insert(key.into_owned(), parsed).is_some() {
            return Err(invalid());
        }
    }
    Ok(Value::Object(payload))
}

async fn read_payload(
    headers: HeaderMap,
    body: Body,
    declaration: &Value,
) -> Result<IncomingRequestBody, DoorFailure> {
    let body_mode = declaration.get("body").and_then(Value::as_str).unwrap_or("optional");
    let bytes = to_bytes(body, MAX_REQUEST_BODY_BYTES).await
        .map_err(|_| DoorFailure::new(StatusCode::PAYLOAD_TOO_LARGE, "caduceus-request-body-too-large"))?;
    let empty = bytes.is_empty();
    match body_mode {
        "none" | "forbidden" => {
            if !empty {
                return Err(DoorFailure::new(StatusCode::BAD_REQUEST, "caduceus-request-body-not-allowed"));
            }
            Ok(IncomingRequestBody {
                payload: Value::Object(Map::new()),
                envelope: None,
            })
        }
        "optional" | "required" => {
            if empty {
                if body_mode == "required" {
                    return Err(DoorFailure::new(StatusCode::BAD_REQUEST, "caduceus-request-body-required"));
                }
                return Ok(IncomingRequestBody {
                    payload: Value::Object(Map::new()),
                    envelope: None,
                });
            }
            if !content_type_is_json(&headers) {
                return Err(DoorFailure::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "caduceus-request-content-type-invalid"));
            }
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|error| DoorFailure::from_error(CaduceusError::bad_request("caduceus-request-body-invalid").caused_by(error)))?;
            if !value.is_object() {
                return Err(DoorFailure::new(StatusCode::BAD_REQUEST, "caduceus-request-body-object-required"));
            }
            if value.get("schema").and_then(Value::as_str) == Some(crate::protocol::SCHEMA_ID) {
                let object = match value.get("payload") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(map)) => map.clone(),
                    Some(_) => {
                        return Err(DoorFailure::new(StatusCode::BAD_REQUEST, "caduceus-request-body-object-required"));
                    }
                };
                return Ok(IncomingRequestBody {
                    payload: Value::Object(object),
                    envelope: Some(value),
                });
            }
            Ok(IncomingRequestBody {
                payload: value,
                envelope: None,
            })
        }
        _ => Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-body-declaration-invalid")),
    }
}

fn content_type_is_json(headers: &HeaderMap) -> bool {
    headers.get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json") || value.to_ascii_lowercase().ends_with("+json"))
}

async fn dispatch(
    declaration: &Value,
    namespace: &str,
    request_id: &str,
    payload: Value,
    incoming_envelope: Option<Value>,
    receipt_schema: Option<&str>,
    deed: &mut DeedGuard,
) -> Result<DoorReply, DoorFailure> {
    let serve = declaration.get(ARPEGGIO_SERVE).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let finally = declaration.get(ARPEGGIO_FINALLY).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    if serve.is_empty() && finally.is_empty() {
        return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-serve-empty"));
    }
    let deadline = match declaration.get("deadline_seconds") {
        None => DEFAULT_GATE_DEADLINE,
        Some(value) => match value.as_u64().filter(|seconds| *seconds > 0) {
            Some(seconds) => Duration::from_secs(seconds),
            None => return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-deadline-invalid")),
        },
    };

    // A declared stage may share its enclosing route's budget without
    // duplicating a numeric deadline. Unmarked stages keep their own defaults.
    let mut effective_serve = serve.to_vec();
    for step in &mut effective_serve {
        if step.get("deadline_from_route").and_then(Value::as_bool) == Some(true) {
            if declaration.get("deadline_seconds").is_none()
                || step.get("deadline_seconds").is_some()
                || step.get("snake").and_then(Value::as_str).is_none()
                || deadline > MAX_CROSSING_DEADLINE
            {
                return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-deadline-invalid"));
            }
            step["deadline_seconds"] = json!(deadline.as_secs());
        }
    }
    let serve = effective_serve.as_slice();

    let envelope = prepare_gate_envelope(namespace, request_id, &payload, incoming_envelope.clone())
        .map_err(|signal| DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, signal))?;

    let is_chord = is_arpeggio_declaration(declaration, serve, finally);
    let chord_receipt_schema = if is_chord {
        Some(receipt_schema.unwrap_or(CHORD_RECEIPT_SCHEMA))
    } else {
        None
    };
    let validation_schema = receipt_schema.or(chord_receipt_schema);
    // A single snake step can return an aggregate without running a native chord.
    let is_arpeggio = is_chord || validation_schema == Some(CHORD_RECEIPT_SCHEMA);
    if let Some(schema) = validation_schema {
        if crate::protocol::schema::declaration(schema).is_none() {
            return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync"));
        }
    }
    deed.attempted = true;
    let dry_run = payload.get("dry-run").and_then(Value::as_bool) == Some(true);
    let (mut receipt, crossed_stop, crossing_refused, stop_owned_only, orchestration_failure, uncovered_mutator, preflight_input_refused) = if is_chord {
        let result = crate::gate::snake::execute_native_chord(
            namespace, serve, finally, &envelope, chord_receipt_schema.ok_or_else(||
                DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync"))?, deadline,
        ).await;
        run_post_refresh_after_dispatch(declaration, &payload, dry_run);
        let chord = result.map_err(|error| DoorFailure::dispatch(error).after_attempt())?;
        (chord.receipt, None, false, chord.stop_owned_only, chord.orchestration_failure, chord.uncovered_mutator, chord.preflight_input_refused)
    } else {
        let bounded_timeout = deadline.min(MAX_CROSSING_DEADLINE);
        let result = crate::gate::snake::execute_ordered_serve_observed(
            serve, &envelope, Some(bounded_timeout),
        ).await;
        run_post_refresh_after_dispatch(declaration, &payload, false);
        let (crossing, stop_exited) = result.map_err(|error| DoorFailure::dispatch(error).after_attempt())?;
        let crossing_ok = crossing.get("ok").and_then(Value::as_bool) == Some(true);
        let crossed_stop = crossing.get("crossedStop").and_then(Value::as_str).map(ToOwned::to_owned);
        let receipt = crossing.get("receiptPayload").cloned().ok_or_else(|| {
            DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-generic-receipt-missing").after_attempt()
        })?;
        // sbin reports a business refusal both in its bound receipt and by
        // exiting nonzero. A dead child or an unbound/ill-shaped answer is not
        // evidence of a completed stop and cannot select a business status.
        let verdict = receipt.get("ok").and_then(Value::as_bool);
        let invocation_failed = crate::gate::snake::staff_invocation_failed(&receipt);
        let business_refusal = verdict == Some(false) && !invocation_failed && !receipt.receipt_door_blocked()
            && crossed_stop.as_deref().is_some_and(|stop| {
                if is_arpeggio {
                    crate::protocol::schema::aggregate_bound(&receipt, stop)
                        && (crossing.pointer("/stepReceipts/0/ok").and_then(Value::as_bool) == Some(true)
                            || (stop_exited && crate::gate::snake::staff_client_input_refused(&receipt)))
                } else {
                    stop_exited && crate::protocol::schema::bound(&receipt, stop)
                }
            });
        let crossing_refused = crossed_stop.is_some()
            && ((!crossing_ok && !business_refusal) || invocation_failed || verdict.is_none() || receipt.receipt_door_blocked());
        // An opaque Python arpeggio has no out-of-band stage provenance. Only
        // a clean whole crossing with completed, bound stop rows can account
        // for all its stages without relying on a possibly ambiguous refusal.
        let all_stop_owned = is_arpeggio && crossing_ok && receipt.get("stages").and_then(Value::as_array)
            .is_some_and(|stages| !stages.is_empty() && stages.iter().all(|stage| {
                stage["outcome"] == "stage-completed" && stage["receipt"]["ok"] == true
                    && !stage["receipt"].receipt_door_blocked()
                    && stage["transition"].as_str().is_some_and(|stop| crate::protocol::schema::bound(&stage["receipt"], stop))
            }));
        let orchestration_failure = is_arpeggio && receipt.get("stages").and_then(Value::as_array)
            .is_some_and(|stages| stages.iter().any(|stage| stage["outcome"] != "stage-completed"));
        (receipt, crossed_stop, crossing_refused, all_stop_owned, orchestration_failure, false, false)
    };

    project_admitted_envelope(&mut receipt, incoming_envelope.as_ref(), is_chord);
    scrub_door_receipt(declaration, namespace, &mut receipt);
    let crossed_stop = crossed_stop.as_deref();
    if crossed_stop.is_some() && !receipt.is_object() {
        // Malformed child stdout is not a receipt or a safe HTTP witness.
        return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync").after_attempt());
    }
    let bound_stop = crossed_stop.or((!is_chord).then_some(namespace));
    if validation_schema.is_some_and(|schema| {
        if schema == CHORD_RECEIPT_SCHEMA {
            !crate::protocol::schema::aggregate_bound(&receipt, namespace)
        } else {
            !bound_stop.is_some_and(|stop| crate::protocol::schema::bound(&receipt, stop))
        }
    }) {
        crate::gate::snake::attach_door_signal(&mut receipt, "caduceus-schema-desync");
        return Err(DoorFailure::new(StatusCode::SERVICE_UNAVAILABLE, "caduceus-schema-desync").with_witness(receipt, None).after_attempt());
    }
    if !is_chord {
        stamp_door_execution(&mut receipt, crossed_stop.unwrap_or(namespace), incoming_envelope.is_some());
    }
    let changed = declared_receipt_change(validation_schema, bound_stop, is_arpeggio.then_some(namespace), &receipt);
    // Bind the HTTP answer to its own intent only after checking the crossing's stop.
    if !is_chord
        && crossed_stop.is_some_and(|stop| stop != namespace)
        && receipt.get("schema").and_then(Value::as_str) == Some("caduceus.staff.receipt.v1")
    {
        let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
        if let Some(object) = receipt.as_object_mut() {
            object.insert("stop".into(), json!({"noun": noun, "verb": verb}));
        }
    }
    if crossing_refused {
        let status = if crate::gate::snake::staff_invocation_failed(&receipt) {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        crate::gate::snake::attach_door_signal(&mut receipt, "caduceus-agathodaimon-refused");
        return Ok(DoorReply {
            status,
            body: receipt.clone(), receipt, changed, record_gate_deed: true, crossing_refused,
        });
    }
    if declaration.get("mutation_allowed").and_then(Value::as_bool) == Some(true)
        && receipt.get("ok").and_then(Value::as_bool) == Some(true)
    {
        run_post_refresh_on_ok(declaration);
    }
    let body = receipt.clone();
    // The flip-breaker table's broad `failed` row still owns other native faults.
    let flip_breaker_input_refused = namespace
        == "storage/keyman-vault/evict-the-factory-skeleton-key-and-flip-the-ownership-breaker"
        && receipt.receipt_signal() == Some("keyman-field-invalid")
        && crate::gate::snake::staff_client_input_refused(&receipt);
    let status = if flip_breaker_input_refused {
        StatusCode::BAD_REQUEST
    } else {
        status_from_declaration(declaration, &receipt)
            .unwrap_or_else(|| if preflight_input_refused {
                StatusCode::BAD_REQUEST
            } else {
                crate::gate::mutation_status(&receipt)
            })
    };
    let dry_run_no_effect = dry_run && changed == Some(false);
    let record_gate_deed = is_arpeggio && (orchestration_failure || (!stop_owned_only && !dry_run_no_effect
        && (uncovered_mutator || receipt.get("ok").and_then(Value::as_bool) != Some(true) || changed == Some(true))));
    Ok(DoorReply { status, body, receipt, changed, record_gate_deed, crossing_refused })
}

// Never project the execution copy (which may carry load tracing) over the
// original HTTP command. Foreign stop receipts retain their standing echoes.
fn project_admitted_envelope(receipt: &mut Value, envelope: Option<&Value>, native_chord: bool) {
    let Some(envelope) = envelope else { return; };
    // A schema-less native object is stamped as a staff receipt by the
    // response boundary. A named domain answer must not gain an echo here.
    if receipt.is_object() && matches!(receipt.get("schema").and_then(Value::as_str),
        None | Some("caduceus.staff.receipt.v1" | CHORD_RECEIPT_SCHEMA))
        && (native_chord || receipt.get("envelope").is_none()) {
        receipt["envelope"] = envelope.clone();
    }
}

fn stamp_door_execution(receipt: &mut Value, band: &str, explicit_envelope: bool) {
    if !matches!(receipt.get("schema").and_then(Value::as_str),
        Some("caduceus.staff.receipt.v1" | CHORD_RECEIPT_SCHEMA))
        && !(receipt.get("schema").is_none() && explicit_envelope) {
        return;
    }
    let ok = receipt.get("ok").and_then(Value::as_bool).unwrap_or(false);
    super::receipts::append_execution_stamp(receipt, json!({
        "hop": "caduceus",
        "bandPath": band,
        "ok": ok,
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }));
}

fn scrub_door_receipt(declaration: &Value, namespace: &str, receipt: &mut Value) {
    let intent = declaration.get("intent_seat").and_then(Value::as_str).unwrap_or(namespace);
    use crate::shared::secret_fields::{scrub_scoped, ScrubScope};
    scrub_scoped(receipt, ScrubScope::Intent(intent));
}

// Only a boolean declared by the expected public seat can establish a no-op.
// An absent seat, undeclared extension, or malformed value remains unknown.
pub(crate) fn declared_receipt_change(schema: Option<&str>, stop: Option<&str>, routine: Option<&str>, receipt: &Value) -> Option<bool> {
    let schema = schema?;
    let seat_id = if stop.is_some_and(|path| crate::protocol::schema::bound(receipt, path)) {
        "caduceus.staff.receipt.v1"
    } else if schema == CHORD_RECEIPT_SCHEMA
        && routine.is_some_and(|path| crate::protocol::schema::aggregate_bound(receipt, path)) {
        CHORD_RECEIPT_SCHEMA
    } else {
        return None;
    };
    let seat = crate::protocol::schema::declaration(seat_id)?;
    let declared_bool = |name| {
        seat.get("fields").and_then(|fields| fields.get(name))
            .and_then(|field| field.get("type")).is_some_and(|kind| {
                kind.as_str() == Some("boolean") || kind.as_array().is_some_and(|types| {
                    types.iter().any(|entry| entry.as_str() == Some("boolean"))
                })
            })
    };
    let mutation_key = if receipt.get("mutation_performed").is_some() {
        "mutation_performed"
    } else {
        "mutationPerformed"
    };
    declared_bool("changed").then(|| receipt.get("changed").and_then(Value::as_bool)).flatten()
        .or_else(|| declared_bool(mutation_key).then(|| receipt.receipt_mutation_performed()).flatten())
}

fn apply_post_refresh_target(target: &str) {
    if let Some(effects) = super::runtime::effects() {
        (effects.post_refresh)(target);
    }
}

fn run_post_refresh_after_dispatch(declaration: &Value, payload: &Value, dry_run: bool) {
    if dry_run {
        return;
    }
    let Some(entries) = declaration.get("post_refresh").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        let Some(target) = entry.get("target").and_then(Value::as_str) else {
            continue;
        };
        let fire = match entry.get("when").and_then(Value::as_str) {
            Some("always") => true,
            Some("payload_nonempty") => payload.as_object().is_some_and(|v| !v.is_empty()),
            Some("field_present") => entry
                .get("field")
                .and_then(Value::as_str)
                .is_some_and(|field| payload.get(field).is_some_and(|v| !v.is_null())),
            _ => false,
        };
        if fire {
            apply_post_refresh_target(target);
        }
    }
}

fn run_post_refresh_on_ok(declaration: &Value) {
    let Some(entries) = declaration.get("post_refresh").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        if entry.get("when").and_then(Value::as_str) != Some("ok") {
            continue;
        }
        if let Some(target) = entry.get("target").and_then(Value::as_str) {
            apply_post_refresh_target(target);
        }
    }
}

fn first_command(declaration: &Value) -> Option<String> {
    declaration.get("commands")?.as_array()?.first().and_then(|command| {
        command.as_str().map(ToOwned::to_owned)
            .or_else(|| command.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
    })
}

fn receipt_schema(declaration: &Value) -> Option<&str> {
    declaration.get("receipt").and_then(Value::as_str)
}

fn status_from_declaration(declaration: &Value, receipt: &Value) -> Option<StatusCode> {
    let table = declaration.get("status_table")?.as_object()?;
    let ok = receipt.get("ok").and_then(Value::as_bool) == Some(true);
    let status_field = declaration.get("status_field").and_then(Value::as_str).unwrap_or("outcome");
    let outcome = receipt.get(status_field).and_then(Value::as_str);
    let aliases: &[&str] = if ok { &["success", "ok", "true", "2xx"] } else { &["failure", "failed", "refused", "error", "false", "5xx"] };
    let mapped = outcome.and_then(|outcome| table.get(outcome))
        .or_else(|| aliases.iter().find_map(|key| table.get(*key)))?;
    let code = mapped.as_u64().and_then(|value| u16::try_from(value).ok())
        .or_else(|| mapped.as_str().and_then(|value| value.parse::<u16>().ok()))?;
    StatusCode::from_u16(code).ok()
}

fn receipt_signal(receipt: &Value) -> Option<&str> {
    receipt.receipt_signal()
        .or_else(|| receipt.get("signal").and_then(Value::as_str).filter(|signal| !signal.is_empty()))
}

fn refusal_receipt(signal: &str, observed: Value, could_change_to: Value, attempt: Value) -> Value {
    json!({
        "schema": "caduceus.staff.receipt.v1",
        "ok": false,
        "observed": observed,
        "could_change_to": could_change_to,
        "attempt": attempt,
        "final_receipt": {"ok": false, "first_missing_signal": signal, "stamps": []},
        "first_missing_signal": signal,
    })
}

fn error_response(
    status: StatusCode,
    namespace: &str,
    method: &Method,
    command: &str,
    signal: &str,
    stopped_at: Option<&str>,
) -> Response {
    json_door_response(status, error_body(namespace, method, command, signal, stopped_at))
}

fn error_body(namespace: &str, method: &Method, command: &str, signal: &str, stopped_at: Option<&str>) -> Value {
    let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
    let attempt = match stopped_at {
        Some(step) => json!({"attempted": false, "step": step}),
        None => json!({"attempted": null}),
    };
    let mut receipt = refusal_receipt(
        signal,
        json!({"route": format!("/api/v1/{namespace}"), "method": method.as_str()}),
        Value::Null,
        attempt,
    );
    receipt["stop"] = json!({"noun": noun, "verb": verb});
    receipt["command"] = json!(command);
    receipt
}

pub(crate) fn missing_field_receipt(
    namespace: &str,
    method: &Method,
    command: &str,
    field: &str,
) -> Value {
    let signal = "caduceus-one-name-required-field-missing";
    let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
    let mut receipt = refusal_receipt(signal,
        json!({"route": format!("/api/v1/{namespace}"), "method": method.as_str(), "missing_field": field}),
        Value::Null, json!({"attempted": false, "step": "payload"}));
    receipt["stop"] = json!({"noun": noun, "verb": verb});
    receipt["command"] = json!(command);
    receipt
}

fn missing_field_response(namespace: &str, method: &Method, command: &str, field: &str) -> Response {
    json_door_response(
        StatusCode::BAD_REQUEST,
        missing_field_receipt(namespace, method, command, field),
    )
}

fn finish_failure(
    namespace: &str,
    method: &Method,
    command: &str,
    step: &str,
    failure: DoorFailure,
) -> Response {
    error_response(failure.error.status_code(), namespace, method, command, failure.error.wire_message(), Some(step))
}

fn routing_refusal(status: StatusCode, signal: &str, method: Method, uri: Uri) -> Response {
    json_door_response(status, routing_refusal_body(signal, &method, uri.path()))
}

fn routing_refusal_body(signal: &str, method: &Method, path: &str) -> Value {
    // No stop was selected. Observe the path, not its query or request body.
    refusal_receipt(
        signal,
        json!({"path": path, "method": method.as_str()}),
        json!({"doors": crate::protocol::selected::SELECTED_DISCOVERY}),
        json!({"attempted": false}),
    )
}

pub(crate) async fn route_not_found(method: Method, uri: Uri) -> Response {
    routing_refusal(StatusCode::NOT_FOUND, "caduceus-http-route-not-found", method, uri)
}

pub(crate) async fn method_not_allowed(method: Method, uri: Uri) -> Response {
    routing_refusal(StatusCode::METHOD_NOT_ALLOWED, "caduceus-http-method-not-allowed", method, uri)
}

fn request_id(_headers: &HeaderMap) -> String {
    // A caller-controlled correlation header is not safe ledger metadata.
    uuid::Uuid::new_v4().to_string()
}

fn deed_signal(signal: &str) -> &str {
    if signal.len() <= 64 && signal.split('-').all(|part| {
        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    }) {
        signal
    } else {
        "caduceus-actuator-refused"
    }
}

fn deed_missing_field(witness: Option<&Value>) -> Option<&str> {
    let witness = witness?;
    let failed = witness.receipt_failed_stage();
    let receipt = failed.and_then(|id| witness.get("stages").and_then(Value::as_array)?
        .iter().find(|stage| stage.get("stage_id").and_then(Value::as_str) == Some(id))?
        .get("receipt")).unwrap_or(witness);
    let field = receipt.receipt_missing_field()?;
    let mut bytes = field.bytes();
    let first = bytes.next()?;
    if field.len() <= 32 && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
        Some(field)
    } else {
        None
    }
}

pub(crate) fn record_deed(
    declaration: &Value,
    request_id: &str,
    actor: &str,
    elapsed: Duration,
    outcome: &str,
    signal: &str,
    witness: Option<&Value>,
) {
    let namespace = declaration.get("namespace").and_then(Value::as_str).unwrap_or("generic");
    let aggregate = witness.filter(|value| value.get("routine_id").and_then(Value::as_str).is_some());
    let stages = aggregate.and_then(|value| value.get("stages")).and_then(Value::as_array);
    // The full stage list remains in the reply. Keep the log summary bounded
    // as stage counts grow, and keep ids and outcomes paired.
    let mut stage_ids=Vec::new();
    let mut stage_outcomes=Vec::new();
    let mut budget=200usize;
    let mut stage_count=0usize;
    for stage in stages.into_iter().flatten().take(32) {
        stage_count += 1;
        let Some(id)=stage.get("stage_id").and_then(Value::as_str) else { continue; };
        let Some(result)=stage.get("outcome").and_then(Value::as_str) else { continue; };
        if id.is_empty() || id.len()>48 || !id.chars().all(|c|c.is_ascii_alphanumeric() || "_.-".contains(c)) || !matches!(result,"stage-completed"|"stage-refused"|"stage-skipped") { continue; }
        let cost=id.len()+result.len()+8;
        if cost>budget { continue; }
        budget-=cost;
        stage_ids.push(id.to_owned());
        stage_outcomes.push(result.to_owned());
    }
    let failed_stage = aggregate.and_then(Value::receipt_failed_stage)
        .filter(|stage| !stage.is_empty() && stage.len() <= 48
            && stage.chars().all(|character| character.is_ascii_alphanumeric() || "_.-".contains(character)))
        .map(|stage| Value::String(stage.to_owned()))
        .unwrap_or(Value::Null);
    let ok = outcome == "success";
    super::reflect_deed(json!({
        "organ": "caduceus",
        "kind": "generic-http-door",
        "level": if ok { "info" } else { "error" },
        "ok": ok,
        "message": "generic HTTP deed",
        "correlation_id": request_id,
        "attributes_redacted": {
            "who": actor,
            "verb": "http",
            "target": namespace,
            "routine_id": namespace,
            "request_id": request_id,
            "outcome": outcome,
            "duration_ms": elapsed.as_millis().min(u64::MAX as u128) as u64,
            "stage_ids": stage_ids,
            "stage_outcomes": stage_outcomes,
            "stage_count": stage_count,
            "failed_stage": failed_stage,
            "signal": deed_signal(signal),
            "first_missing_field": deed_missing_field(witness),
        }
    }));
}
