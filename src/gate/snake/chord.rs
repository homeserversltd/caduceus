//! Execute an arpeggio's stages, references, rescue, and finalizers.
use crate::protocol::receipt_fields::{receipt_member_names, ReceiptFields};
use super::{execute_with_timeout_and_bound, over_bound_receipt, safe_band_path, MAX_CHORD_OUTPUT_BYTES};
use crate::error::CaduceusError;
use crate::shared::secret_fields::{self, chord_reference_names_secret};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

struct NativeChordState {
    stages: Vec<Value>,
    snake_preflight_input_refused: bool,
    stop_owned_stages: usize,
    stop_owned_refusals: usize,
    uncovered_mutator: bool,
    completed: HashSet<String>,
    receipts: HashMap<String, (String, Value)>,
    seen: HashSet<String>,
    failed_stage: Option<String>,
    first_missing_signal: Option<String>,
    skip_serve: bool,
    settled_by: Option<String>,
    finally_skipped: bool,
    // Confirmed change wins over an unknown report from another mutator.
    changed: Option<bool>,
    next_ordinal: usize,
}

pub(crate) struct ChordExecution {
    pub(crate) receipt: Value,
    pub(crate) preflight_input_refused: bool,
    pub(crate) stop_owned_only: bool,
    pub(crate) orchestration_failure: bool,
    pub(crate) uncovered_mutator: bool,
}

fn native_chord_mark_failed(state: &mut NativeChordState, stage_id: &str, signal: &str) {
    if state.failed_stage.is_none() {
        state.failed_stage = Some(stage_id.to_owned());
        state.first_missing_signal = Some(signal.to_owned());
    }
}

fn native_chord_stage_row(
    stage_id: &str,
    transition: &str,
    outcome: &str,
    arguments: Value,
    receipt: Value,
) -> Value {
    let mut arguments = arguments;
    let mut receipt = receipt;
    secret_fields::scrub(&mut arguments, Some(transition));
    secret_fields::scrub(&mut receipt, Some(transition));
    secret_fields::payload(&mut arguments, transition, redact_chord_field);
    secret_fields::receipt(&mut receipt, transition, redact_chord_field);
    json!({
        "stage_id": stage_id,
        "transition": transition,
        "outcome": outcome,
        "arguments": arguments,
        "receipt": receipt
    })
}

fn redact_chord_field(field: &mut Value) {
    *field = json!("[REDACTED]");
}

fn stage_id(step: &Value, ordinal: usize) -> String {
    step.get("stage_id").and_then(Value::as_str).filter(|id| !id.is_empty())
        .map(ToOwned::to_owned).unwrap_or_else(|| format!("step-{ordinal}"))
}

fn attach_chord_receipt_parts(receipt: &mut Value, declared_stage_ids: &[String], envelope: &Value) {
    if receipt["schema"] != crate::gate::door::CHORD_RECEIPT_SCHEMA {
        return;
    }
    let stages: Vec<_> = receipt["stages"].as_array().into_iter().flatten().map(|stage| {
        json!({"stage_id": stage["stage_id"], "outcome": stage["outcome"]})
    }).collect();
    let attempted = !stages.is_empty();
    receipt["observed"] = if attempted {
        json!({"routine_id": receipt["routine_id"], "stageCount": stages.len()})
    } else {
        Value::Null
    };
    receipt["could_change_to"] = if declared_stage_ids.is_empty() {
        Value::Null
    } else {
        json!({"stages": declared_stage_ids})
    };
    receipt["attempt"] = json!({"attempted": attempted, "stages": stages});
    let stamps: Vec<_> = receipt["stages"].as_array().into_iter().flatten()
        .filter(|stage| stage["outcome"] != "stage-skipped")
        .map(|stage| json!({"stage_id": stage["stage_id"], "transition": stage["transition"], "outcome": stage["outcome"]}))
        .collect();
    receipt["final_receipt"] = json!({
        "ok": receipt["ok"],
        "first_missing_signal": receipt.receipt_signal_for_write(),
        "failed_stage": receipt.receipt_stage_field(),
        "stamps": stamps,
    });
    let mut safe = envelope.clone();
    crate::shared::secret_fields::scrub(&mut safe, receipt["routine_id"].as_str());
    receipt["envelope"] = safe;
}

fn stage_supports_dry_run(step: &Value) -> bool {
    // PID 2 coordination currently performs the act directly; it has no
    // rehearsal mode. A declarative marker cannot make that implementation safe.
    if step.get("native").is_some() { return false; }
    let declares_dry_run = |value: &Value| ["dry-run", "dry_run"].iter().any(|field| {
        value.get(*field).and_then(Value::as_bool) == Some(true)
    });
    declares_dry_run(step) || step.get("snake").or_else(|| step.get("rust"))
        .and_then(Value::as_str).is_some_and(|target| {
            crate::gate::declared_routes::selected_route_declarations().get(target)
                .is_some_and(declares_dry_run)
                || crate::protocol::schema::intent_supports_dry_run(target)
        })
}

fn native_chord_dotted_lookup(value: &Value, path: &str, receipt: bool) -> Option<Value> {
    if path.is_empty() {
        return None;
    }
    let mut current = value;
    let mut segments = path.split('.').peekable();
    while let Some(segment) = segments.next() {
        if segment.is_empty() {
            return None;
        }
        current = if receipt && segments.peek().is_none() { current.receipt_member(segment) } else { current.get(segment) }?;
    }
    Some(current.clone())
}

fn native_chord_resolve_reference(
    reference: &str,
    request_payload: &Value,
    receipts: &HashMap<String, (String, Value)>,
    routine_id: &str,
    allow_unrun: bool,
) -> Result<Value, CaduceusError> {
    let is_secret = |reference: &str| chord_reference_names_secret(reference, routine_id,
        |id| receipts.get(id).map(|(intent, _)| intent.as_str()), secret_fields::intent_reference);
    let alias_secret = reference.starts_with("stages.") && reference.contains(".receipt.")
        && reference.rsplit_once('.').is_some_and(|(prefix, key)| {
            receipt_member_names(key).is_some_and(|(canonical, legacy)| {
                let alternate = if key == canonical { legacy } else { canonical };
                is_secret(&format!("{prefix}.{alternate}"))
            })
        });
    if is_secret(reference) || alias_secret {
        return Err(CaduceusError::unavailable("chord-ref-secret"));
    }
    let resolved = if let Some(path) = reference.strip_prefix("request.payload.") {
        native_chord_dotted_lookup(request_payload, path, false)
    } else {
        reference.strip_prefix("stages.").and_then(|rest| rest.split_once(".receipt."))
            .filter(|(id, path)| !id.is_empty() && !path.is_empty())
            .and_then(|(id, path)| match receipts.get(id) {
                Some((_, receipt)) => native_chord_dotted_lookup(receipt, path, true),
                None if allow_unrun => Some(Value::Null),
                None => None,
            })
    };
    resolved.ok_or_else(|| CaduceusError::unavailable("caduceus-chord-ref-unresolved"))
}

fn native_chord_resolve_arguments(
    value: &Value,
    request_payload: &Value,
    receipts: &HashMap<String, (String, Value)>,
    routine_id: &str,
    allow_unrun: bool,
) -> Result<Value, CaduceusError> {
    if let Some(object) = value.as_object() {
        if object.len() == 1 {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                return native_chord_resolve_reference(reference, request_payload, receipts, routine_id, allow_unrun);
            }
        }
        let mut resolved = serde_json::Map::new();
        for (key, entry) in object {
            resolved.insert(
                key.clone(),
                native_chord_resolve_arguments(entry, request_payload, receipts, routine_id, allow_unrun)?,
            );
        }
        return Ok(Value::Object(resolved));
    }
    if let Some(array) = value.as_array() {
        return array
            .iter()
            .map(|entry| native_chord_resolve_arguments(entry, request_payload, receipts, routine_id, allow_unrun))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    Ok(value.clone())
}

fn native_chord_request_envelope(
    base_envelope: &Value,
    routine_id: &str,
    stage_id: &str,
    transition: &str,
    arguments: &Value,
) -> Result<Value, CaduceusError> {
    let mut envelope = base_envelope.clone();
    let object = envelope
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;

    let mut payload = match object.get("payload") {
        Some(Value::Object(payload)) => payload.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-request-payload-not-object")),
    };
    let stage_arguments = arguments
        .as_object()
        .ok_or_else(|| CaduceusError::unavailable("caduceus-chord-stage-arguments-invalid"))?;
    for (key, value) in stage_arguments {
        payload.insert(key.clone(), value.clone());
    }
    // A stage's argument overlay cannot turn a caller's rehearsal into an act.
    if object.get("payload").and_then(|payload| payload.get("dry-run")).and_then(Value::as_bool) == Some(true) {
        payload.insert("dry-run".into(), json!(true));
    }
    object.insert("payload".into(), Value::Object(payload));

    let mut routine = match object.get("routine") {
        Some(Value::Object(routine)) => routine.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-routine-not-object")),
    };
    let mut stage = match routine.get("stage") {
        Some(Value::Object(stage)) => stage.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-stage-not-object")),
    };
    stage.insert("stage_id".into(), json!(stage_id));
    let mut safe_arguments = arguments.clone();
    secret_fields::scrub(&mut safe_arguments, Some(transition));
    secret_fields::payload(&mut safe_arguments, transition, redact_chord_field);
    let mut safe_request = base_envelope.clone();
    secret_fields::scrub(&mut safe_request, Some(transition));
    secret_fields::envelope(&mut safe_request, routine_id, redact_chord_field);
    // The effective stage can give meaning to inherited payload fields.
    secret_fields::envelope(&mut safe_request, transition, redact_chord_field);
    stage.insert("arguments".into(), safe_arguments);
    routine.insert("request".into(), safe_request);
    routine.insert("routine_id".into(), json!(routine_id));
    routine.insert("stage".into(), Value::Object(stage));
    object.insert("routine".into(), Value::Object(routine));
    Ok(envelope)
}

async fn native_chord_run_steps(
    routine_id: &str,
    route_steps: &[Value],
    base_envelope: &Value,
    request_payload: &Value,
    total_started: Instant,
    total_deadline: Duration,
    is_finally: bool,
    is_rescue: bool,
    is_ring: bool,
    state: &mut NativeChordState,
) {
    for raw_step in route_steps {
        let ordinal = state.next_ordinal;
        state.next_ordinal += 1;
        let step_id = stage_id(raw_step, ordinal);
        let transition = raw_step
            .get("snake")
            .or_else(|| raw_step.get("rust"))
            .or_else(|| raw_step.get("native"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let required = raw_step
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let declared_arguments = raw_step
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let unique_stage_id = state.seen.insert(step_id.clone());

        if is_rescue {
            let triggered = raw_step.get("on_refusal_of").and_then(Value::as_array)
                .is_some_and(|ids| ids.iter().filter_map(Value::as_str).any(|id|
                    state.stages.iter().any(|row| row.get("stage_id").and_then(Value::as_str) == Some(id)
                        && row.get("outcome").and_then(Value::as_str) == Some("stage-refused"))));
            let dependencies_met = raw_step.get("depends_on").and_then(Value::as_array)
                .is_none_or(|ids| ids.iter().all(|id| id.as_str().is_some_and(|id| state.completed.contains(id))));
            if state.settled_by.is_some() || !triggered || !dependencies_met {
                state.stages.push(native_chord_stage_row(&step_id, &transition, "stage-skipped", declared_arguments,
                    json!({"ok":false,"first_missing_signal":"caduceus-chord-rescue-not-triggered"})));
                continue;
            }
        }

        if !is_finally && !is_rescue && state.settled_by.is_some() {
            let mut row = native_chord_stage_row(&step_id, &transition, "stage-skipped", declared_arguments, Value::Null);
            row["skipped_by"] = json!("settled");
            state.stages.push(row);
            continue;
        }
        if !is_finally && !is_rescue && state.skip_serve {
            let signal = if state.failed_stage.is_none() && required {
                "caduceus-chord-total-deadline-exceeded"
            } else {
                "caduceus-chord-required-stage-refused"
            };
            if required && state.failed_stage.is_none() {
                native_chord_mark_failed(state, &step_id, signal);
            }
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-skipped",
                declared_arguments,
                json!({"ok":false,"first_missing_signal":signal}),
            ));
            continue;
        }

        let parsed_step = crate::gate::discovery::RouteStep::from_value(raw_step);
        let step = match parsed_step {
            Ok(step) => step,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    declared_arguments,
                    json!({"ok":false,"first_missing_signal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        if !unique_stage_id {
            let signal = "caduceus-chord-stage-id-duplicate";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"first_missing_signal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        if let Some(dependency) = step
            .depends_on
            .iter()
            .find(|dependency| !state.completed.contains(*dependency))
        {
            if is_finally {
                state.finally_skipped = true;
                state.first_missing_signal.get_or_insert_with(|| "caduceus-chord-finally-dependency-not-completed".to_owned());
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-skipped",
                    declared_arguments,
                    json!({"ok":false,"dependency":dependency,"first_missing_signal":"caduceus-chord-finally-dependency-not-completed"}),
                ));
                continue;
            }
            let signal = "caduceus-chord-dependency-unresolved";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"dependency":dependency,"first_missing_signal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        if raw_step.get("arguments").is_some() && !declared_arguments.is_object() {
            let signal = "caduceus-chord-stage-arguments-invalid";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"first_missing_signal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        let allow_unrun = is_rescue || is_finally;
        let resolved_arguments = match native_chord_resolve_arguments(
            &declared_arguments,
            request_payload,
            &state.receipts,
            routine_id,
            allow_unrun,
        ) {
            Ok(arguments) => arguments,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    declared_arguments,
                    json!({"ok":false,"first_missing_signal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let snake = match step.snake.as_deref().map(safe_band_path).transpose() {
            Ok(snake) => snake,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"first_missing_signal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        // This is the cutoff for the current phase, not the serve cutoff.
        let remaining = total_deadline.saturating_sub(total_started.elapsed());
        if remaining.is_zero() && !is_finally {
            let signal = "caduceus-chord-total-deadline-exceeded";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-skipped",
                resolved_arguments,
                json!({"ok":false,"first_missing_signal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally {
                state.skip_serve = true;
            }
            continue;
        }

        let leaf_deadline = crate::gate::declared_routes::selected_route_declarations().get(routine_id)
            .and_then(|declaration| declaration.get("deadline_seconds").and_then(Value::as_u64))
            .unwrap_or(total_deadline.as_secs());
        let deadline_cap = if !is_finally && raw_step.get("receipt").and_then(Value::as_str) == Some("caduceus.chord.receipt.v1") {
            leaf_deadline
        } else {
            leaf_deadline.min(600)
        };
        let stage_timeout = match step.deadline_seconds {
            Some(seconds) if seconds == 0 || seconds > deadline_cap => {
                let signal = "caduceus-snake-timeout-out-of-range";
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"first_missing_signal":signal}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
            Some(seconds) => Duration::from_secs(seconds),
            None => Duration::from_secs(30),
        };
        // Cleanup keeps its own bounded budget even when earlier work overruns.
        let stage_timeout = if is_finally {
            stage_timeout.min(Duration::from_secs(deadline_cap))
        } else {
            stage_timeout.min(remaining)
        };

        let stage_envelope = match native_chord_request_envelope(
            base_envelope,
            routine_id,
            &step_id,
            &transition,
            &resolved_arguments,
        ) {
            Ok(envelope) => envelope,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"first_missing_signal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let crossed_snake = snake.clone();
        let result = if let Some(stage_snake) = snake {
            let context = crate::shared::load_trace::current();
            tokio::task::spawn_blocking(move || {
                crate::shared::load_trace::with_blocking_context(context, || {
                    execute_with_timeout_and_bound(&stage_snake, &stage_envelope, stage_timeout, MAX_CHORD_OUTPUT_BYTES)
                })
            }).await.map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))
                .and_then(|result| result)
        } else if let Some(native) = step.native.as_deref() {
            let id = resolved_arguments.get("routine_id").or_else(|| resolved_arguments.get("schedule_id"))
                .and_then(Value::as_str).filter(|id| !id.is_empty()).map(str::to_owned);
            let acquired=resolved_arguments.get("acquired").and_then(Value::as_bool);
            let native = native.to_owned();
            let is_swap=routine_id=="storage/nas/role/swap";
            #[cfg(leaf_pid2)]
            let deadline=Instant::now()+stage_timeout;
            tokio::task::spawn_blocking(move || {
                #[cfg(leaf_pid2)]
                let reply: Result<Value, String> = match (native.as_str(), id.as_deref()) {
                    ("pid2/hold", Some(id)) => {
                        let receipt = (crate::gate::runtime::pid2()?.hold)(id, is_swap)?;
                        // HomeServer's swap is safe only when both continuity
                        // routines were actually registered and held. Other
                        // profiles retain the no-op for an absent routine.
                        if is_swap && receipt.get("held").and_then(Value::as_bool)!=Some(true)
                            && crate::protocol::profile_routes::ACTIVE_PROFILE == "homeserver" {
                            return Err(format!("pid2-swap-routine-not-registered: {id}"));
                        }
                        if let Err(signal) = (crate::gate::runtime::pid2()?.quiesce)(id,deadline) {
                            if receipt.get("acquired").and_then(Value::as_bool)==Some(true) {
                                let rollback = (crate::gate::runtime::pid2()?.release)(id, is_swap);
                                if let Err(error)=rollback { return Err(format!("{signal}; pid2-hold-rollback-failed: {error}")); }
                            }
                            Err(signal)
                        } else { Ok(receipt) }
                    },
                    ("pid2/schedule-disable", Some(id)) => (crate::gate::runtime::pid2()?.pause_for_swap)(id),
                    ("pid2/release", _) if is_swap && acquired==Some(false) => Ok(json!({"ok":true,"changed":false})),
                    ("pid2/release", Some(id)) if is_swap && acquired==Some(true) => (crate::gate::runtime::pid2()?.release)(id, true),
                    ("pid2/release", _) if is_swap && acquired.is_none() => Err("pid2-swap-hold-ownership-missing".into()),
                    ("pid2/release", Some(id)) if !is_swap => (crate::gate::runtime::pid2()?.release)(id, false),
                    ("pid2/hold" | "pid2/release" | "pid2/schedule-disable", None) => Err("caduceus-chord-native-id-required".into()),
                    _ => Err("caduceus-chord-native-unknown".into()),
                };
                #[cfg(not(leaf_pid2))]
                let reply: Result<Value,String> = { let _ = (native,id,is_swap,acquired); Err("caduceus-pid2-leaf-unavailable".into()) };
                reply.map(|receipt| json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true),"receiptPayload":receipt}))
            }).await.map_err(|error| CaduceusError::unavailable("caduceus-blocking-task-join-failed").caused_by(error))
                .and_then(|result| result.map_err(|message| CaduceusError::unavailable("caduceus-pid2-chord-stage-failed").with_wire_message(message)))
        } else if let Some(primitive) = step.rust.as_deref() {
            match crate::gate::door::validate_gate_envelope(&stage_envelope) {
                Err(error) => Err(error),
                Ok(()) => match tokio::time::timeout(stage_timeout, crate::gate::execute_primitive(primitive, &stage_envelope)).await {
                    Ok(Ok(receipt)) => Ok(json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true), "receiptPayload":receipt})),
                    Ok(Err(signal)) => Err(signal),
                    Err(_) => Err(CaduceusError::unavailable("caduceus-rust-primitive-timeout")),
                },
            }
        } else { Err(CaduceusError::unavailable("gate-route-step-must-name-one-band")) };

        let mut stop_replied = false;
        let (mut outcome, receipt, mut failure_signal) = match result {
            Err(signal) => {
                // A timed-out or broken mutating crossing cannot prove it changed nothing.
                if !is_ring && state.changed != Some(true) { state.changed = None; }
                match crossed_snake.as_deref().and_then(|path| over_bound_receipt(path, &signal)) {
                    Some(receipt) => {
                        let head = receipt.receipt_signal()
                            .unwrap_or("caduceus-agathodaimon-output-too-large").to_owned();
                        ("stage-refused", receipt, Some(head))
                    },
                    None => {
                        let mut receipt = json!({"ok":false,"first_missing_signal":signal.wire_message()});
                        if let Some(path) = crossed_snake.as_deref() {
                            let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
                            receipt["stop"] = json!({"noun": noun, "verb": verb});
                        }
                        ("stage-refused", receipt, Some(signal.to_string()))
                    }
                }
            },
            Ok(result) => {
                let receipt = result
                    .get("receiptPayload")
                    .cloned()
                    .unwrap_or(Value::Null);
                let crossing_ok = result.get("ok").and_then(Value::as_bool) == Some(true);
                let receipt_ok = receipt.get("ok").and_then(Value::as_bool) == Some(true);
                let stage_declaration = crate::gate::declared_routes::selected_route_declarations().get(transition.as_str());
                let expected_schema = raw_step.get("receipt").and_then(Value::as_str).map(ToOwned::to_owned)
                    .or_else(|| stage_declaration.and_then(|d| d.get("receipt").and_then(Value::as_str)).map(ToOwned::to_owned));
                let stage_stop = raw_step.get("snake").and_then(Value::as_str);
                let schema_ok = expected_schema.as_deref().is_none_or(|schema| {
                    (schema != "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|stop| crate::protocol::schema::bound(&receipt, stop)))
                        || (schema == "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|path| crate::protocol::schema::aggregate_bound(&receipt, path)))
                }) && (expected_schema.is_some() || crossed_snake.as_deref().is_none_or(|path| {
                    receipt.get("stop").is_none() || {
                        let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
                        receipt.pointer("/stop/noun").and_then(Value::as_str) == Some(noun)
                            && receipt.pointer("/stop/verb").and_then(Value::as_str) == Some(verb)
                    }
                }));
                if !schema_ok && result.receipt_signal()
                    != Some("caduceus-agathodaimon-output-too-large") {
                    if !is_ring && state.changed != Some(true) { state.changed = None; }
                    ("stage-refused", receipt, Some("caduceus-schema-desync".to_owned()))
                } else {
                    // Retain crossing provenance that the aggregate stage row
                    // cannot show: a bound child chord exited after preflight.
                    if !is_ring && !is_finally && !is_rescue && required
                        && schema_ok && expected_schema.as_deref() == Some("caduceus.chord.receipt.v1")
                        && super::stop_exited(&result) && super::staff_client_input_refused(&receipt)
                    {
                        state.snake_preflight_input_refused = true;
                    }
                    stop_replied = schema_ok && super::stop_exited(&result)
                        && !super::staff_invocation_failed(&receipt)
                        && !receipt.receipt_door_blocked()
                        && (crossing_ok && receipt_ok || receipt.get("ok").and_then(Value::as_bool) == Some(false))
                        && crossed_snake.as_deref().is_some_and(|path| crate::protocol::schema::bound(&receipt, path));
                    if !is_ring {
                        let stage_changed = if crossed_snake.is_none() {
                            // Native and Rust stages produce their own in-process receipts,
                            // not a staff receipt bound to a snake stop.
                            receipt.get("changed").and_then(Value::as_bool)
                                .or_else(|| receipt.receipt_mutation_performed())
                        } else {
                            crate::gate::door::declared_receipt_change(expected_schema.as_deref(), stage_stop, stage_stop, &receipt)
                        };
                        if crossed_snake.is_none() && stage_changed != Some(false)
                            && stage_declaration.and_then(|d| d.get("mutation_allowed")).and_then(Value::as_bool)
                                .or_else(|| crate::protocol::schema::intent_mutation_allowed(&transition)) != Some(false)
                        {
                            state.uncovered_mutator = true;
                        }
                        state.changed = match (state.changed, stage_changed) {
                            (Some(true), _) | (_, Some(true)) => Some(true),
                            (Some(false), Some(false)) => Some(false),
                            _ => None,
                        };
                    }
                    if crossing_ok && receipt_ok {
                        ("stage-completed", receipt, None)
                    } else {
                        let signal = receipt
                            .receipt_signal()
                            .or_else(|| result.receipt_signal())
                            .unwrap_or("caduceus-agathodaimon-refused")
                            .to_owned();
                        ("stage-refused", receipt, Some(signal))
                    }
                }
            }
        };

        if is_ring && step_id == "observe" && outcome == "stage-completed" {
            match receipt.pointer("/result/diff/empty").and_then(Value::as_bool) {
                Some(true) => state.settled_by = Some(step_id.clone()),
                Some(false) => {},
                None => {
                    outcome = "stage-refused";
                    failure_signal = Some("ouroboros-observe-shape-invalid".to_owned());
                    stop_replied = false;
                }
            }
        }
        if stop_replied && !(is_finally && outcome == "stage-refused") {
            state.stop_owned_stages += 1;
            if outcome == "stage-refused" {
                state.stop_owned_refusals += 1;
            }
        }
        if outcome == "stage-completed" {
            state.completed.insert(step_id.clone());
        }
        if !receipt.is_null() {
            state.receipts.insert(step_id.clone(), (transition.clone(), receipt.clone()));
        }
        if !is_ring && !is_finally && !is_rescue && outcome == "stage-completed"
            && raw_step.get("settles_on").and_then(Value::as_str)
                .and_then(|path| native_chord_dotted_lookup(&receipt, path, true)).as_ref() == Some(&Value::Bool(true)) {
            state.settled_by = Some(step_id.clone());
        }
        if let Some(signal) = failure_signal.as_deref() {
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
        }
        state.stages.push(native_chord_stage_row(
            &step_id,
            &transition,
            outcome,
            resolved_arguments,
            receipt,
        ));
    }
}

/// Execute the declaration's serve chord and unconditional finally chord.
/// `routine_id` is the declaration namespace, independent of request values.
pub(crate) async fn execute_native_chord(
    namespace: &str,
    serve: &[Value],
    finally: &[Value],
    base_envelope: &Value,
    receipt_schema: &str,
    total_deadline: Duration,
) -> Result<ChordExecution, CaduceusError> {
    // Own the complete chord, including its lease and finalizers, separately
    // from the requesting future so a disconnected caller cannot abandon it.
    let namespace=namespace.to_owned();
    let serve=serve.to_vec();
    let finally=finally.to_vec();
    let base_envelope=base_envelope.clone();
    let receipt_schema=receipt_schema.to_owned();
    tokio::spawn(async move {
        execute_owned_chord(&namespace,&serve,&finally,&base_envelope,&receipt_schema,total_deadline).await
    }).await.map_err(|error| CaduceusError::unavailable("caduceus-chord-owner-task-failed").caused_by(error))?
}

async fn execute_owned_chord(
    namespace: &str,
    serve: &[Value],
    finally: &[Value],
    base_envelope: &Value,
    receipt_schema: &str,
    total_deadline: Duration,
) -> Result<ChordExecution, CaduceusError> {
    if namespace.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-namespace-missing"));
    }
    if receipt_schema.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-receipt-schema-missing"));
    }
    if total_deadline.is_zero() {
        return Err(CaduceusError::unavailable("caduceus-chord-total-deadline-out-of-range"));
    }
    if serve.is_empty() && finally.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-empty"));
    }
    let routine_id = namespace;
    // The generic door already supplies the namespace; read the same compiled
    // declaration so adding rescue does not alter its existing call boundary.
    let declaration = crate::gate::declared_routes::selected_route_declarations().get(namespace);
    let rescue = declaration.and_then(|d| d.get(crate::gate::door::ARPEGGIO_RESCUE))
        .and_then(Value::as_array).cloned().unwrap_or_default();
    let stage_budget = |steps: &[Value]| steps.iter().fold(0u64, |sum, step| {
        sum.saturating_add(step.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 600))
    });
    let finalizer_seconds = stage_budget(finally);
    let rescue_seconds = stage_budget(&rescue);
    let ring = declaration.and_then(|d| d.get(crate::gate::door::ARPEGGIO_OUROBOROS));
    let ring_steps = if let Some(ring) = ring {
        let path = ring.get("observe").and_then(Value::as_str)
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-observe-path-invalid"))?;
        let safe = safe_band_path(path)?;
        if safe != path { return Err(CaduceusError::unavailable("ouroboros-observe-path-invalid")); }
        let observe_route = crate::gate::declared_routes::selected_route_declarations().get(path);
        let mutation_allowed = match observe_route.and_then(|route| route.get("mutation_allowed")) {
            Some(value) => value.as_bool(),
            None => crate::protocol::schema::intent_mutation_allowed(path),
        };
        if mutation_allowed != Some(false) {
            return Err(CaduceusError::unavailable("ouroboros-observe-not-read-only"));
        }
        let arguments = match ring.get("arguments") {
            None => serde_json::Map::new(),
            Some(Value::Object(arguments)) => arguments.clone(),
            Some(_) => return Err(CaduceusError::unavailable("ouroboros-arguments-invalid")),
        };
        let deadline = |name: &str| ring.get(name).and_then(Value::as_u64)
            .filter(|seconds| *seconds > 0 && *seconds <= 600 && *seconds <= total_deadline.as_secs())
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-deadline-invalid"));
        let observe_deadline = deadline("deadline_seconds")?;
        let reobserve_deadline = deadline("reobserve_deadline_seconds")?;
        if observe_deadline.saturating_add(reobserve_deadline).saturating_add(finalizer_seconds)
            .saturating_add(rescue_seconds) > total_deadline.as_secs() {
            return Err(CaduceusError::unavailable("ouroboros-deadline-budget-invalid"));
        }
        let mut observe_args = arguments.clone();
        observe_args.insert("settle".into(), json!(false));
        let mut reobserve_args = arguments;
        reobserve_args.insert("settle".into(), json!(true));
        Some((json!({"stage_id":"observe", "snake":path, "arguments":observe_args, "deadline_seconds":observe_deadline}),
              json!({"stage_id":"reobserve", "snake":path, "arguments":reobserve_args, "deadline_seconds":reobserve_deadline}),
              reobserve_deadline))
    } else { None };
    // Generated observations consume runtime ordinals but are not declared
    // serve, rescue, or finally stages.
    let ring_offset = usize::from(ring_steps.is_some());
    let finally_offset = serve.len() + rescue.len() + 2 * ring_offset;
    let declared_stage_ids: Vec<_> = serve.iter().chain(&rescue).enumerate()
        .map(|(ordinal, step)| stage_id(step, ordinal + ring_offset))
        .chain(finally.iter().enumerate().map(|(ordinal, step)| stage_id(step, ordinal + finally_offset)))
        .collect();
    let empty_payload = Value::Object(serde_json::Map::new());
    let request_payload = base_envelope.get("payload").unwrap_or(&empty_payload);
    if request_payload.get("dry-run").and_then(Value::as_bool) == Some(true) {
        let stages = ring_steps.iter().map(|(observe, _, _)| observe)
            .chain(serve).chain(&rescue)
            .chain(ring_steps.iter().map(|(_, reobserve, _)| reobserve))
            .chain(finally);
        if let Some((ordinal, step)) = stages.enumerate().find(|(_, step)| !stage_supports_dry_run(step)) {
            let missing = stage_id(step, ordinal);
            let mut receipt = json!({
                "schema": receipt_schema, "routine_id": routine_id,
                "ok": false, "stages": [], "changed": false, "failed_stage": missing,
                "first_missing_signal": "chord-dry-run-undeclared-stage", "first_missing_field": missing
            });
            attach_chord_receipt_parts(&mut receipt, &declared_stage_ids, base_envelope);
            return Ok(ChordExecution {
                receipt,
                preflight_input_refused: false,
                stop_owned_only: false,
                orchestration_failure: false,
                uncovered_mutator: false,
            });
        }
    }
    // Take the swap lease only after preflight: even a refused rehearsal must
    // not touch the PID 2 coordination file.
    #[cfg(leaf_pid2)]
    let _swap_lease=if namespace=="storage/nas/role/swap" { Some(crate::gate::runtime::pid2().and_then(|pid2| (pid2.swap_lease)()).map_err(|message| CaduceusError::refusal(axum::http::StatusCode::CONFLICT, "caduceus-pid2-swap-lease-failed").with_wire_message(message))?) } else { None };
    let total_started = Instant::now();
    let mut state = NativeChordState {
        stages: Vec::with_capacity(serve.len() + rescue.len() + finally.len()),
        snake_preflight_input_refused: false,
        stop_owned_stages: 0,
        stop_owned_refusals: 0,
        uncovered_mutator: false,
        completed: HashSet::new(),
        receipts: HashMap::new(),
        seen: HashSet::new(),
        failed_stage: None,
        first_missing_signal: None,
        skip_serve: false,
        settled_by: None,
        finally_skipped: false,
        changed: Some(false),
        next_ordinal: 0,
    };

    // Leave distinct cutoffs so a timed-out serve cannot consume rescue time.
    let finalizer_reserve = Duration::from_secs(finalizer_seconds).min(total_deadline);
    let ring_reserve = ring_steps.as_ref().map(|(_, _, seconds)| Duration::from_secs(*seconds)).unwrap_or_default();
    let rescue_reserve = Duration::from_secs(rescue_seconds);
    let tail_reserve = finalizer_reserve.saturating_add(ring_reserve);
    let reserve = tail_reserve.saturating_add(rescue_reserve);
    if let Some((observe, _, _)) = &ring_steps {
        native_chord_run_steps(routine_id, std::slice::from_ref(observe), base_envelope, request_payload,
            total_started, total_deadline.saturating_sub(reserve), false, false, true, &mut state).await;
    }
    native_chord_run_steps(
        routine_id,
        serve,
        base_envelope,
        request_payload,
        total_started,
        total_deadline.saturating_sub(reserve),
        false,
        false,
        false,
        &mut state,
    )
    .await;
    #[cfg(leaf_storage_nas_role_swap)]
    if namespace == "storage/nas/role/swap" && state.completed.contains("snake-swap") {
        // The drive roles changed even if releasing a hold fails later.
        if let Some(effects) = crate::gate::runtime::effects() {
            (effects.refresh_nas_drives)();
        }
    }
    native_chord_run_steps(
        routine_id, &rescue, base_envelope, request_payload, total_started,
        total_deadline.saturating_sub(tail_reserve), false, true, false, &mut state,
    ).await;
    if let Some((_, reobserve, _)) = &ring_steps {
        native_chord_run_steps(routine_id, std::slice::from_ref(reobserve), base_envelope, request_payload,
            total_started, total_deadline.saturating_sub(finalizer_reserve), true, false, true, &mut state).await;
    }
    native_chord_run_steps(
        routine_id,
        finally,
        base_envelope,
        request_payload,
        total_started,
        total_deadline,
        true,
        false,
        false,
        &mut state,
    )
    .await;

    let ok = state.failed_stage.is_none() && !state.finally_skipped;
    // Only a sole wrapper step can report the child's preflight as the
    // entire door outcome; a native sequence may already have done work.
    let preflight_input_refused = !ok && state.stages.len() == 1 && state.snake_preflight_input_refused;
    let stop_owned_only = !state.stages.is_empty() && state.stop_owned_stages == state.stages.len();
    let orchestration_failure = state.finally_skipped
        || state.stages.iter().any(|stage| stage["outcome"] == "stage-skipped")
        || state.stages.iter().filter(|stage| stage["outcome"] == "stage-refused").count() != state.stop_owned_refusals;
    let mut aggregate = json!({
        "schema": receipt_schema,
        "ok": ok,
        "routine_id": routine_id,
        "stages": state.stages,
        "failed_stage": state.failed_stage,
        "first_missing_signal": state.first_missing_signal
    });
    if let Some(changed) = state.changed { aggregate["changed"] = json!(changed); }
    if let Some(stage) = state.settled_by { aggregate["settledBy"] = json!(stage); }
    attach_chord_receipt_parts(&mut aggregate, &declared_stage_ids, base_envelope);
    Ok(ChordExecution { receipt: aggregate, preflight_input_refused, stop_owned_only, orchestration_failure, uncovered_mutator: state.uncovered_mutator })
}
