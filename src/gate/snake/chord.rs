//! Execute an arpeggio's stages, references, rescue, and finalizers.
use super::{execute_with_timeout_and_bound, over_bound_receipt, safe_band_path, MAX_CHORD_OUTPUT_BYTES};
use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

struct NativeChordState {
    stages: Vec<Value>,
    completed: HashSet<String>,
    receipts: HashMap<String, Value>,
    seen: HashSet<String>,
    failed_stage: Option<String>,
    first_missing_signal: Option<String>,
    skip_serve: bool,
    settled_by: Option<String>,
    finally_skipped: bool,
    // None means at least one mutator did not report whether it changed.
    changed: Option<bool>,
    next_ordinal: usize,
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
    json!({
        "stage_id": stage_id,
        "transition": transition,
        "outcome": outcome,
        "arguments": arguments,
        "receipt": receipt
    })
}

fn native_chord_dotted_lookup(value: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return None;
    }
    let mut current = value;
    for segment in path.split('.') {
        if segment.is_empty() {
            return None;
        }
        current = current.get(segment)?;
    }
    Some(current.clone())
}

fn native_chord_resolve_reference(
    reference: &str,
    request_payload: &Value,
    receipts: &HashMap<String, Value>,
    allow_unrun: bool,
) -> Option<Value> {
    if let Some(path) = reference.strip_prefix("request.payload.") {
        return native_chord_dotted_lookup(request_payload, path);
    }
    let rest = reference.strip_prefix("stages.")?;
    let (stage_id, path) = rest.split_once(".receipt.")?;
    if stage_id.is_empty() || path.is_empty() {
        return None;
    }
    match receipts.get(stage_id) {
        Some(receipt) => native_chord_dotted_lookup(receipt, path),
        None if allow_unrun => Some(Value::Null),
        None => None,
    }
}

fn native_chord_resolve_arguments(
    value: &Value,
    request_payload: &Value,
    receipts: &HashMap<String, Value>,
    allow_unrun: bool,
) -> Result<Value, CaduceusError> {
    if let Some(object) = value.as_object() {
        if object.len() == 1 {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                return native_chord_resolve_reference(reference, request_payload, receipts, allow_unrun)
                    .ok_or_else(|| CaduceusError::unavailable("caduceus-chord-ref-unresolved"));
            }
        }
        let mut resolved = serde_json::Map::new();
        for (key, entry) in object {
            resolved.insert(
                key.clone(),
                native_chord_resolve_arguments(entry, request_payload, receipts, allow_unrun)?,
            );
        }
        return Ok(Value::Object(resolved));
    }
    if let Some(array) = value.as_array() {
        return array
            .iter()
            .map(|entry| native_chord_resolve_arguments(entry, request_payload, receipts, allow_unrun))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    Ok(value.clone())
}

fn native_chord_request_envelope(
    base_envelope: &Value,
    routine_id: &str,
    stage_id: &str,
    arguments: &Value,
) -> Result<Value, CaduceusError> {
    let mut envelope = base_envelope.clone();
    let object = envelope
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;

    let mut payload = match object.get("payload") {
        Some(Value::Object(payload)) => payload.clone(),
        Some(Value::Null) => return Err(CaduceusError::unavailable("caduceus-chord-request-payload-not-object")),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-request-payload-not-object")),
        None => serde_json::Map::new(),
    };
    let stage_arguments = arguments
        .as_object()
        .ok_or_else(|| CaduceusError::unavailable("caduceus-chord-stage-arguments-invalid"))?;
    for (key, value) in stage_arguments {
        payload.insert(key.clone(), value.clone());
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
    stage.insert("arguments".into(), arguments.clone());
    routine.insert("request".into(), base_envelope.clone());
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
        let step_id = raw_step
            .get("stage_id")
            .and_then(Value::as_str)
            .filter(|stage_id| !stage_id.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("step-{ordinal}"));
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
                    json!({"ok":false,"firstMissingSignal":"caduceus-chord-rescue-not-triggered"})));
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
                json!({"ok":false,"firstMissingSignal":signal}),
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
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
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
                json!({"ok":false,"firstMissingSignal":signal}),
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
                    json!({"ok":false,"dependency":dependency,"firstMissingSignal":"caduceus-chord-finally-dependency-not-completed"}),
                ));
                continue;
            }
            let signal = "caduceus-chord-dependency-unresolved";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"dependency":dependency,"firstMissingSignal":signal}),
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
                json!({"ok":false,"firstMissingSignal":signal}),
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
            allow_unrun,
        ) {
            Ok(arguments) => arguments,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    declared_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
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
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let remaining = total_deadline.saturating_sub(total_started.elapsed());
        if remaining.is_zero() && !is_finally {
            let signal = "caduceus-chord-total-deadline-exceeded";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-skipped",
                resolved_arguments,
                json!({"ok":false,"firstMissingSignal":signal}),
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
                    json!({"ok":false,"firstMissingSignal":signal}),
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
            &resolved_arguments,
        ) {
            Ok(envelope) => envelope,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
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
            let id = resolved_arguments.get("routine_id").or_else(||resolved_arguments.get("schedule_id")).and_then(Value::as_str).unwrap_or("").to_owned();
            let acquired=resolved_arguments.get("acquired").and_then(Value::as_bool);
            let native = native.to_owned();
            let is_swap=routine_id=="storage/nas/role/swap";
            #[cfg(leaf_pid2)]
            let deadline=Instant::now()+stage_timeout;
            tokio::task::spawn_blocking(move || {
                #[cfg(leaf_pid2)]
                let reply: Result<Value, String> = match native.as_str() {
                    "pid2/hold" => {
                        let receipt = if is_swap { crate::pid2::hold_from_swap(&id) } else { crate::pid2::hold(&id) }?;
                        // HomeServer's swap is safe only when both continuity
                        // routines were actually registered and held. Other
                        // profiles retain the no-op for an absent routine.
                        if is_swap && receipt.get("held").and_then(Value::as_bool)!=Some(true)
                            && crate::shared::config::resolved_profile()?.as_str()=="homeserver" {
                            return Err(format!("pid2-swap-routine-not-registered: {id}"));
                        }
                        if let Err(signal) = crate::pid2::solver::quiesce_held(&id,deadline) {
                            if receipt.get("acquired").and_then(Value::as_bool)==Some(true) {
                                let rollback = if is_swap { crate::pid2::release_from_swap(&id) } else { crate::pid2::release(&id) };
                                if let Err(error)=rollback { return Err(format!("{signal}; pid2-hold-rollback-failed: {error}")); }
                            }
                            Err(signal)
                        } else { Ok(receipt) }
                    },
                    "pid2/schedule-disable" => crate::pid2::schedule::pause_for_swap(&id),
                    "pid2/release" if is_swap && acquired==Some(false) => Ok(json!({"ok":true,"changed":false})),
                    "pid2/release" if is_swap && acquired==Some(true) => crate::pid2::release_from_swap(&id),
                    "pid2/release" if is_swap => Err("pid2-swap-hold-ownership-missing".into()),
                    "pid2/release" => crate::pid2::release(&id),
                    _ => Err("caduceus-chord-native-unknown".into()),
                };
                #[cfg(not(leaf_pid2))]
                let reply: Result<Value,String> = { let _ = (native,id,is_swap,acquired); Err("caduceus-pid2-leaf-unavailable".into()) };
                reply.map(|receipt| json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true),"receiptPayload":receipt}))
            }).await.map_err(|error| CaduceusError::unavailable("caduceus-blocking-task-join-failed").caused_by(error))
                .and_then(|result| result.map_err(|message| CaduceusError::unavailable("caduceus-pid2-chord-stage-failed").with_wire_message(message)))
        } else if let Some(primitive) = step.rust.as_deref() {
            match tokio::time::timeout(stage_timeout, crate::shared::primitives::execute(primitive, &stage_envelope)).await {
                Ok(Ok(receipt)) => Ok(json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true), "receiptPayload":receipt})),
                Ok(Err(signal)) => Err(signal),
                Err(_) => Err(CaduceusError::unavailable("caduceus-rust-primitive-timeout")),
            }
        } else { Err(CaduceusError::unavailable("gate-route-step-must-name-one-band")) };

        let (mut outcome, receipt, mut failure_signal) = match result {
            Err(signal) => {
                // A timed-out or broken mutating crossing cannot prove it changed nothing.
                if !is_ring { state.changed = None; }
                match crossed_snake.as_deref().and_then(|path| over_bound_receipt(path, &signal)) {
                    Some(receipt) => {
                        let head = receipt.get("firstMissingSignal").and_then(Value::as_str)
                            .unwrap_or("caduceus-agathodaimon-output-too-large").to_owned();
                        ("stage-refused", receipt, Some(head))
                    },
                    None => {
                        let mut receipt = json!({"ok":false,"firstMissingSignal":signal.wire_message()});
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
                    .or_else(|| stage_declaration.and_then(|d| d.get("receipt").and_then(Value::as_str)
                        .or_else(|| d.pointer("/flags/receiptSchema").and_then(Value::as_str))).map(ToOwned::to_owned));
                let stage_stop = raw_step.get("snake").and_then(Value::as_str);
                let schema_ok = expected_schema.as_deref().is_none_or(|schema| {
                    (schema != "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|stop| crate::routes::leaf_schema::bound(&receipt, stop)))
                        || (schema == "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|path| crate::routes::leaf_schema::aggregate_bound(&receipt, path)))
                }) && (expected_schema.is_some() || crossed_snake.as_deref().is_none_or(|path| {
                    receipt.get("stop").is_none() || {
                        let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
                        receipt.pointer("/stop/noun").and_then(Value::as_str) == Some(noun)
                            && receipt.pointer("/stop/verb").and_then(Value::as_str) == Some(verb)
                    }
                }));
                if !schema_ok && result.get("firstMissingSignal").and_then(Value::as_str)
                    != Some("caduceus-agathodaimon-output-too-large") {
                    if !is_ring { state.changed = None; }
                    ("stage-refused", receipt, Some("caduceus-schema-desync".to_owned()))
                } else {
                    if !is_ring {
                        let stage_changed = if crossed_snake.is_none() {
                            // Native and Rust stages produce their own in-process receipts,
                            // not a staff receipt bound to a snake stop.
                            receipt.get("changed").and_then(Value::as_bool)
                                .or_else(|| receipt.get("mutationPerformed").and_then(Value::as_bool))
                                .or_else(|| receipt.get("mutation_performed").and_then(Value::as_bool))
                        } else {
                            crate::gate::door::declared_receipt_change(expected_schema.as_deref(), stage_stop, stage_stop, &receipt)
                        };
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
                            .get("firstMissingSignal")
                            .and_then(Value::as_str)
                            .filter(|signal| *signal != "none")
                            .or_else(|| result.get("firstMissingSignal").and_then(Value::as_str))
                            .filter(|signal| *signal != "none")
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
                }
            }
        }
        if outcome == "stage-completed" {
            state.completed.insert(step_id.clone());
        }
        if !receipt.is_null() {
            state.receipts.insert(step_id.clone(), receipt.clone());
        }
        if !is_ring && !is_finally && !is_rescue && outcome == "stage-completed"
            && raw_step.get("settles_on").and_then(Value::as_str)
                .and_then(|path| native_chord_dotted_lookup(&receipt, path)).as_ref() == Some(&Value::Bool(true)) {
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
pub async fn execute_native_chord(
    namespace: &str,
    serve: &[Value],
    finally: &[Value],
    base_envelope: &Value,
    receipt_schema: &str,
    total_deadline: Duration,
) -> Result<Value, CaduceusError> {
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
) -> Result<Value, CaduceusError> {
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
    // HTTP and CLI processes must not share and prematurely release each
    // other's boot-scoped NAS holds while either swap is still executing.
    #[cfg(leaf_pid2)]
    let _swap_lease=if namespace=="storage/nas/role/swap" { Some(crate::pid2::swap_lease().map_err(|message| CaduceusError::refusal(axum::http::StatusCode::CONFLICT, "caduceus-pid2-swap-lease-failed").with_wire_message(message))?) } else { None };
    let routine_id = namespace;
    // The generic door already supplies the namespace; read the same compiled
    // declaration so adding rescue does not alter its existing call boundary.
    let declaration = crate::gate::declared_routes::selected_route_declarations().get(namespace);
    let rescue = declaration.and_then(|d| d.get(crate::gate::door::ARPEGGIO_RESCUE))
        .and_then(Value::as_array).cloned().unwrap_or_default();
    let ring = declaration.and_then(|d| d.get(crate::gate::door::ARPEGGIO_OUROBOROS));
    let ring_steps = if let Some(ring) = ring {
        let path = ring.get("observe").and_then(Value::as_str)
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-observe-path-invalid"))?;
        let safe = safe_band_path(path)?;
        if safe != path { return Err(CaduceusError::unavailable("ouroboros-observe-path-invalid")); }
        let arguments = ring.get("arguments").and_then(Value::as_object)
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-arguments-invalid"))?;
        let deadline = |name: &str| ring.get(name).and_then(Value::as_u64)
            .filter(|seconds| *seconds > 0 && *seconds <= 600 && *seconds <= total_deadline.as_secs())
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-deadline-invalid"));
        let observe_deadline = deadline("deadline_seconds")?;
        let reobserve_deadline = deadline("reobserve_deadline_seconds")?;
        let finalizer_seconds = finally.iter().fold(0u64, |sum, step| {
            sum.saturating_add(step.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 600))
        });
        if observe_deadline.saturating_add(reobserve_deadline).saturating_add(finalizer_seconds) > total_deadline.as_secs() {
            return Err(CaduceusError::unavailable("ouroboros-deadline-budget-invalid"));
        }
        let mut observe_args = arguments.clone();
        observe_args.insert("settle".into(), json!(false));
        let mut reobserve_args = arguments.clone();
        reobserve_args.insert("settle".into(), json!(true));
        Some((json!({"stage_id":"observe", "snake":path, "arguments":observe_args, "deadline_seconds":observe_deadline}),
              json!({"stage_id":"reobserve", "snake":path, "arguments":reobserve_args, "deadline_seconds":reobserve_deadline}),
              reobserve_deadline))
    } else { None };
    let empty_payload = Value::Object(serde_json::Map::new());
    let request_payload = base_envelope.get("payload").unwrap_or(&empty_payload);
    let total_started = Instant::now();
    let mut state = NativeChordState {
        stages: Vec::with_capacity(serve.len() + rescue.len() + finally.len()),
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

    // Reserve each finalizer's declared bound, capped at the whole budget.
    let finalizer_seconds = finally.iter().fold(0u64, |sum, step| {
        sum.saturating_add(step.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 600))
    });
    let finalizer_reserve = Duration::from_secs(finalizer_seconds).min(total_deadline);
    let ring_reserve = ring_steps.as_ref().map(|(_, _, seconds)| Duration::from_secs(*seconds)).unwrap_or_default();
    let reserve = finalizer_reserve.saturating_add(ring_reserve).min(total_deadline);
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
        crate::stats::nas_drives::request_refresh();
    }
    native_chord_run_steps(
        routine_id, &rescue, base_envelope, request_payload, total_started,
        total_deadline.saturating_sub(reserve), false, true, false, &mut state,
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
    let mut aggregate = json!({
        "schema": receipt_schema,
        "namespace": namespace,
        "ok": ok,
        "routine_id": routine_id,
        "stages": state.stages,
        "failedStage": state.failed_stage,
        "firstMissingSignal": state.first_missing_signal.unwrap_or_else(|| "none".into())
    });
    if let Some(changed) = state.changed { aggregate["changed"] = json!(changed); }
    if let Some(stage) = state.settled_by { aggregate["settledBy"] = json!(stage); }
    Ok(aggregate)
}
