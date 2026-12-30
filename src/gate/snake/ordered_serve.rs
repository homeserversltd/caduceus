//! Ordered execution of a compiled route's ordinary serve steps.
use super::{execute, execute_with_timeout, safe_band_path, MAX_CROSSING_TIMEOUT};
use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn rust_step_stamp(
    base_envelope: &Value,
    primitive: &str,
    payload: &Value,
) -> Result<Value, CaduceusError> {
    let mut stamped = base_envelope.clone();
    let object = stamped
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    if object.contains_key("caduceusReceipt") {
        return Err(CaduceusError::unavailable("caduceus-envelope-stamp-collision"));
    }
    let ok = payload.get("ok").and_then(Value::as_bool) == Some(true);
    let first_missing = payload
        .get("firstMissingSignal")
        .and_then(Value::as_str)
        .unwrap_or(if ok { "none" } else { "caduceus-rust-primitive-refused" });
    let stamp = json!({
        "stepReceipt":payload,
        "ok":ok,
        "primitive":primitive,
        "firstMissingSignal":first_missing
    });
    object.insert("caduceusReceipt".into(), stamp);
    stamped
        .get("caduceusReceipt")
        .cloned()
        .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-stamp-missing"))
}

pub async fn execute_ordered_serve_with_timeout(
    route_set: &[Value],
    base_envelope: &Value,
    timeout: Option<Duration>,
) -> Result<Value, CaduceusError> {
    execute_ordered_serve_observed(route_set, base_envelope, timeout)
        .await.map(|(receipt, _)| receipt)
}

// Keep the crossed child's completion evidence off the ordered-serve wire.
pub(crate) async fn execute_ordered_serve_observed(
    route_set: &[Value],
    base_envelope: &Value,
    timeout: Option<Duration>,
) -> Result<(Value, bool), CaduceusError> {
    if timeout.is_some_and(|timeout| timeout.is_zero() || timeout > MAX_CROSSING_TIMEOUT) {
        return Err(CaduceusError::bad_request("caduceus-snake-timeout-out-of-range"));
    }
    let steps = crate::gate::discovery::walk_compiled_route_set(route_set)?;
    if steps.is_empty() {
        return Err(CaduceusError::unavailable("gate-route-set-empty"));
    }

    let mut step_receipts = Vec::with_capacity(steps.len());
    let mut receipt_payload = None;
    let mut crossed_stop = None;
    let mut stop_exited = false;
    let mut all_ok = true;
    let benchmark = crate::protocol::benchmark_enabled(base_envelope);
    let mut benchmark_timings = if benchmark { Some(Vec::new()) } else { None };
    let mut staff_reports = if benchmark { Some(Vec::new()) } else { None };
    for (ordinal, step) in steps.into_iter().enumerate() {
        let started = benchmark.then(Instant::now);
        let (label, stamp, payload, stop) = if let Some(band) = step.snake {
            let band = safe_band_path(&band)?;
            let execution_band = band.clone();
            let envelope = base_envelope.clone();
            let context = crate::shared::load_trace::current();
            let result = tokio::task::spawn_blocking(move || {
                crate::shared::load_trace::with_blocking_context(context, || match timeout {
                    Some(timeout) => execute_with_timeout(&execution_band, &envelope, timeout),
                    None => execute(&execution_band, &envelope),
                })
            })
            .await
            .map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))??;
            stop_exited = super::stop_exited(&result);
            let stamp = result
                .get("envelope")
                .and_then(|envelope| envelope.get("caduceusReceipt"))
                .cloned()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-stamp-missing"))?;
            let payload = result
                .get("receiptPayload")
                .cloned()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-receipt-missing"))?;
            let stop = Some(band.clone());
            (band, stamp, payload, stop)
        } else if let Some(primitive) = step.rust {
            crate::gate::door::validate_gate_envelope(base_envelope)?;
            stop_exited = false;
            let payload = match timeout {
                Some(timeout) => {
                    let context = crate::shared::load_trace::current();
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    let execute = crate::gate::execute_primitive(&primitive, base_envelope);
                    let scoped = crate::gate::door::scope_caller(
                        caller,
                        crate::shared::load_trace::scope_context(context, execute),
                    );
                    tokio::time::timeout(timeout, scoped)
                        .await
                        .map_err(|_| CaduceusError::unavailable("caduceus-rust-primitive-timeout"))??
                }
                None => crate::gate::execute_primitive(&primitive, base_envelope).await?,
            };
            let stamp = rust_step_stamp(base_envelope, &primitive, &payload)?;
            (primitive, stamp, payload, None)
        } else {
            return Err(CaduceusError::unavailable("gate-route-step-must-name-one-band"));
        };
        let elapsed = started.map(|started| started.elapsed());
        let child_ok = stamp.get("ok").and_then(Value::as_bool) == Some(true);
        let staff_ok = payload.get("ok").and_then(Value::as_bool) == Some(true);
        all_ok &= child_ok && staff_ok;
        if let (Some(elapsed), Some(timings)) = (elapsed, benchmark_timings.as_mut()) {
            timings.push(crate::protocol::benchmark_timing_row(
                crate::protocol::benchmark_serve_locus(ordinal, &label),
                elapsed,
                child_ok && staff_ok,
            ));
        }
        if let Some(reports) = staff_reports.as_mut() {
            for field in ["benchmark", "benchmarkStamp"] {
                if let Some(report) = payload.get(field) {
                    reports.push(report.clone());
                }
            }
        }
        step_receipts.push(stamp);
        receipt_payload = Some(payload);
        crossed_stop = stop;
        if !child_ok || !staff_ok {
            break;
        }
    }

    let receipt_payload =
        receipt_payload.ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-receipt-missing"))?;
    let mut aggregate = json!({
        "ok": all_ok,
        "receiptPayload": receipt_payload,
        "crossedStop": crossed_stop,
        "stepReceipts": step_receipts,
        "rawEnvelope": base_envelope,
    });
    if let Some(timings) = benchmark_timings {
        let mut stamp = json!({
            "schema": crate::protocol::BENCHMARK_REPORT_SCHEMA,
            "timings": timings
        });
        if let Some(reports) = staff_reports.filter(|reports| !reports.is_empty()) {
            stamp["staff_reports"] = json!(reports);
        }
        aggregate["benchmarkStamp"] = stamp;
    }
    Ok((aggregate, stop_exited))
}
