use crate::error::CaduceusError;
use super::registry::NativeCommand;
#[cfg(leaf_log_clear)]
use super::receipt_adapters::{value_with_status_outcome};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::ExousiaCheckPin => {
            let pin = envelope.pointer("/payload/pin").and_then(serde_json::Value::as_str)
                .filter(|pin| !pin.is_empty() && pin.len() <= 512).map(str::to_owned);
            let peer = crate::gate::door::current_caller().and_then(|caller| caller.peer)
                .map(crate::gate::ConnectionInfo::pin_peer_key);
            let result = match pin {
                Some(pin) => crate::gate::blocking_task("exousia verify", move || {
                    crate::shared::attendance::pin_matches_for_peer(&pin, peer.as_deref())
                }).await.map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))?,
                None => Err(CaduceusError::unauthorized("exousia-pin-required")),
            };
            let (ok, verified, signal) = match result {
                Ok(verified) => (true, verified, "none"),
                Err(error) if error.signal() == crate::shared::attendance::PIN_RATE_LIMITED => return Err(error),
                Err(error) if error.signal() == "exousia-pin-required" => (false, false, "exousia-pin-required"),
                Err(_) => (false, false, "exousia-pin-not-yet-provisioned"),
            };
            Ok(serde_json::json!({
                "schema": "caduceus.staff.receipt.v1",
                "stop": {"noun": "exousia", "verb": "verify"},
                "ok": ok,
                "verified": verified,
                "firstMissingSignal": signal,
                "observed": null,
                "could_change_to": null,
                "attempt": null,
                "final_receipt": {"ok": ok, "firstMissingSignal": signal}
            }))
        }
        NativeCommand::AttendanceLimitRead => Ok(serde_json::json!({
            "ok": true,
            "seconds": crate::shared::attendance::inactivity_limit_seconds(),
            "firstMissingSignal": "none"
        })),
        NativeCommand::ModulesList => match crate::routes::leaf_update_modules::modules_json() {
            Ok(value) => Ok(value),
            Err(signal) => {
                let mut value = serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "refused"});
                crate::shared::load_trace::enrich_json(&mut value);
                Ok(value)
            }
        },
        action @ (NativeCommand::ConfigSet | NativeCommand::ConfigPatch) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let result = match action {
                NativeCommand::ConfigSet => {
                    let Some(path) = payload.get("path").and_then(serde_json::Value::as_str) else {
                        return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-household-config-path-invalid", "outcome": "request-invalid"}));
                    };
                    crate::shared::config::set_json(path, payload.get("value").cloned().unwrap_or(serde_json::Value::Null))
                }
                NativeCommand::ConfigPatch => crate::shared::config::patch_json(payload.get("merge").cloned().unwrap_or(serde_json::Value::Null)),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => {
                    let outcome = if signal.contains("config-path-invalid") { "request-invalid" } else { "forbidden" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome}))
                }
            }
        }
        action @ (NativeCommand::ExousiaOpen | NativeCommand::ExousiaTouch | NativeCommand::ExousiaInvalidate) => {
            let started = std::time::Instant::now();
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let (verb, result) = match action {
                NativeCommand::ExousiaOpen => {
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    let peer = caller.peer.map(crate::gate::ConnectionInfo::pin_peer_key);
                    let origin = crate::gate::attendance_origin(&caller.headers).map(|origin| origin.map(str::to_owned));
                    let payload = payload.clone();
                    let result = crate::gate::blocking_task("exousia open", move || {
                        origin.and_then(|origin| crate::shared::attendance::open_request_json(&payload, origin.as_deref(), peer.as_deref()))
                    }).await.map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))?;
                    ("open", result)
                }
                NativeCommand::ExousiaTouch => ("touch", crate::shared::attendance::touch_json(payload)),
                NativeCommand::ExousiaInvalidate => ("invalidate", crate::shared::attendance::invalidate_json(payload)),
                _ => unreachable!(),
            };
            let signal = match &result {
                Ok(value) => value.get("code").and_then(serde_json::Value::as_str).unwrap_or("none").to_owned(),
                Err(error) => error.wire_message().to_owned(),
            };
            let ok = signal == "none";
            let _ = crate::shared::hyalos::reflect_json(serde_json::json!({
                "organ": "caduceus-attendance", "kind": "admin-admission", "ok": ok,
                "level": if ok { "info" } else { "warn" }, "message": "attendance deed",
                "attributes_redacted": {
                    "who": "caduceus-attendance", "verb": verb, "target": format!("/api/v1/{name}"),
                    "outcome": if ok { "success" } else { "failure" },
                    "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "signal": if ok { serde_json::Value::Null } else { serde_json::Value::String(signal) },
                }
            }));
            match result {
                Ok(value) if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) => Ok(value),
                Ok(value) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused"), "outcome": "forbidden"})),
                Err(signal) if signal.signal() == crate::shared::attendance::PIN_RATE_LIMITED => Err(signal),
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        action @ (NativeCommand::ExousiaValidate | NativeCommand::ExousiaChangePin | NativeCommand::ExousiaResetDefaultPin) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let result = match action {
                NativeCommand::ExousiaValidate => crate::shared::attendance::validate_json(payload),
                NativeCommand::ExousiaChangePin => crate::shared::attendance::change_pin_json(payload),
                NativeCommand::ExousiaResetDefaultPin => crate::shared::attendance::reset_default_pin_json(payload),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        let signal = value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused").to_owned();
                        value["firstMissingSignal"] = serde_json::json!(signal);
                        value["outcome"] = serde_json::json!("forbidden");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "code": signal.wire_message(), "firstMissingSignal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        NativeCommand::SetPinRequiredFlag => {
            let mut payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            crate::gate::strip_administrative_flags(&mut payload);
            match crate::shared::attendance::set_pin_mode_json(&payload) {
                Ok(value) => Ok(value),
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        NativeCommand::ConfigPath | NativeCommand::ConfigShow | NativeCommand::ConfigGet => {
            let result = match super::registry::command(name) {
                Some(NativeCommand::ConfigPath) => crate::shared::config::path_json(),
                Some(NativeCommand::ConfigShow) => crate::shared::config::show_public_json(),
                Some(NativeCommand::ConfigGet) => envelope.get("payload")
                    .and_then(|payload| payload.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| CaduceusError::bad_request("caduceus-household-config-path-invalid"))
                    .and_then(crate::shared::config::get_public_json),
                _ => unreachable!(),
            };
            match result {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if signal.signal() == "caduceus-household-config-path-invalid" { "request-invalid" } else { "refused" };
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": signal.wire_message(), "outcome": outcome});
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(value)
                }
            }
        }
        #[cfg(leaf_access_gate)]
        NativeCommand::GateStatus => Ok(crate::routes::leaf_access_gate::gate_status_json()),
        NativeCommand::ExousiaPosture => {
            let mut value = crate::shared::attendance::posture_json()?;
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::PinRequiredFlag => Ok(crate::shared::attendance::pin_mode_json()),
        NativeCommand::SetLogLevel => {
            let payload = envelope.get("payload");
            let Some(payload) = payload.filter(|p| p.get("level").and_then(serde_json::Value::as_i64).is_some()) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-hyalos-level-invalid", "outcome": "request-invalid"}));
            };
            match crate::shared::hyalos::set_level_json(payload) {
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "request-invalid"})),
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
            }
        }
        #[cfg(leaf_log_clear)]
        NativeCommand::LogClear => {
            let mut body = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            if let (Some(flags), Some(object)) = (envelope.get("flags"), body.as_object_mut()) {
                object.insert("flags".into(), flags.clone());
            }
            let (status, value) = crate::gate::blocking_task("hyalos clear", move || crate::routes::log_support::clear_native(body))
                .await.map_err(|_| CaduceusError::internal("caduceus-native-task-failed"))?;
            value_with_status_outcome(status, value)
        }
        NativeCommand::ReadLogLevel => {
            let mut value = crate::shared::hyalos::level_json();
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!("failed");
            }
            Ok(value)
        }
        NativeCommand::ReadLogPage => {
            let payload = envelope.get("payload");
            let field = |name: &str| payload.and_then(|p| p.get(name));
            let number = |name: &str, default: usize| field(name)
                .and_then(|v| v.as_u64().and_then(|n| usize::try_from(n).ok())
                    .or_else(|| v.as_str().and_then(|s| s.parse::<usize>().ok())))
                .unwrap_or(default);
            let string = |name: &str| field(name).and_then(serde_json::Value::as_str).map(str::to_owned);
            let level = match field("level") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => match value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse().ok())) {
                    Some(level) => Some(level),
                    None => return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-hyalos-read-level-invalid", "outcome": "request-invalid"})),
                },
            };
            let filters = crate::shared::hyalos::LogFilters {
                kind: string("kind"), organ: string("organ"), verb: string("verb"), level, since: string("since"),
            };
            let mut value = crate::routes::read_logs::read_filtered(number("offset", 0), number("limit", crate::routes::read_logs::DEFAULT_LIMIT), filters);
            if crate::routes::read_logs::is_failure(&value) { value["outcome"] = serde_json::json!("failed"); }
            Ok(value)
        }
        NativeCommand::ReadLogTail => {
            let payload = envelope.get("payload");
            let field = |name: &str| payload.and_then(|p| p.get(name));
            let string = |name: &str| field(name).and_then(serde_json::Value::as_str).map(str::to_owned);
            let filters = crate::shared::hyalos::TailFilters {
                count: field("count").and_then(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()).or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(20),
                kind: string("kind"), organ: string("organ"), world: string("world"),
                correlation_id: string("correlation_id").or_else(|| string("correlationId")),
                level: field("level").and_then(|v| v.as_str().map(str::to_owned).or_else(|| v.as_i64().map(|n| n.to_string())).or_else(|| v.as_u64().map(|n| n.to_string()))),
                ok: field("ok").and_then(|v| v.as_bool().or_else(|| v.as_str().and_then(|s| s.parse::<bool>().ok()))),
            };
            match crate::routes::leaf_log_write::tail_json(filters) {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if matches!(signal.as_str(), "hyalos-tail-level-invalid" | "hyalos-tail-world-unavailable") { "request-invalid" } else { "failed" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(leaf_face_meter)]
        NativeCommand::FaceMeter => Ok(crate::shared::face_meter_native::read_meter(envelope).await),
        NativeCommand::DoorsList => Ok(crate::gate::doors_readback()),
        _ => unreachable!(),
    }
}
