use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::value_with_status_outcome;
fn task_failed(_: (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>)) -> CaduceusError {
    CaduceusError::internal("caduceus-native-task-failed")
}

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
                "first_missing_signal": (!ok).then_some(signal),
                "observed": null,
                "could_change_to": null,
                "attempt": null,
                "final_receipt": {"ok": ok, "first_missing_signal": (!ok).then_some(signal)}
            }))
        }
        NativeCommand::AttendanceLimitRead => Ok(serde_json::json!({
            "ok": true,
            "seconds": crate::shared::attendance::inactivity_limit_seconds(),
            "first_missing_signal": null
        })),
        NativeCommand::ModulesList => match crate::gate::blocking_task(name, crate::routes::leaf_update_modules::modules_json)
            .await.map_err(task_failed)? {
            Ok(value) => Ok(value),
            Err(signal) => {
                let mut value = serde_json::json!({"ok": false, "first_missing_signal": signal, "outcome": "refused"});
                crate::shared::load_trace::enrich_json(&mut value);
                Ok(value)
            }
        },
        action @ (NativeCommand::ConfigSet | NativeCommand::ConfigPatch) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let result = match action {
                NativeCommand::ConfigSet => {
                    let Some(path) = payload.get("path").and_then(serde_json::Value::as_str) else {
                        return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-household-config-path-invalid", "outcome": "request-invalid"}));
                    };
                    let path = path.to_owned();
                    let value = payload.get("value").cloned().unwrap_or(serde_json::Value::Null);
                    crate::gate::blocking_task(name, move || crate::shared::config::set_json(&path, value))
                        .await.map_err(task_failed)?
                }
                NativeCommand::ConfigPatch => {
                    let merge = payload.get("merge").cloned().unwrap_or(serde_json::Value::Null);
                    crate::gate::blocking_task(name, move || crate::shared::config::patch_json(merge))
                        .await.map_err(task_failed)?
                }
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
                    let outcome = if signal.wire_message().contains("config-path-invalid") { "request-invalid" } else { "forbidden" };
                    Ok(serde_json::json!({"ok": false, "first_missing_signal": signal.wire_message(), "outcome": outcome}))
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
                    let body = if envelope.get("transition").and_then(serde_json::Value::as_str) == Some("exousia.open") { envelope } else { payload }.clone();
                    let result = crate::gate::blocking_task("exousia open", move || {
                        origin.and_then(|origin| crate::shared::attendance::open_request_json(&body, origin.as_deref(), peer.as_deref()))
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
            let deed = serde_json::json!({
                "organ": "caduceus-attendance", "kind": "admin-admission", "ok": ok,
                "level": if ok { "info" } else { "warn" }, "message": "attendance deed",
                "attributes_redacted": {
                    "who": "caduceus-attendance", "verb": verb, "target": format!("/api/v1/{name}"),
                    "outcome": if ok { "success" } else { "failure" },
                    "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "signal": if ok { serde_json::Value::Null } else { serde_json::Value::String(signal) },
                }
            });
            let _ = crate::gate::blocking_task(name, move || crate::shared::hyalos::reflect_json(deed)).await;
            match result {
                Ok(value) if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) => Ok(value),
                Ok(value) => Ok(serde_json::json!({"ok": false, "first_missing_signal": value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused"), "outcome": "forbidden"})),
                Err(signal) if signal.signal() == crate::shared::attendance::PIN_RATE_LIMITED => Err(signal),
                Err(signal) => Ok(serde_json::json!({"ok": false, "first_missing_signal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        action @ (NativeCommand::ExousiaValidate | NativeCommand::ExousiaChangePin | NativeCommand::ExousiaResetDefaultPin) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let result = crate::gate::blocking_task(name, move || match action {
                NativeCommand::ExousiaValidate => crate::shared::attendance::validate_json(&payload),
                NativeCommand::ExousiaChangePin => {
                    let origin = crate::gate::attendance_origin(&caller.headers)?;
                    let peer = caller.peer.map(crate::gate::ConnectionInfo::pin_peer_key);
                    crate::shared::attendance::change_pin_json(&payload, origin, peer.as_deref())
                }
                NativeCommand::ExousiaResetDefaultPin => crate::shared::attendance::reset_default_pin_json(&payload),
                _ => unreachable!(),
            }).await.map_err(task_failed)?;
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        let signal = value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused").to_owned();
                        value["first_missing_signal"] = serde_json::json!(signal);
                        value["outcome"] = serde_json::json!("forbidden");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "code": signal.wire_message(), "first_missing_signal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        NativeCommand::SetPinRequiredFlag => {
            let mut payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            crate::gate::strip_administrative_flags(&mut payload);
            match crate::gate::blocking_task(name, move || crate::shared::attendance::set_pin_mode_json(&payload))
                .await.map_err(task_failed)? {
                Ok(value) => Ok(value),
                Err(signal) => Ok(serde_json::json!({"ok": false, "first_missing_signal": signal.wire_message(), "outcome": "forbidden"})),
            }
        }
        NativeCommand::ConfigPath | NativeCommand::ConfigShow | NativeCommand::ConfigGet => {
            let path = envelope.pointer("/payload/path").and_then(serde_json::Value::as_str).map(str::to_owned);
            let result = crate::gate::blocking_task(name, move || match command {
                NativeCommand::ConfigPath => crate::shared::config::path_json(),
                NativeCommand::ConfigShow => crate::shared::config::show_public_json(),
                NativeCommand::ConfigGet => path.as_deref()
                    .ok_or_else(|| CaduceusError::bad_request("caduceus-household-config-path-invalid"))
                    .and_then(crate::shared::config::get_public_json),
                _ => unreachable!(),
            }).await.map_err(task_failed)?;
            match result {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if signal.signal() == "caduceus-household-config-path-invalid" { "request-invalid" } else { "refused" };
                    let mut value = serde_json::json!({"ok": false, "first_missing_signal": signal.wire_message(), "outcome": outcome});
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(value)
                }
            }
        }
        #[cfg(leaf_access_gate)]
        NativeCommand::GateStatus => Ok(crate::gate::blocking_task(name, crate::routes::leaf_access_gate::gate_status_json).await.map_err(task_failed)?),
        NativeCommand::ExousiaPosture => {
            let mut value = crate::gate::blocking_task(name, crate::shared::attendance::posture_json).await.map_err(task_failed)??;
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::PinRequiredFlag => Ok(crate::gate::blocking_task(name, crate::shared::attendance::pin_mode_json).await.map_err(task_failed)?),
        NativeCommand::SetLogLevel => {
            let payload = envelope.get("payload");
            let Some(payload) = payload.filter(|p| p.get("level").and_then(serde_json::Value::as_i64).is_some()) else {
                return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-hyalos-level-invalid", "outcome": "request-invalid"}));
            };
            let payload = payload.clone();
            match crate::gate::blocking_task(name, move || crate::shared::hyalos::set_level_json(&payload))
                .await.map_err(task_failed)? {
                Err(signal) => Ok(serde_json::json!({"ok": false, "first_missing_signal": signal, "outcome": "request-invalid"})),
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
            }
        }
        NativeCommand::LogClear => {
            let body = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let flags = envelope.get("flags").cloned();
            // As with the former blocking task, a response timeout must not cancel an admitted clear.
            let (status, value) = tokio::spawn(crate::routes::log_support::clear_native(body, flags))
                .await.map_err(|error| CaduceusError::internal("caduceus-native-task-failed").caused_by(error))?;
            value_with_status_outcome(status, value)
        }
        NativeCommand::ReadLogLevel => {
            let mut value = crate::gate::blocking_task(name, crate::shared::hyalos::level_json)
                .await.map_err(task_failed)?;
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
                    None => return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-hyalos-read-level-invalid", "outcome": "request-invalid"})),
                },
            };
            let include_routine_steps = match field("include_routine_steps") {
                None | Some(serde_json::Value::Null) => true,
                Some(serde_json::Value::Bool(include)) => *include,
                _ => return Ok(serde_json::json!({"ok": false, "first_missing_signal": "caduceus-hyalos-read-filter-invalid", "outcome": "request-invalid"})),
            };
            let filters = crate::shared::hyalos::LogFilters {
                kind: string("kind"), organ: string("organ"), verb: string("verb"), level, since: string("since"),
                include_routine_steps,
            };
            let offset = number("offset", 0);
            let limit = number("limit", crate::routes::read_logs::DEFAULT_LIMIT);
            let mut value = crate::gate::blocking_task(name, move || crate::routes::read_logs::read_filtered(offset, limit, filters))
                .await.map_err(task_failed)?;
            if crate::routes::read_logs::is_failure(&value) && value.get("outcome").is_none() {
                value["outcome"] = serde_json::json!("failed");
            }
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
            match crate::gate::blocking_task(name, move || crate::routes::leaf_log_write::tail_json(filters))
                .await.map_err(task_failed)? {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if matches!(signal.as_str(), "hyalos-tail-level-invalid" | "hyalos-tail-world-unavailable") { "request-invalid" } else { "failed" };
                    Ok(serde_json::json!({"ok": false, "first_missing_signal": signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(leaf_face_badge)]
        NativeCommand::FaceBadge => Ok(crate::routes::read_face_badge(name).await),
        #[cfg(leaf_face_meter)]
        NativeCommand::FaceMeter => Ok(crate::routes::face_meter_native::read_meter(envelope).await),
        NativeCommand::DoorsList => Ok(crate::gate::doors_readback()),
        _ => unreachable!(),
    }
}
