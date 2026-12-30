use crate::error::CaduceusError;
use super::registry::NativeCommand;
pub(super) async fn execute(_name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::StatsHistory => {
            let payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let has_null_field = ["tier", "since", "until", "limit"].iter().any(|field| payload.get(*field).is_some_and(serde_json::Value::is_null));
            let query = serde_json::from_value::<crate::stats::HistoryQuery>(payload);
            let query = match query {
                Ok(_) if has_null_field => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-query-invalid", "outcome": "request-invalid"});
                    crate::shared::load_trace::enrich_json(&mut value);
                    return Ok(value);
                }
                Ok(query) => query,
                Err(_) => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-query-invalid", "outcome": "request-invalid"});
                    crate::shared::load_trace::enrich_json(&mut value);
                    return Ok(value);
                }
            };
            match crate::routes::leaf_appliance_stats::history_read(query).await {
                Ok(Ok(body)) => {
                    let mut value: serde_json::Value = serde_json::from_str(&body).map_err(|error| CaduceusError::bad_gateway("caduceus-stats-history-invalid-json").caused_by(error))?;
                    if let Some(object) = value.as_object_mut() {
                        object.entry("ok").or_insert(serde_json::Value::Bool(true));
                        crate::shared::load_trace::stamp_receipt_fields(
                            object,
                            true,
                            (
                                "appliance/appliance-stats-sampler",
                                "list-the-appliance-stats-history-samples-by-tier-and-time-window",
                            ),
                        );
                    }
                    Ok(value)
                }
                Ok(Err(error)) => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": crate::gate::missing_signal(error.wire_message())});
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(value)
                }
                Err(_) => Err(CaduceusError::unavailable("caduceus-blocking-task-join-failed")),
            }
        }
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineList => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "list-all-routine-registrations-and-unit-programs";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs";
            let receipt = match crate::routes::leaf_pid2::list_read(noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineEnable => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "enable-one-routine-registration-from-its-envelope";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::enable_payload(payload, noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineDisable => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "disable-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/disable-one-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("disable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineRelease => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "release-one-held-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/release-one-held-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("release".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Err((axum::http::StatusCode::BAD_REQUEST, axum::Json(mut receipt))) => {
                    receipt["outcome"] = serde_json::json!("request-invalid");
                    receipt
                }
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineOwnerAnswer => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("answer".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::UnitStart => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "start-one-unit-by-queuing-its-run-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/start-one-unit-by-queuing-its-run-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("start".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::UnitStop => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("stop".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::UnitRestart => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("restart".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleList => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "list-all-schedules";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/list-all-schedules";
            let receipt = match crate::routes::leaf_pid2::schedule_list_read(noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleStatus => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "status-one-schedule-and-its-last-fire-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/status-one-schedule-and-its-last-fire-by-its-schedule-id";
            let id = envelope.get("payload").and_then(|p| p.get("id")).and_then(serde_json::Value::as_str).filter(|id| !id.is_empty());
            let Some(id) = id else {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("caduceus-one-name-path-field-missing".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            };
            let receipt = match crate::routes::leaf_pid2::schedule_status_read(id.to_owned(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleRegister => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("register".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleEnable => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "enable-one-schedule-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/enable-one-schedule-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("enable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleDisable => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "disable-one-schedule-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/disable-one-schedule-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("disable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleUpdate => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("update".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::ScheduleRun => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "run-one-schedule-by-queuing-one-fire-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/run-one-schedule-by-queuing-one-fire-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("run".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::NasSyncActuatorStatus => {
            let noun = "appliance/nas-sync-actuator";
            let verb = "status-the-nas-sync-job-by-its-job-handle-through-its-actuator";
            let route = "POST /api/v1/appliance/nas-sync-actuator/status-the-nas-sync-job-by-its-job-handle-through-its-actuator";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            if payload.get("action").and_then(serde_json::Value::as_str) != Some("sync-job-status") {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("pid2-schedule-invalid".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            }
            let receipt = match crate::routes::leaf_pid2::schedule_actuator_payload(payload, noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineStatus => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "status-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id";
            let id = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str).filter(|id| !id.is_empty());
            let Some(id) = id else {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("caduceus-one-name-path-field-missing".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            };
            let receipt = match crate::routes::leaf_pid2::status_read(id.to_owned(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        }
        #[cfg(leaf_pid2)]
        NativeCommand::RoutineHold => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "hold-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/hold-one-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("hold".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Err((axum::http::StatusCode::BAD_REQUEST, axum::Json(mut receipt))) => {
                    receipt["outcome"] = serde_json::json!("request-invalid");
                    receipt
                }
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        }
        _ => unreachable!(),
    }
}
