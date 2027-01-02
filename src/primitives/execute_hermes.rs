use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{native_read_failure};
pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        action @ (NativeCommand::KanbanBeatOff | NativeCommand::KanbanBeatOn) => {
            #[cfg(leaf_pid2)]
            {
                let position = envelope.pointer("/payload/position").and_then(serde_json::Value::as_str);
                let result = match (action, position) {
                    (NativeCommand::KanbanBeatOff, Some("theirs" | "none")) => {
                        crate::pid2::disable_typed("hermes-kanban-beat").map(|receipt| (false, receipt))
                    }
                    (NativeCommand::KanbanBeatOn, Some("ours")) => {
                        let home = std::env::var("CADUCEUS_HERMES_KANBAN_HOME")
                            .unwrap_or_else(|_| "/var/lib/hermes-kanban".to_owned());
                        let routine = serde_json::json!({
                            "schema": "caduceus.pid2.routine.v1",
                            "intent_id": envelope.get("intent_id").cloned().unwrap_or(serde_json::json!("hermes-kanban-beat")),
                            "transition": "enable",
                            "version": envelope.get("version").cloned().unwrap_or(serde_json::json!(env!("CARGO_PKG_VERSION"))),
                            "timestamp": envelope.get("timestamp").cloned().unwrap_or(serde_json::json!(chrono::Utc::now().to_rfc3339())),
                            "routine": {"routine_id": "hermes-kanban-beat", "stages": [{"line": "beat", "needs": [{"kind": "observe-kanban", "home": home}], "do": [{"route": "hermes/kanban/beat", "keep": ["ok"]}]}]}
                        });
                        crate::pid2::enable_typed(routine.to_string().as_bytes()).map(|receipt| (true, receipt))
                    }
                    _ => return Ok(serde_json::json!({"ok": true, "changed": false})),
                };
                match result {
                    Ok((enabled, receipt)) => Ok(serde_json::json!({"ok": true, "routine_enabled": enabled, "changed": receipt.get("changed").and_then(serde_json::Value::as_bool)})),
                    Err(_) => Ok(serde_json::json!({"ok": false, "first_missing_signal": "hermes-kanban-routine-move-failed"})),
                }
            }
            #[cfg(not(leaf_pid2))]
            {
                let _ = (action, envelope);
                Ok(serde_json::json!({"ok": false, "first_missing_signal": "hermes-kanban-routine-move-failed"}))
            }
        }
        NativeCommand::HermesUpdateAwaitStillness => {
            const WRITE_FAILED: &str = "hermes-update-queue-write-failed";
            let (filed, attempted) = {
                #[cfg(leaf_pid2)]
                {
                    use serde_json::{json, Value};

                    const ROUTINE: &str = "hermes-stillness";
                    const SCHEDULE: &str = "hermes-update-at-stillness";
                    const LINE: &str = "still";
                    // Serialize concurrent asks through this door. PID 2's own
                    // queue remains the authority for the one active fire.
                    static FILING: std::sync::Mutex<()> = std::sync::Mutex::new(());

                    fn active_state(state: &Value) -> Option<String> {
                        let state = state.as_str()?;
                        matches!(state, "Waiting" | "Queued" | "Running").then(|| state.to_owned())
                    }

                    let mut attempted = false;
                    let filed = (|| {
                        let _filing = FILING.lock().map_err(|_| WRITE_FAILED)?;
                        // Read the account via NSS without spawning a command
                        // or opening the Hermes home.
                        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
                        let mut account = std::ptr::null_mut();
                        let mut buffer = [0u8; 16384];
                        let status = unsafe {
                            libc::getpwnam_r(
                                c"hermes".as_ptr(),
                                &mut pwd,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut account,
                            )
                        };
                        if status != 0 {
                            return Err(WRITE_FAILED);
                        }
                        if account.is_null() {
                            return Err("hermes-update-hermes-absent");
                        }

                        loop {
                            let status = crate::pid2::schedule::status_typed(SCHEDULE).map_err(|_| WRITE_FAILED)?;
                            let Some(state) = active_state(&status["last_fire"]["state"]) else {
                                break;
                            };
                            if state != "Running" || crate::pid2::schedule::mark_running_reheld_typed(SCHEDULE)
                                .map_err(|_| WRITE_FAILED)?
                            {
                                return Ok((state, false));
                            }
                            // The Running snapshot lost the race to its worker.
                            // Honor an existing Waiting/Queued fire, or file anew
                            // if the worker committed a terminal state.
                        }

                        let timestamp = chrono::Utc::now().to_rfc3339();
                        let routine = json!({
                            "schema": "caduceus.pid2.routine.v1",
                            "intent_id": envelope["intent_id"],
                            "transition": "enable",
                            "version": env!("CARGO_PKG_VERSION"),
                            "timestamp": timestamp,
                            "routine": {"routine_id": ROUTINE, "stages": [
                                {"line": LINE, "needs": [{"kind": "await-hermes-stillness"}]}
                            ]}
                        });
                        let schedule = json!({
                            "schema": "caduceus.pid2.schedule.v1",
                            "intent_id": envelope["intent_id"],
                            "transition": "register",
                            "version": env!("CARGO_PKG_VERSION"),
                            "timestamp": timestamp,
                            "schedule": {
                                "schedule_id": SCHEDULE,
                                "enabled": false,
                                "on_unmet_need": "wait",
                                "needs": [{"routine_id": ROUTINE, "line": LINE}],
                                "job": {
                                    "band": "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now",
                                    "action": "update-now"
                                }
                            }
                        });
                        attempted = true;
                        crate::pid2::enable_typed(routine.to_string().as_bytes()).map_err(|_| WRITE_FAILED)?;
                        crate::pid2::schedule::register_typed(schedule.to_string().as_bytes()).map_err(|_| WRITE_FAILED)?;
                        let state = match crate::pid2::schedule::queue_typed(SCHEDULE, "owner", None) {
                            Ok(fire) => active_state(&fire["state"]).ok_or(WRITE_FAILED)?,
                            // PID 2 returns this wake error only after committing
                            // a Queued owner fire. The entry was filed; do not
                            // report a write refusal or try to notify again.
                            Err(error) if error.as_str().starts_with("pid2-command-wake-persist-failed: ") => "Queued".to_owned(),
                            Err(_) => return Err(WRITE_FAILED),
                        };
                        Ok((state, true))
                    })();
                    (filed, attempted)
                }
                #[cfg(not(leaf_pid2))]
                {
                    (Err::<(String, bool), _>(WRITE_FAILED), false)
                }
            };
            let (state, mutation, signal) = match filed {
                Ok((state, mutation)) => (Some(state), mutation, "none"),
                Err(signal) => (None, false, signal),
            };
            let ok = state.is_some();
            Ok(serde_json::json!({
                "schema": "caduceus.staff.receipt.v1",
                "stop": {"noun": "hermes/update", "verb": "await-stillness"},
                "ok": ok,
                "intent_id": envelope["intent_id"],
                "waiting_entry_present": ok,
                "entry_state": state,
                "mutation_performed": mutation,
                "first_missing_signal": (!ok).then_some(signal),
                "observed": {"route": "POST /api/v1/hermes/update/await-stillness"},
                "could_change_to": null,
                "attempt": {"attempted": attempted, "step": name, "outcome": if ok { "success" } else { signal }},
                "final_receipt": {"ok": ok, "first_missing_signal": (!ok).then_some(signal)}
            }))
        }
        NativeCommand::ModelLanePulse => {
            let mut value = match crate::stats::request_model_lane_pulse() {
                Ok(result) => serde_json::json!({"ok": true, "result": result}),
                Err(error) => native_read_failure(error.signal()),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::ApplianceIdentity => {
            let mut value = match crate::routes::report_identity::read_json() {
                Ok(serde_json::Value::Object(mut object)) => {
                    if object.get("ok").and_then(serde_json::Value::as_bool).is_none() {
                        object.insert("ok".into(), serde_json::Value::Bool(true));
                    }
                    if object.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                        object.insert("outcome".into(), serde_json::json!("identity-says-not-ok"));
                    }
                    serde_json::Value::Object(object)
                }
                Ok(_) | Err(_) => native_read_failure("caduceus-identity-missing"),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::ApplianceHealth => {
            use serde_json::json;
            let read = crate::gate::blocking_task(name, crate::routes::leaf_appliance_report::read_json).await;
            let mut value = match read {
                Ok(Ok(mut value)) => {
                    if value["profilePresent"] == false {
                        value["outcome"] = json!("profile-absent");
                    }
                    value
                }
                failure => {
                    let signal = if failure.is_err() { "caduceus-blocking-task-join-failed" } else { "caduceus-health-read-failed" };
                    json!({"schema":"caduceus.health.v1","ok":false,"first_missing_signal":signal,"error":signal,"outcome":"failed"})
                }
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::StaffLibraryList => match crate::gate::snake::list() {
            Ok(value) => Ok(value),
            Err(signal) => Ok(serde_json::json!({"ok": false, "first_missing_signal": signal.wire_message(), "outcome": "failed"})),
        },
        NativeCommand::StaffLibraryStatus => {
            let band = envelope.get("payload").and_then(|payload| payload.get("bandPath")).and_then(serde_json::Value::as_str);
            Ok(crate::gate::snake::status(band))
        }
        NativeCommand::LlamaRuntimeStatus => {
            let mut value = match crate::routes::leaf_local_ai_query::runtime_status_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("runtime-not-ready");
                    }
                    value
                }
                Err(_) => native_read_failure("caduceus-operation-failed"),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        _ => unreachable!(),
    }
}
