use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::receipt_adapters::{native_api_error, native_read_failure};
fn update_headline() -> serde_json::Value {
    use serde_json::{json, Value};

    let status = crate::routes::update_appliance::read_json().unwrap_or(Value::Null);
    let history = crate::routes::leaf_update_history::history_json();
    let (code, body) = crate::shared::harmonia::invoke("interactable_list", &[], false);
    let list = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
    let list_ok = match list.as_object() {
        Some(object) => object.get("ok").map_or(true, |value| value.as_bool() == Some(true)),
        None => false,
    };
    let waiting = if code == 0 && list_ok {
        list.get("interactables").and_then(Value::as_array).map(|rows| {
            rows.iter().filter(|row| {
                row.is_object()
                    && row.get("target_path").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                    && row.get("id").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                    && row.get("silenced").and_then(Value::as_bool) != Some(true)
            }).count()
        })
    } else {
        None
    };
    let runs = if history.get("ok").and_then(Value::as_bool) == Some(true) {
        history.get("runs").and_then(Value::as_array)
    } else {
        None
    };
    let ready = ["ok", "profilePresent", "statePresent", "routePresent"]
        .iter().all(|key| status.get(key).and_then(Value::as_bool) == Some(true));
    let mut newest = None;
    let mut invalid_time = false;
    if let Some(runs) = runs {
        for run in runs {
            let time = run.get("finished_at").and_then(Value::as_str)
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
            match time {
                Some(time) => {
                    if newest.as_ref().is_none_or(|(latest, _)| time > *latest) {
                        newest = Some((time, run));
                    }
                }
                None => invalid_time = true,
            }
        }
    }
    let outcome = newest.and_then(|(_, run)| run.get("outcome"));
    let (state, headline) = if runs.is_some_and(|r| r.is_empty()) {
        ("no-runs", "No update runs recorded yet".to_string())
    } else if !ready || waiting.is_none() || runs.is_none() || invalid_time
        || outcome.is_none_or(Value::is_null)
    {
        ("unavailable", "Update status unavailable".to_string())
    } else if outcome.and_then(Value::as_str) == Some("failed") {
        ("failed", "Last update failed".to_string())
    } else if let Some(count) = waiting.filter(|count| *count > 0) {
        let noun = if count == 1 { "update" } else { "updates" };
        ("waiting", format!("{count} {noun} waiting"))
    } else {
        ("current", "Up to date".to_string())
    };
    json!({"ok": true, "state": state, "headline": headline, "waiting": waiting, "firstMissingSignal": "none"})
}


pub(super) async fn execute(name: &str, command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        NativeCommand::UpdateNow => {
            Ok(crate::gate::blocking_task(name, || crate::routes::update_appliance::invoke_now_json(&[]))
                .await.unwrap_or_else(native_api_error))
        }
        NativeCommand::UpdateCheck => {
            let mut value = crate::gate::blocking_task(name, crate::stats::run_update_check)
                .await.unwrap_or_else(native_api_error);
            if let Some(object) = value.as_object_mut() {
                if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    object.insert("outcome".into(), serde_json::json!("failed"));
                }
            }
            Ok(value)
        }
        NativeCommand::InteractableList => {
            let (code, body) = match crate::gate::blocking_task(name, || crate::shared::harmonia::invoke("interactable_list", &[], false)).await {
                Ok(result) => result,
                Err(error) => return Ok(native_api_error(error)),
            };
            let parsed = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body);
            match (code, parsed) {
                (0, Ok(mut object)) => {
                    object.entry("ok").or_insert(serde_json::Value::Bool(true));
                    if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        object.insert("outcome".into(), serde_json::json!("answered"));
                    }
                    Ok(serde_json::Value::Object(object))
                }
                _ => Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-harmonia-command-failed", "outcome": "refused"})),
            }
        }
        act @ (NativeCommand::InteractableRun | NativeCommand::InteractableSilence | NativeCommand::InteractableUnsilence) => {
            let Some(id) = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-payload-invalid", "outcome": "request-invalid"}));
            };
            let route = match act {
                NativeCommand::InteractableRun => "interactable_run",
                NativeCommand::InteractableSilence => "interactable_silence",
                NativeCommand::InteractableUnsilence => "interactable_unsilence",
                _ => unreachable!(),
            };
            let id = id.to_owned();
            let (code, body) = match crate::gate::blocking_task(name, move || {
                let result = crate::shared::harmonia::invoke(route, &[id], false);
                crate::shared::harmonia_posture::refresh_now();
                result
            }).await {
                Ok(result) => result,
                Err(error) => return Ok(native_api_error(error)),
            };
            if matches!(act, NativeCommand::InteractableRun) {
                let mut value = crate::shared::harmonia::invoke_body_to_json(route, code, &body);
                if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    value["outcome"] = serde_json::json!("failed");
                }
                Ok(value)
            } else {
                let parsed = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body);
                match (code, parsed) {
                    (0, Ok(mut object)) => {
                        if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                            object.insert("outcome".into(), serde_json::json!("answered"));
                        }
                        Ok(serde_json::Value::Object(object))
                    }
                    _ => Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-harmonia-command-failed", "outcome": "refused"})),
                }
            }
        }
        NativeCommand::UpdateState => {
            let mut value = match crate::gate::blocking_task(name, crate::routes::update_appliance::read_json).await {
                Ok(Ok(mut value)) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("not-ready");
                    }
                    value
                }
                Ok(Err(error)) => native_read_failure(&error),
                Err(error) => native_api_error(error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::SeatTunnels => {
            let mut value = match crate::gate::blocking_task(name, crate::routes::network_read::status_json).await {
                Ok(Ok(mut value)) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("tunnel-down");
                    }
                    value
                }
                Ok(Err(error)) => native_read_failure(&error),
                Err(error) => native_api_error(error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::StatsLatest => {
            let refresh = ["/refresh_internet", "/flags/refresh_internet", "/target/refresh_internet",
                "/payload/refresh_internet", "/payload/flags/refresh_internet", "/payload/target/refresh_internet"]
                .iter().any(|path| envelope.pointer(path).and_then(serde_json::Value::as_bool) == Some(true));
            let internet_only = ["/internet_only", "/flags/internet_only", "/target/internet_only",
                "/payload/internet_only", "/payload/flags/internet_only", "/payload/target/internet_only",
                // The HTTP route wraps a raw payload in its own payload envelope.
                "/payload/payload/internet_only", "/payload/payload/flags/internet_only", "/payload/payload/target/internet_only"]
                .iter().any(|path| envelope.pointer(path).and_then(serde_json::Value::as_bool) == Some(true));
            if internet_only {
                let internet = if refresh {
                    crate::stats::indicators::refresh_internet().await
                } else {
                    crate::stats::indicators::internet_block()
                };
                let mut value = serde_json::json!({"ok": true, "internet": internet});
                crate::shared::load_trace::enrich_json(&mut value);
                return Ok(value);
            }
            let result = match crate::gate::blocking_task(name, || crate::stats::current().and_then(|body| {
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body)
                    .map_err(|error| CaduceusError::bad_gateway("caduceus-stats-invalid-json").with_wire_message(error.to_string()).caused_by(error))
            })).await {
                Ok(result) => result,
                Err(error) => return Ok(native_api_error(error)),
            };
            let mut value = match result {
                Ok(mut object) => {
                    let internet = if refresh {
                        crate::stats::indicators::refresh_internet().await
                    } else {
                        crate::stats::indicators::internet_block()
                    };
                    object.insert("internet".to_owned(), internet);
                    object.entry("ok").or_insert(serde_json::Value::Bool(true));
                    serde_json::Value::Object(object)
                }
                Err(error) => native_read_failure(error.wire_message()),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        NativeCommand::UpdateHistory => {
            let mut value = crate::gate::blocking_task(name, crate::routes::leaf_update_history::history_json).await.unwrap_or_else(native_api_error);
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!("log-unreadable");
            }
            Ok(value)
        }
        NativeCommand::UpdateHeadline => Ok(crate::gate::blocking_task(name, update_headline).await.unwrap_or_else(native_api_error)),
        _ => unreachable!(),
    }
}
