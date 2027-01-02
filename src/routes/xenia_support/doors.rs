use crate::protocol::receipt_fields::ReceiptFields;
use crate::shared::paths;
use super::{observation, observe, seat, store, validation, Refusal, Result, VERDICT, XENIA};
use axum::extract::{rejection::JsonRejection, Path};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use std::io::Write;
use std::time::{Duration, Instant};

type Reply = (StatusCode, Json<Value>);
type Body = std::result::Result<Json<Value>, JsonRejection>;

fn authorized() -> Result<()> {
    match crate::shared::policy::allows_command("xenia mutate") {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refusal::new(
            "authorization",
            "xenia mutate",
            "xenia-mutation-not-allowed",
            "Use a Caduceus profile which grants xenia mutate.",
        )),
        Err(error) => Err(observation("authorization", "xenia mutate", error)),
    }
}

fn input(body: Body) -> Result<Value> {
    body.map(|Json(value)| value).map_err(|error| {
        Refusal::new(
            "A",
            "body",
            format!("request-json-invalid: {error}"),
            "Send a JSON object.",
        )
    })
}

fn result_value(result: Result<Value>, verb: &str) -> Value {
    match result {
        Ok(mut value) => {
            value["schema"] = json!(VERDICT);
            value["ok"] = json!(true);
            value["verdict"] = json!(verb);
            value["first_missing_signal"] = Value::Null;
            value
        }
        Err(error) => error.value(),
    }
}

/// Append a bounded deed for the door's recorded outcome.
fn finish(
    id: &str,
    door: &str,
    records_deed: bool,
    duration_ms: u64,
    mut value: Value,
) -> Reply {
    let form = if value["ok"] == true && value["verdict"] == "admissible" {
        Some("admissible")
    } else if value["ok"] == true && value["verdict"] == "ran" {
        Some("ran")
    } else if value["ok"] == false {
        Some("refusal")
    } else {
        None
    };
    if let Err(error) = seat::form(VERDICT, form, &value, "schema", "verdict") {
        let prior = value;
        value = error.value();
        value["observed"] = json!({"door_outcome": prior});
    }
    let records_deed = if door == "run" {
        value["ok"] == false
            || value.pointer("/receipt/ok").and_then(Value::as_bool) == Some(false)
            || value.pointer("/receipt/changed").and_then(Value::as_bool) == Some(true)
    } else {
        records_deed
    };
    if records_deed {
        let ok = value["ok"] == true
            && !(door == "run" && value.pointer("/receipt/ok").and_then(Value::as_bool) == Some(false));
        if let Err(error) = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "kind": "xenia",
            "organ": "caduceus",
            "correlation_id": id,
            "ok": ok,
            "level": if ok {"info"} else {"warn"},
            "message": "xenia deed",
            "attributes_redacted": {
                "who": "caduceus",
                "verb": door,
                "target": "xenia",
                "outcome": value["verdict"].as_str().unwrap_or("refused"),
                "duration_ms": duration_ms,
                "signal": value.receipt_signal().or_else(|| value.get("signal").and_then(Value::as_str)).or_else(|| {
                    if value["ok"] == false { value.get("message").and_then(Value::as_str) } else { None }
                }),
                "first_missing_field": value.receipt_missing_field().or_else(|| value.get("field").and_then(Value::as_str)),
            }
        })) {
            let signal = error.signal();
            let _ = writeln!(
                std::io::stderr().lock(),
                "hyalos-deed-failed xenia/{door}: {signal}"
            );
        }
    }
    let status = if value["ok"] == true {
        StatusCode::OK
    } else if value["check"] == "authorization" {
        StatusCode::FORBIDDEN
    } else if value["check"] == "status"
        || value["check"] == "schema"
        || value["check"] == "transaction"
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (status, Json(value))
}

#[cfg(leaf_pid2)]
fn reconcile_pid2_guests(removed: Option<String>) {
    // Queue before entering the blocking pool: pending reconciles must not
    // crowd out a Xenia request the PID 2 action holder is waiting for.
    static QUEUE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    tokio::spawn(async move {
        let _turn = QUEUE.lock().await;
        let _ = tokio::task::spawn_blocking(move || {
            let result = removed.map(crate::pid2::xenia_guests::note_removed).transpose()
                .and_then(|_| crate::pid2::sync_xenia_guests_routine_typed());
            if let Err(error) = result {
                crate::pid2::xenia_guests::report_failure(error.as_str());
            }
        }).await;
    });
}

async fn mutation_or_validation(body: Body, mutate: bool) -> Reply {
    let started = Instant::now();
    let body = input(body);
    let id = body
        .as_ref()
        .ok()
        .and_then(|value| value.get("manifest"))
        .and_then(|manifest| manifest["id"].as_str())
        .unwrap_or("")
        .to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        if mutate { authorized()?; }
        let body = body?;
        let candidate = if mutate { validation::validate(&body)? } else { validation::validate_only(&body)? };
        if mutate {
            let mut answer = store::admit(&candidate.house, &candidate.entry, &candidate.row)?;
            answer["translated"] = json!(candidate.translated);
            Ok(answer)
        } else {
            Ok(json!({"entry": candidate.entry, "tabs": candidate.row, "observed": candidate.observed, "translated": candidate.translated}))
        }
    }).await.unwrap_or_else(|error| Err(observation("transaction", "worker", error.to_string())));
    #[cfg(leaf_pid2)]
    if mutate && result.is_ok() {
        reconcile_pid2_guests(None);
    }
    let verb = if mutate { "admitted" } else { "admissible" };
    finish(
        &id,
        if mutate { "admit" } else { "validate" },
        mutate,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        result_value(result, verb),
    )
}

pub async fn validate(body: Body) -> Reply {
    mutation_or_validation(body, false).await
}
pub async fn admit(body: Body) -> Reply {
    mutation_or_validation(body, true).await
}

pub async fn observe(Path(id): Path<String>, body: Body) -> Reply {
    if let Err(error) = authorized() {
        return finish(&id, "observe", true, 0, result_value(Err(error), "admissible"));
    }
    let started = Instant::now();
    let parsed = input(body);
    let worker_id = id.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        seat::startup().map_err(|e| observation("schema", "startup", e))?;
        seat::field(XENIA, "id", &json!(worker_id), "C", "id")?;
        let body = parsed?;
        let object = body.as_object().ok_or_else(|| {
            Refusal::new(
                "schema",
                "body",
                "observation-body-not-object",
                "Send exactly one installed or discovered snapshot.",
            )
        })?;
        let entry = seat::declaration(XENIA)?["forms"]["entry"]
            .as_object()
            .ok_or_else(|| observation("schema", "forms.entry", "entry-form-seat-desync"))?;
        for key in object.keys() {
            let declared = ["required", "optional"]
                .iter()
                .try_fold(false, |found, list| {
                    let fields = entry.get(*list).and_then(Value::as_array).ok_or_else(|| {
                        observation(
                            "schema",
                            &format!("forms.entry.{list}"),
                            "entry-form-seat-desync",
                        )
                    })?;
                    Ok::<_, Refusal>(
                        found
                            || fields
                                .iter()
                                .any(|field| field.as_str() == Some(key.as_str())),
                    )
                })?;
            if declared && key != "installed" && key != "discovered" {
                return Err(Refusal::new(
                    "schema",
                    &format!("body.{key}"),
                    "forgery-of-declaration",
                    "Send only one engine-owned installed or discovered snapshot.",
                ));
            }
        }
        let installed = object.contains_key("installed");
        let discovered = object.contains_key("discovered");
        if object.len() != 1 || installed == discovered {
            return Err(Refusal::new(
                "schema",
                "body",
                "observation-body-must-contain-exactly-one-snapshot",
                "Send exactly one installed or discovered snapshot and no declared entry fields.",
            ));
        }
        let field = if installed { "installed" } else { "discovered" };
        let snapshot = object
            .get(field)
            .ok_or_else(|| observation("observe", field, "snapshot-absent"))?;
        seat::field(XENIA, field, snapshot, "observe", field)?;
        store::observe(&worker_id, field, snapshot)
    })
    .await
    .unwrap_or_else(|error| Err(observation("transaction", "worker", error.to_string())));
    finish(
        &id,
        "observe",
        true,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        result_value(result, "admissible"),
    )
}

pub async fn run(Path(id): Path<String>, body: Body) -> Reply {
    if let Err(error) = authorized() {
        return finish(&id, "run", true, 0, result_value(Err(error), "ran"));
    }
    let started = Instant::now();
    let parsed = input(body);
    let worker_id = id.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        seat::startup().map_err(|e| observation("schema", "startup", e))?;
        let body = parsed?;
        let object = body.as_object().ok_or_else(|| {
            Refusal::new(
                "run",
                "body",
                "run-body-not-object",
                "Send an object containing band and envelope.",
            )
        })?;
        let requested_band = object.get("band").and_then(Value::as_str).ok_or_else(|| {
            Refusal::new(
                "run",
                "band",
                "xenos-band-unlisted",
                "Send a band listed by the admitted clone's staff index.",
            )
        })?;
        let band = crate::gate::snake::safe_band_path(requested_band).map_err(|_| {
            Refusal::new(
                "run",
                "band",
                "xenos-band-unlisted",
                "Send a band listed by the admitted clone's staff index.",
            )
        })?;
        let envelope = object
            .get("envelope")
            .ok_or_else(|| {
                Refusal::new(
                    "run",
                    "envelope",
                    "run-envelope-required",
                    "Send the caduceus staff envelope for the selected band.",
                )
            })?
            .clone();
        let house = store::snapshot()?;
        if house.register["xenoi"].get(&worker_id).is_none() {
            return Err(Refusal::new(
                "run",
                "id",
                "xenos-not-admitted",
                "Admit the xenos before invoking a guest band.",
            ));
        }
        let root = crate::shared::config::path(&format!("{}/{worker_id}/staff", paths::XENIA_STATE_DIR));
        let entries = crate::gate::snake::index_entries(&root).map_err(|_| {
            Refusal::new(
                "run",
                "band",
                "xenos-band-unlisted",
                "Declare the requested band in the clone's staff index.",
            )
        })?;
        if !entries
            .iter()
            .any(|entry| entry.get("bandPath").and_then(Value::as_str) == Some(band.as_str()))
        {
            return Err(Refusal::new(
                "run",
                "band",
                "xenos-band-unlisted",
                "Declare the requested band in the clone's staff index.",
            ));
        }
        let argv = vec![
            paths::XENOS_LAUNCHER.to_string(),
            worker_id,
            "band".to_string(),
            band,
        ];
        let mut value = crate::gate::snake::run_launcher(&argv, &envelope, Duration::from_secs(30))
            .map_err(|error| {
                let message = match error.signal() {
                    "xenos-run-timeout" => "xenos-run-timeout",
                    "xenos-launcher-absent" => "xenos-launcher-absent",
                    _ => "xenos-launcher-refused",
                };
                Refusal::new(
                    "run",
                    "launcher",
                    message,
                    "Restore the fixed xenos launcher and repeat the run door.",
                )
            })?;
        if !value["receiptPayload"].is_object() {
            let suggestion = if value["ok"] == true {
                "Launcher exited 0; restore its single-object answer before repeating this door."
            } else {
                "Launcher did not exit 0; restore its single-object answer before repeating this door."
            };
            return Err(Refusal::new("run", "launcher", "launcher-answer-not-an-object", suggestion));
        }
        if value["ok"] != true {
            return Err(Refusal::new(
                "run",
                "launcher",
                "xenos-launcher-refused",
                "Restore the launcher band and repeat the run door.",
            ));
        }
        value["receipt"] = value["receiptPayload"].clone();
        Ok(value)
    })
    .await
    .unwrap_or_else(|error| Err(observation("transaction", "worker", error.to_string())));
    finish(
        &id,
        "run",
        false,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        result_value(result, "ran"),
    )
}

pub async fn remove(body: Body) -> Reply {
    let started = Instant::now();
    let body = input(body);
    let id = body
        .as_ref()
        .ok()
        .and_then(|value| value["id"].as_str())
        .unwrap_or("")
        .to_string();
    let worker_id = id.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        authorized()?;
        seat::startup().map_err(|e| observation("schema", "startup", e))?;
        let body = body?;
        seat::field(XENIA, "id", &body["id"], "C", "id")?;
        store::remove(&worker_id)
    })
    .await
    .unwrap_or_else(|error| Err(observation("transaction", "worker", error.to_string())));
    #[cfg(leaf_pid2)]
    if let Ok(value) = &result {
        reconcile_pid2_guests(value.get("entry").and_then(store::blob_guest_unit));
    }
    finish(
        &id,
        "remove",
        true,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        result_value(result, "removed"),
    )
}

fn read_status(id: Option<&str>) -> Result<Value> {
    seat::startup().map_err(|e| observation("schema", "startup", e))?;
    if let Some(id) = id {
        seat::field(XENIA, "id", &json!(id), "C", "id")?;
    }
    let house = store::snapshot()?; // No config mutex across systemctl/proc observation.
    if let Some(id) = id {
        return match house.register["xenoi"].get(id) {
            Some(entry) => {
                let runtime = observe::status_runtime(entry)?;
                let failed = runtime["state"] == "observation-failed";
                let mut outcome = json!({"entry": entry, "id": id, "runtime": runtime,
                    "observed": {"row_present": house.config["tabs"].get(id).is_some()}});
                if failed {
                    outcome["runtime_observation_failed"] = json!(true);
                }
                Ok(outcome)
            }
            None => {
                Ok(json!({"id": id, "runtime": {"state": "entry-absent", "health": "unknown"}}))
            }
        };
    }
    let entries = house.register["xenoi"]
        .as_object()
        .ok_or_else(|| observation("status", "xenoi", "register-map-absent"))?;
    let runtime = observe::status_runtimes(entries)?;
    let failed = runtime.values().any(|answer| answer["state"] == "observation-failed");
    // Whole register accompanies whole entries so top-level household extensions
    // survive readback too. Runtime is evidence alongside them, never a stamp.
    Ok(
        json!({"xenoi": entries, "register": house.register, "runtime": runtime, "runtime_observation_failed": failed}),
    )
}

async fn status_call(id: Option<String>) -> Reply {
    let correlation = id.clone().unwrap_or_default();
    let result = tokio::task::spawn_blocking(move || read_status(id.as_deref()))
        .await
        .unwrap_or_else(|error| Err(observation("status", "worker", error.to_string())));
    let mut value = result_value(result, "status");
    if value["runtime_observation_failed"] == true {
        // Retain all entries even on failed runtime observation, with a public
        // refusal rather than ok=true over a missing kernel observation.
        value["ok"] = json!(false);
        value["verdict"] = json!("refused");
        value["check"] = json!("status");
        value["field"] = json!("runtime");
        value["message"] = json!("runtime-observation-failed");
        value["suggestion"] =
            json!("Restore the named systemctl/proc observation and repeat status.");
    }
    finish(
        &correlation,
        "status",
        false,
        0,
        value,
    )
}

pub async fn status() -> Reply {
    status_call(None).await
}
pub async fn status_id(Path(id): Path<String>) -> Reply {
    status_call(Some(id)).await
}
