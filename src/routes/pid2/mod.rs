use crate::pid2::Pid2Error;
use axum::{http::StatusCode, Json, Router};
use serde_json::{json, Value};

type Response = Result<Json<Value>, (StatusCode, Json<Value>)>;
const RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";
pub(crate) fn refusal(signal: String, noun: &str, verb: &str, route: &str, attempted: Option<bool>) -> (StatusCode, Json<Value>) {
    refusal_with_status(StatusCode::SERVICE_UNAVAILABLE, signal, noun, verb, route, attempted)
}

fn refusal_with_status(status: StatusCode, signal: String, noun: &str, verb: &str, route: &str, attempted: Option<bool>) -> (StatusCode, Json<Value>) {
    // The semaphore refuses before the worker can run; other worker failures may be post-act.
    let attempted = if signal == "pid2-door-busy" { Some(false) } else { attempted };
    (status, Json(json!({
        "schema": RECEIPT_SCHEMA, "ok": false,
        "firstMissingSignal": signal,
        "stop": {"noun": noun, "verb": verb}, "observed": {"route": route},
        "could_change_to": null,
        "attempt": {"attempted": attempted, "step": format!("{noun}/{verb}"), "outcome": signal},
        "final_receipt": {"ok": false, "firstMissingSignal": signal}
    })))
}
fn respond(result: Result<Value, Pid2Error>, request: Option<Value>, _transition: &str, noun: &str, verb: &str, route: &str, attempted: Option<bool>) -> Response {
    result.map(|db_answer| {
        let ok = db_answer.get("ok").and_then(Value::as_bool).unwrap_or(true);
        let outcome = if ok { "success" } else { "pid2-db-reported-not-ok" };
        let mut receipt = json!({
            "schema": RECEIPT_SCHEMA, "ok": ok,
            "stop": {"noun": noun, "verb": verb}, "observed": {"route": route},
            "could_change_to": null,
            "attempt": {"attempted": request.is_some(), "step": format!("{noun}/{verb}"), "outcome": outcome},
            "final_receipt": {"ok": ok, "firstMissingSignal": if ok { "none" } else { outcome }}
        });
        if let Some(intent_id) = request.as_ref().and_then(|r| r.get("intent_id")).and_then(Value::as_str) {
            receipt["intent_id"] = json!(intent_id);
        }
        if let Value::Object(fields) = db_answer {
            for (key, value) in fields {
                if key == "dbAnswer" || receipt.get(&key).is_some() {
                    receipt["dbAnswer"][key] = value;
                } else {
                    receipt[key] = value;
                }
            }
        }
        Json(receipt)
    }).map_err(|signal| refusal(String::from(signal), noun, verb, route, attempted))
}
static IN_FLIGHT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
async fn work<F>(run: F) -> Result<Value,Pid2Error>
where F: FnOnce()->Result<Value,Pid2Error> + Send + 'static {
    let permit=IN_FLIGHT.try_acquire().map_err(|_|Pid2Error::hold("pid2-door-busy"))?;
    tokio::task::spawn_blocking(move || { let _permit=permit; run() }).await.map_err(|_|Pid2Error::runtime("pid2-door-task-failed"))?
}
pub(crate) async fn list_read(noun: &str, verb: &str, route: &str) -> Response {
    respond(work(crate::pid2::list).await,None,"pid2-list",noun,verb,route,None)
}
pub(crate) async fn enable_payload(payload: Value, noun: &str, verb: &str, route: &str) -> Response {
    let bytes = match serde_json::to_vec(&payload) {
        Ok(bytes) => bytes,
        Err(error) => return respond(Err(Pid2Error::hold(format!("pid2-invalid-json: {error}"))),Some(payload),"pid2-enable",noun,verb,route,Some(false)),
    };
    respond(work(move || crate::pid2::enable_typed(&bytes)).await,Some(payload),"pid2-enable",noun,verb,route,None)
}
pub(crate) async fn status_read(id: String, noun: &str, verb: &str, route: &str) -> Response {
    respond(work(move || crate::pid2::status_typed(&id)).await,None,"pid2-status",noun,verb,route,None)
}
pub(crate) async fn command_payload(verb: String, payload: Value, request: Value, noun: &str, stop_verb: &str, route: &str) -> Response {
    let transition=format!("pid2-{verb}");
    let result=work(move || {
        let target=payload.get("routine_id").or_else(||payload.get("unit")).and_then(Value::as_str).unwrap_or("");
        match verb.as_str() {
            "disable" => crate::pid2::disable_typed(target),
            "hold" => crate::pid2::hold_typed(target),
            "release" => crate::pid2::release_typed(target),
            "answer" => crate::pid2::solver_domain::owner_answer(payload.get("routine_id").and_then(Value::as_str).unwrap_or(""), payload.get("line").and_then(Value::as_str).unwrap_or(""), payload.get("value").and_then(Value::as_str).unwrap_or("")),
            "start" | "stop" | "restart" => crate::pid2::request_unit(&verb, target),
            _ => Err(Pid2Error::hold("pid2-action-unknown")),
        }
    }).await;
    respond(result,Some(request),&transition,noun,stop_verb,route,if stop_verb == "unplaced-verb" {Some(false)} else {None})
}
pub(crate) fn unit_control_with_timeout(payload: &Value, timeout: std::time::Duration) -> Result<Value,Pid2Error> {
    // Existing PID 2 callers supply the legacy action internally; only nouns
    // cross the staff boundary. Restrict the path to the known unit verbs.
    let action=payload.get("action").and_then(Value::as_str).ok_or_else(|| Pid2Error::hold("pid2-action-missing"))?;
    let band=match action {
        "start"=>"unit/start", "stop"=>"unit/stop", "restart"=>"unit/restart",
        "enable"=>"unit/enable", "disable"=>"unit/disable", "status"=>"unit/status",
        _=>return Err(Pid2Error::hold("pid2-action-unknown")),
    };
    let nouns=json!({"unit":payload.get("unit"),"scope":payload.get("scope")});
    let result = crate::gate::snake::crossing_path_with_timeout(band,&nouns,timeout).map_err(|error| Pid2Error::runtime(String::from(error)))?;
    let receipt = result.get("receiptPayload").cloned().unwrap_or(Value::Null);
    if result.get("ok").and_then(Value::as_bool) != Some(true) || receipt.get("ok").and_then(Value::as_bool) != Some(true)
        || result.get("converged").and_then(Value::as_bool) == Some(false) || receipt.get("converged").and_then(Value::as_bool) == Some(false) {
        return Err(Pid2Error::runtime(receipt.get("firstMissingSignal").and_then(Value::as_str)
            .or_else(|| receipt.get("first_missing_signal").and_then(Value::as_str))
            .or_else(|| result.get("firstMissingSignal").and_then(Value::as_str))
            .unwrap_or("pid2-unit-control-refused").to_owned()));
    }
    Ok(receipt)
}

pub(crate) async fn schedule_list_read(noun: &str, verb: &str, route: &str) -> Response {
    respond(work(crate::pid2::schedule_domain::list).await,None,"schedule-list",noun,verb,route,None)
}
pub(crate) async fn schedule_status_read(id: String, noun: &str, verb: &str, route: &str) -> Response {
    respond(work(move || crate::pid2::schedule_domain::status(&id)).await,None,"schedule-status",noun,verb,route,None)
}
pub(crate) async fn schedule_actuator_payload(metadata: Value, noun: &str, verb: &str, route: &str) -> Response {
    let pre_act = !matches!(metadata.get("action").and_then(Value::as_str), Some("sync-now"|"sync-job-status"|"sync-schedule"|"sync-schedule-update"));
    work(move || crate::pid2::schedule_domain::face(&metadata)).await.map(Json).map_err(|signal|refusal(String::from(signal),noun,verb,route,if pre_act {Some(false)} else {None}))
}
pub(crate) async fn schedule_command_payload(verb: String, payload: Value, request: Value, noun: &str, stop_verb: &str, route: &str) -> Response {
    if verb == "register" {
        let bytes = match serde_json::to_vec(&payload) {
            Ok(bytes) => bytes,
            Err(error) => return respond(Err(Pid2Error::hold(format!("pid2-invalid-json: {error}"))),Some(request),"schedule-register",noun,stop_verb,route,Some(false)),
        };
        return respond(work(move || crate::pid2::schedule_domain::register(&bytes)).await,Some(request),"schedule-register",noun,stop_verb,route,None);
    }
    let transition=format!("schedule-{verb}");
    let result=work(move || {
        let id=payload.get("schedule_id").and_then(Value::as_str).unwrap_or("");
        match verb.as_str() {
            "enable"=>crate::pid2::schedule_domain::set_enabled(id,true,false),
            "disable"=>crate::pid2::schedule_domain::set_enabled(id,false,false),
            "update"=>crate::pid2::schedule_domain::update(id,&payload),
            "run"=>crate::pid2::schedule_domain::queue(id,"owner",None),
            _=>Err(Pid2Error::hold("pid2-schedule-action-unknown")),
        }
    }).await;
    respond(result,Some(request),&transition,noun,stop_verb,route,if stop_verb == "unplaced-verb" {Some(false)} else {None})
}

pub fn register(router: Router) -> Router {
    router
}
