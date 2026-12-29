use super::Pid2Error;
use serde_json::{json, Value};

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
