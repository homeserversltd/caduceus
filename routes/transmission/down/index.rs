use axum::{extract::Json, http::StatusCode, Router};
use serde_json::Value;
use std::time::Duration;

const COMMAND: &str = "transmission down";
const CROSSING: &str = "network/transmission-vpn-tunnel/off-the-transmission-daemon-and-verify-its-vpn-namespace-and-host-veth-are-gone";
const TIMEOUT: Duration = Duration::from_secs(180);

async fn down_route(
    body: Option<Json<Value>>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    if crate::routes::profile_routes::ACTIVE_PROFILE != "homeserver" {
        return Err(crate::gate::api_error(COMMAND));
    }
    match crate::shared::policy::allows_command(COMMAND) {
        Ok(true) => {}
        Ok(false) => return Err(crate::gate::api_error(COMMAND)),
        Err(_) => {
            return Err(crate::gate::api_error_signal(
                COMMAND,
                "caduceus-carapace-desync",
            ));
        }
    }

    let payload = body.map(|Json(value)| value).unwrap_or(Value::Null);
    let crossed = crate::gate::blocking_task(COMMAND, move || {
        crate::gate::snake::crossing_path_with_timeout(CROSSING, &payload, TIMEOUT)
    })
    .await?;
    let crossing = crossed.map_err(|signal| crate::gate::service_unavailable(COMMAND, signal.wire_message()))?;
    let mut receipt = crossing.get("receiptPayload").cloned().ok_or_else(|| {
        crate::gate::service_unavailable(COMMAND, "caduceus-transmission-down-receipt-missing")
    })?;
    if receipt.get("schema").and_then(Value::as_str) == Some("caduceus.chord.receipt.v1")
        && (!crate::routes::leaf_schema::accepts("caduceus.chord.receipt.v1", &receipt)
            || receipt.get("routine_id").and_then(Value::as_str) != Some(CROSSING))
    {
        if let Some(out) = receipt.as_object_mut() {
            out.insert("doorSignal".into(), Value::String("caduceus-schema-desync".into()));
        }
    } else if receipt.get("schema").and_then(Value::as_str) == Some("caduceus.chord.receipt.v1") {
        let chord = receipt.clone();
        if let Some(out) = receipt.as_object_mut() {
            if let Some(rows) = chord.get("stages").and_then(Value::as_array) {
                out.insert("steps".into(), Value::Array(rows.clone()));
            }
        }
    } else if !crate::routes::leaf_schema::bound(&receipt, CROSSING) {
        // A receipt answers whole with the door's verdict beside, which
        // mutation_status reads as 503; an answer that is not an object is no
        // receipt, so the door keeps naming the desync itself.
        let Some(out) = receipt.as_object_mut() else {
            return Err(crate::gate::service_unavailable(
                COMMAND,
                "caduceus-schema-desync",
            ));
        };
        out.entry("doorSignal")
            .or_insert_with(|| Value::String("caduceus-schema-desync".into()));
    } else {
        receipt["stop"] = serde_json::json!({"noun": "transmission", "verb": "down"});
    }

    Ok((crate::gate::mutation_status(&receipt), Json(receipt)))
}

pub fn register(router: Router) -> Router {
    router.route("/api/v1/transmission/down", axum::routing::post(down_route))
}
