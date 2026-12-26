use crate::routes::profile_routes;
use crate::shared::policy;
use axum::{http::StatusCode, Router};
use serde_json::{json, Value};

const COMMAND: &str = "transmission status";
const RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";

fn refusal(status: StatusCode, signal: &str) -> (StatusCode, Value) {
    (
        status,
        json!({
            "schema": RECEIPT_SCHEMA,
            "ok": false,
            "firstMissingSignal": signal,
            "stop": {"noun": "transmission/status", "verb": "look"},
            "observed": null,
            "could_change_to": null,
            "attempt": {"outcome": signal},
            "final_receipt": {"ok": false, "firstMissingSignal": signal}
        }),
    )
}

pub(crate) async fn look() -> (StatusCode, Value) {
    let forbidden = StatusCode::FORBIDDEN;
    if profile_routes::ACTIVE_PROFILE != "homeserver" {
        return refusal(forbidden, "caduceus-public-action-not-allowed");
    }
    match policy::allows_command(COMMAND) {
        Ok(true) => {}
        Ok(false) => return refusal(forbidden, "caduceus-public-action-not-allowed"),
        Err(_) => return refusal(forbidden, "caduceus-carapace-desync"),
    }

    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let (recorded_at, queued) = match tokio::task::spawn_blocking(crate::pid2::solver::queue_vpn_look).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(signal)) => return refusal(unavailable, signal),
        Err(_) => return refusal(unavailable, "pid2-vpn-look-task-failed"),
    };
    (StatusCode::OK, json!({
        "schema": RECEIPT_SCHEMA,
        "ok": true,
        "stop": {"noun": "transmission/status", "verb": "look"},
        "observed": {"recorded_at": recorded_at},
        "could_change_to": null,
        "attempt": {"outcome": if queued { "queued" } else { "coalesced" }},
        "final_receipt": {"ok": true}
    }))
}

pub fn register(router: Router) -> Router {
    router
}
