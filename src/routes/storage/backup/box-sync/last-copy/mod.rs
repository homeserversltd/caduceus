use crate::gate::blocking_task;
use crate::routes::LEAF_STORAGE_BACKUP_BOX_SYNC_LAST_COPY_CANONICAL;
use crate::shared::{hyalos::LogFilters, policy};
use axum::{http::StatusCode, routing::get, Json, Router};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::sync::LazyLock;

const COMMAND: &str = "storage backup box-sync last-copy";
static DECLARATION: LazyLock<Result<Value, crate::error::CaduceusError>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/routes/storage/backup/box-sync/last-copy/index.json"))).map_err(|error| crate::error::CaduceusError::internal("caduceus-backup-declaration-invalid").caused_by(error))
});

fn receipt(ok: bool, last_copy: Option<Value>, last_try: Option<Value>) -> Value {
    let signal = if ok { "none" } else { "box-sync-last-copy-unavailable" };
    json!({
        "schema": DECLARATION.as_ref().ok().and_then(|value| value["receipt"].as_str()).unwrap_or("caduceus.staff.receipt.v1"),
        "stop": {"noun": "storage/backup/box-sync", "verb": "last-copy"},
        "ok": ok,
        "lastCopy": last_copy,
        "lastTry": last_try,
        "firstMissingSignal": signal,
        "observed": null,
        "could_change_to": null,
        "attempt": {"attempted": true},
        "final_receipt": {"ok": ok, "firstMissingSignal": signal},
    })
}

fn unavailable() -> Value {
    receipt(false, None, None)
}

async fn http() -> Response {
    let declaration = match DECLARATION.as_ref() {
        Ok(declaration) => declaration,
        Err(error) => return crate::gate::api_error_from(COMMAND, error.clone()).into_response(),
    };
    if crate::gate::admittance::check_declared_admittance(declaration).is_err()
        || !matches!(policy::allows_command(COMMAND), Ok(true))
    {
        return (StatusCode::OK, Json(unavailable())).into_response();
    }
    let answer = match blocking_task(COMMAND, LogFilters::read_box_sync_last_copy).await {
        Ok(Ok((last_copy, last_try))) => receipt(true, last_copy, last_try),
        _ => unavailable(),
    };
    (StatusCode::OK, Json(answer)).into_response()
}

pub fn register(router: Router) -> Router {
    router.route(LEAF_STORAGE_BACKUP_BOX_SYNC_LAST_COPY_CANONICAL, get(http))
}