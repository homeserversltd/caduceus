use crate::gate::blocking_task;
use crate::routes::LEAF_STORAGE_BACKUP_BOX_SYNC_LAST_COPY_CANONICAL;
use crate::shared::{hyalos::LogFilters, policy};
use axum::{http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use std::sync::LazyLock;

const COMMAND: &str = "storage backup box-sync last-copy";
static DECLARATION: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/routes/storage/backup/box-sync/last-copy/index.json"))).expect("box-sync last-copy declaration")
});

fn receipt(ok: bool, last_copy: Option<Value>, last_try: Option<Value>) -> Value {
    let signal = if ok { "none" } else { "box-sync-last-copy-unavailable" };
    json!({
        "schema": DECLARATION["receipt"],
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

async fn http() -> (StatusCode, Json<Value>) {
    if crate::gate::admittance::check_declared_admittance(&DECLARATION).is_err()
        || !matches!(policy::allows_command(COMMAND), Ok(true))
    {
        return (StatusCode::OK, Json(unavailable()));
    }
    let answer = match blocking_task(COMMAND, LogFilters::read_box_sync_last_copy).await {
        Ok(Ok((last_copy, last_try))) => receipt(true, last_copy, last_try),
        _ => unavailable(),
    };
    (StatusCode::OK, Json(answer))
}

pub fn register(router: Router) -> Router {
    router.route(LEAF_STORAGE_BACKUP_BOX_SYNC_LAST_COPY_CANONICAL, get(http))
}