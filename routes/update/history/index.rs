use crate::shared::hyalos;
use serde_json::{json, Value};

pub const NAMESPACE: &str = "update/history";
const SCHEMA: &str = "caduceus.update.history.v1";

fn project_run(row: &Value) -> Value {
    let family = &row["families"]["harmonia"];
    let outcome = row["outcome"].as_str().and_then(|outcome| {
        match outcome.to_ascii_lowercase().as_str() {
            "ok" | "success" => Some("ok"),
            "failed" | "failure" => Some("failed"),
            _ => None,
        }
    });
    json!({
        "run_id": row["routine"],
        "profile": family["profile"],
        "finished_at": family["finished_at"].as_str().or_else(|| row["at"].as_str()),
        "outcome": outcome,
        "duration_ms": row["duration_ms"],
        "module_count": family["module_count"],
        "updated_count": family["updated_count"],
        "updated": family["updated"].as_array().map(Vec::as_slice).unwrap_or_default(),
        "updated_more": family["updated_more"].as_u64().unwrap_or(0),
        "failures": family["failures"].as_array().map(Vec::as_slice).unwrap_or_default(),
    })
}

pub(crate) fn history_json() -> Value {
    let level = hyalos::body_level().ok();
    match hyalos::read_harmonia_runs() {
        Ok(rows) => {
            let runs: Vec<Value> = rows.iter().map(project_run).collect();
            json!({"ok": true, "schema": SCHEMA, "runs": runs, "level": level})
        }
        Err(_) => json!({
            "ok": false,
            "schema": SCHEMA,
            "runs": [],
            "level": level,
            "firstMissingSignal": "caduceus-update-history-log-unreadable",
        }),
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router
}
