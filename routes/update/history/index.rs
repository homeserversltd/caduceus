use crate::gate::{api_error, api_error_signal, ApiErrorBody};
use crate::shared::{config, hyalos, policy};
use axum::{http::StatusCode, Json};
use serde_json::{json, Value};

pub const NAMESPACE: &str = "update/history";
const COMMAND: &str = "update history";
const SCHEMA: &str = "caduceus.update.history.v1";
const RUNS_LISTED: usize = 10;
// Harmonia's one current receipt, rewritten in place each press.
const PRESS_RECEIPT: &str = "/var/lib/harmonia/receipts/update-latest/run.json";
const PRESS_RECEIPT_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(serde::Deserialize)]
struct PressStamp {
    at: Option<String>,
}

#[derive(serde::Deserialize)]
struct PressFinal {
    converged: Option<bool>,
    stamps: Option<Vec<PressStamp>>,
}

#[derive(serde::Deserialize)]
struct PressReceipt {
    run_id: Option<String>,
    ok: Option<bool>,
    mode: Option<String>,
    profile_id: Option<String>,
    run_duration_ms: Option<u64>,
    module_count: Option<u64>,
    final_receipt: Option<PressFinal>,
}

// The newest press as the one current receipt records it. Only an apply run is an
// update press: a press refused before it ran and a run that only reported are
// not. An absent or unreadable receipt, and one without a run id, an ok flag and
// an RFC 3339 finish time, add nothing; a time is never invented.
fn newest_press() -> Option<Value> {
    use std::io::Read;
    let file = std::fs::File::open(config::path(PRESS_RECEIPT)).ok()?;
    if file.metadata().ok()?.len() > PRESS_RECEIPT_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(PRESS_RECEIPT_LIMIT).read_to_end(&mut bytes).ok()?;
    let receipt: PressReceipt = serde_json::from_slice(&bytes).ok()?;
    if receipt.mode.as_deref() != Some("apply") {
        return None;
    }
    let run_id = receipt.run_id.filter(|id| !id.is_empty())?;
    let ok = receipt.ok?;
    let last = receipt.final_receipt?;
    let finished_at = last.stamps?.into_iter().next()?.at?;
    chrono::DateTime::parse_from_rfc3339(&finished_at).ok()?;
    let converged = last.converged != Some(false);
    Some(json!({
        "run_id": run_id,
        "profile": receipt.profile_id,
        "finished_at": finished_at,
        "outcome": if ok && converged { "ok" } else { "failed" },
        "duration_ms": receipt.run_duration_ms,
        "module_count": receipt.module_count,
        "updated_count": Value::Null,
        "failures": [],
    }))
}

fn finish_time(run: &Value) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    run["finished_at"]
        .as_str()
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
}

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
        "failures": family["failures"].as_array().map(Vec::as_slice).unwrap_or_default(),
    })
}

pub(crate) fn history_json() -> Value {
    let level = hyalos::body_level().ok();
    match hyalos::read_harmonia_runs() {
        Ok(rows) => {
            let mut runs: Vec<Value> = rows.iter().map(project_run).collect();
            // The log keeps the runs that failed and the runs that ended a failure;
            // the newest press leads unless the log already holds its run.
            if let Some(press) = newest_press() {
                if !runs.iter().any(|run| run["run_id"] == press["run_id"]) {
                    runs.push(press);
                    runs.sort_by(|a, b| finish_time(b).cmp(&finish_time(a)));
                    runs.truncate(RUNS_LISTED);
                }
            }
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

pub(crate) async fn route() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command(COMMAND) {
        Ok(true) => Ok(Json(crate::gate::blocking_task(COMMAND, history_json).await?)),
        Ok(false) => Err(api_error(COMMAND)),
        Err(_) => Err(api_error_signal(COMMAND, "caduceus-carapace-desync")),
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router.route("/api/v1/update/history", axum::routing::get(route))
}
