use crate::gate::{blocking_task, snake};
use crate::routes::LEAF_STORAGE_BACKUP_DRIVE_CARD_CANONICAL;
use crate::shared::{hyalos::LogFilters, policy};
use axum::{http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use axum::response::{IntoResponse, Response};
use std::{sync::LazyLock, time::Duration};

const COMMAND: &str = "storage backup drive card";
const STOP: &str = "storage/backup/drive/card";
static DECLARATION: LazyLock<Result<Value, crate::error::CaduceusError>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/routes/storage/backup/drive/card/index.json"))).map_err(|error| crate::error::CaduceusError::internal("caduceus-backup-declaration-invalid").caused_by(error))
});

fn last_copy() -> Option<Value> {
    let mut before = None;
    for _ in 0..10 {
        let (rows, next) = LogFilters::read_backup_page(before, 200).ok()?;
        for row in rows {
            if row["verb"].as_str() != Some("mirror-pull") || row["target"].as_str() != Some("nas-sync") {
                continue;
            }
            let at = row["at"].as_str()?;
            let timestamp = chrono::DateTime::parse_from_rfc3339(at).ok()?;
            if timestamp.offset().local_minus_utc() != 0 { return None; }
            let outcome = row["outcome"].as_str()?;
            if !matches!(outcome, "ok" | "failed" | "refused") { return None; }
            let signal = row["signal"].as_str()?;
            if !(1..=40).contains(&signal.len()) || !signal.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') { return None; }
            let duration = row["duration_ms"].as_u64()?;
            return Some(json!({"at": at, "outcome": outcome, "signal": signal, "durationMs": duration}));
        }
        before = next.and_then(|n| u64::try_from(n).ok());
        before?;
    }
    None
}

fn unavailable() -> Value {
    json!({"schema": DECLARATION.as_ref().ok().and_then(|value| value["receipt"].as_str()).unwrap_or("caduceus.staff.receipt.v1"), "stop": {"noun": "storage/backup/drive", "verb": "card"},
        "ok": false, "box": null, "present": false, "model": null, "sizeBytes": null,
        "usedBytes": null, "freeBytes": null, "health": "unknown", "readErrors": null,
        "transport": null, "lastCopy": null, "healthCheckedAt": null, "firstMissingSignal": "backup-drive-card-unavailable",
        "observed": null, "could_change_to": null, "attempt": {"attempted": true},
        "final_receipt": {"ok": false, "firstMissingSignal": "backup-drive-card-unavailable"}})
}

pub(crate) fn read_card() -> Value {
    let crossing = snake::crossing_path_with_timeout(STOP, &json!({}), Duration::from_secs(60)).ok();
    let mut card = crossing.and_then(|v| {
        if v["ok"].as_bool() != Some(true) { return None; }
        let mut receipt = v.get("receiptPayload")?.clone();
        if receipt["ok"].as_bool() != Some(true) || !crate::routes::leaf_schema::bound(&receipt, STOP) { return None; }
        if let (Some(object), Some(band)) = (receipt.as_object_mut(), v.get("bandPath")) {
            object.entry("bandPath").or_insert_with(|| band.clone());
        }
        Some(receipt)
    }).unwrap_or_else(unavailable);
    card["lastCopy"] = last_copy().unwrap_or(Value::Null);
    card["health"] = json!("unknown");
    card["healthCheckedAt"] = Value::Null;
    if card["present"].as_bool() == Some(true) {
        let mut serial = card["serial"].as_str().map(str::to_owned);
        let mut disk = card["wholeDisk"].as_str().map(str::to_owned);
        #[cfg(leaf_storage_disk_census)]
        if serial.is_none() && disk.is_none() {
            if let Ok(census) = crate::stats::disk_census::current() {
                if let Some(device) = census["devices"].as_array().and_then(|devices| devices.iter().find(|d| d["mountpoint"].as_str() == Some("/mnt/nas_backup"))) {
                    serial = device["serial"].as_str().map(str::to_owned);
                    disk = device["name"].as_str().map(|name| format!("/dev/{name}"));
                }
            }
        }
        if let Some(health) = crate::stats::disk_health::lookup(serial.as_deref(), disk.as_deref()) {
            card["health"] = json!(match health["status"].as_str() { Some("passed") => "passed", Some("failed") => "failed", _ => "unknown" });
            card["healthCheckedAt"] = health["checkedAt"].clone();
        }
    }
    card
}

async fn http() -> Response {
    let declaration = match DECLARATION.as_ref() {
        Ok(declaration) => declaration,
        Err(error) => return crate::gate::api_error_from(COMMAND, error.clone()).into_response(),
    };
    if crate::gate::admittance::check_declared_admittance(declaration).is_err() {
        return (StatusCode::OK, Json(unavailable())).into_response();
    }
    match policy::allows_command(COMMAND) {
        Ok(true) => {},
        Ok(false) | Err(_) => return (StatusCode::OK, Json(unavailable())).into_response(),
    }
    match blocking_task(COMMAND, read_card).await {
        Ok(card) => (StatusCode::OK, Json(card)),
        Err(_) => (StatusCode::OK, Json(unavailable())),
    }.into_response()
}

pub fn register(router: Router) -> Router {
    router.route(LEAF_STORAGE_BACKUP_DRIVE_CARD_CANONICAL, get(http))
}
