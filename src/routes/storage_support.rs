#[cfg(leaf_storage_categories_scan)]
use crate::gate::api_error;
#[cfg(any(leaf_storage_categories, leaf_storage_categories_scan))]
use crate::gate::{administrative_admits, api_error_signal, ApiErrorBody};
#[cfg(any(leaf_storage_categories, leaf_storage_categories_scan))]
use crate::routes::storage_categories;
#[cfg(any(leaf_storage_categories, leaf_storage_categories_scan))]
use axum::{extract::Json, http::HeaderMap};
#[cfg(any(leaf_storage_categories, leaf_storage_categories_scan, leaf_storage_backup_ledger))]
use axum::http::StatusCode;
use serde_json::Value;

#[cfg(leaf_storage_categories)]
pub(crate) async fn storage_categories_route(
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "storage categories";
    administrative_admits(
        &headers,
        &Value::Null,
        "GET",
        "/api/v1/storage/categories",
    )
    .map_err(|signal| api_error_signal(COMMAND, signal.wire_message()))?;
    let result = crate::gate::blocking_task(COMMAND, storage_categories::cached_json).await?;
    result.map(Json).map_err(|err| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiErrorBody {
                ok: false,
                command: COMMAND.to_string(),
                first_missing_signal: err,
            }),
        )
    })
}

#[cfg(leaf_storage_categories_scan)]
pub(crate) async fn storage_categories_scan_route(
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "storage categories scan";
    administrative_admits(
        &headers,
        &Value::Null,
        "POST",
        "/api/v1/storage/categories/scan",
    )
    .map_err(|signal| api_error_signal(COMMAND, signal.wire_message()))?;
    match crate::shared::policy::allows_command(COMMAND) {
        Ok(true) => {
            let result = crate::gate::blocking_task(COMMAND, storage_categories::scan_json).await?;
            result.map(Json).map_err(|err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ApiErrorBody {
                        ok: false,
                        command: COMMAND.to_string(),
                        first_missing_signal: err,
                    }),
                )
            })
        }
        Ok(false) => Err(api_error(COMMAND)),
        Err(_) => Err(api_error_signal(COMMAND, "caduceus-carapace-desync")),
    }
}

#[cfg(leaf_storage_backup_ledger)]
pub(crate) fn ledger_native(body: Value) -> (StatusCode, Value) {
    use crate::shared::hyalos::LogFilters;
    use serde_json::json;
    const DEFAULT_LIMIT: usize = 50;
    const MAX_LIMIT: u64 = 200;
    type Rejection = (StatusCode, &'static str);
    fn page_request(body: &Value) -> Result<(Option<u64>, usize), Rejection> {
        // The old door accepted flat fields too (used by the Crown relay).
        let metadata = body.get("metadata").unwrap_or(body);
        if !metadata.is_null() && !metadata.is_object() {
            return Err((StatusCode::BAD_REQUEST, "metadata-invalid"));
        }
        let before = match metadata.get("before") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value.as_u64().ok_or((StatusCode::BAD_REQUEST, "before-invalid"))?,
            ),
        };
        let limit = match metadata.get("limit") {
            None => DEFAULT_LIMIT,
            Some(value) => value
                .as_u64()
                .filter(|limit| (1..=MAX_LIMIT).contains(limit))
                .ok_or((StatusCode::BAD_REQUEST, "limit-invalid"))? as usize,
        };
        Ok((before, limit))

    }
    fn answer(
        status: StatusCode,
        signal: Option<&str>,
        page: Option<(Vec<Value>, Option<i64>)>,
        read_attempted: bool,
    ) -> (StatusCode, Value) {
        let ok = page.is_some();
        let (rows, next) = page.unwrap_or_default();
        let observed = ok.then(|| json!({"row_count": rows.len()}));
        (status, json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "storage/backup", "verb": "ledger"},
            "ok": ok, "rows": rows, "next": next, "first_missing_signal": signal,
            "observed": observed,
            "could_change_to": null,
            "attempt": {"attempted": read_attempted},
            "final_receipt": {"ok": ok, "first_missing_signal": signal},
        }))
    }

    let (before, limit) = match page_request(&body) {
        Ok(page) => page,
        Err((status, signal)) => return answer(status, Some(signal), None, false),
    };
    match LogFilters::read_backup_page(before, limit) {
        Ok(page) => answer(StatusCode::OK, None, Some(page), true),
        Err(_) => answer(StatusCode::SERVICE_UNAVAILABLE, Some("backup-ledger-unavailable"), None, true),
    }
}

#[cfg(leaf_storage_nas_prefire)]
use serde_json::json;
#[cfg(leaf_storage_nas_prefire)]
use std::time::Duration;
#[cfg(leaf_storage_nas_prefire)]
const STOP: &str = "storage/nas/setup/prefire";

#[cfg(leaf_storage_nas_prefire)]
pub(crate) fn answer(signal: &str) -> Value {
    let signal = (signal != "none").then_some(signal);
    json!({"schema": "caduceus.staff.receipt.v1", "stop":{"noun":"storage/nas","verb":"prefire"},
        "ok":false,"lockedIn":false,"sizeBytes":0,"mainSizeBytes":null,"fits":null,
        "blank":false,"contents":[],"first_missing_signal":signal,
        "observed":null,"could_change_to":null,"attempt":{"attempted":true},
        "final_receipt":{"ok":false,"first_missing_signal":signal}})
}

#[cfg(leaf_storage_nas_prefire)]
pub(crate) fn observe(device: &str, role: &str) -> Option<Value> {
    let crossed = crate::gate::snake::crossing_path_with_timeout(STOP, &json!({"device":device,"role":role}), Duration::from_secs(60)).ok()?;
    if crossed["ok"] != true { return None; }
    let receipt = crossed.get("receiptPayload")?;
    if receipt["ok"] != true || !crate::protocol::schema::bound(receipt, STOP)
        || receipt["sizeBytes"].as_i64().filter(|v| *v > 0).is_none()
        || receipt["blank"].as_bool().is_none() || !receipt["contents"].is_array() { return None; }
    Some(receipt.clone())
}

#[cfg(leaf_storage_nas_prefire)]
pub(crate) fn judge(device: &str, role: &str) -> Value {
    use crate::routes::leaf_storage_nas_locked_in_list as table;
    let unavailable = || answer("nas-prefire-unavailable");
    if !matches!(role, "primary" | "backup") || table::adopt(role).is_err() { return unavailable(); }
    if role == "backup" && table::adopt("primary").is_err() { return unavailable(); }
    let Some(observation) = observe(device, role) else { return unavailable(); };
    let locked = match observation.get("partUuid").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(uuid) => match table::read_by_uuid(uuid) { Ok(row) => row.is_some(), Err(_) => return unavailable() },
        None => false,
    };
    let main = match table::primary_row() { Ok(row) => row, Err(_) => return unavailable() };
    let main_size = main.as_ref().map(|row| row.size_bytes);
    let size = observation["sizeBytes"].as_i64().unwrap_or(0);
    // Exact 9667/10000 comparison in i128, without rounding or overflow.
    let fits = if role == "backup" { main_size.map(|main| i128::from(size) * 10000 >= i128::from(main) * 9667) } else { None };
    let signal = if role == "backup" && main_size.is_none() { "nas-main-size-unknown" }
        else if fits == Some(false) { "nas-backup-too-small" } else { "none" };
    let ok = signal == "none";
    let mut result = answer(signal);
    result["ok"] = json!(ok); result["lockedIn"] = json!(locked);
    result["sizeBytes"] = json!(size); result["mainSizeBytes"] = json!(main_size);
    result["fits"] = json!(fits); result["blank"] = observation["blank"].clone();
    result["contents"] = observation["contents"].clone();
    result["final_receipt"] = json!({"ok":ok,"first_missing_signal":(!ok).then_some(signal)});
    result
}

#[cfg(leaf_storage_backup_drive_card)]
mod backup_drive_card {
    use crate::gate::snake;
    use crate::shared::hyalos::LogFilters;
    use serde_json::{json, Value};
    use std::time::Duration;

    const STOP: &str = "storage/backup/drive/card";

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
        json!({"schema": "caduceus.staff.receipt.v1", "stop": {"noun": "storage/backup/drive", "verb": "card"},
            "ok": false, "box": null, "present": false, "model": null, "sizeBytes": null,
            "usedBytes": null, "freeBytes": null, "health": "unknown", "readErrors": null,
            "transport": null, "lastCopy": null, "healthCheckedAt": null, "first_missing_signal": "backup-drive-card-unavailable",
            "observed": null, "could_change_to": null, "attempt": {"attempted": true},
            "final_receipt": {"ok": false, "first_missing_signal": "backup-drive-card-unavailable"}})
    }

    pub(crate) fn read_card() -> Value {
        let crossing = snake::crossing_path_with_timeout(STOP, &json!({}), Duration::from_secs(60)).ok();
        let mut card = crossing.and_then(|v| {
            if v["ok"].as_bool() != Some(true) { return None; }
            let mut receipt = v.get("receiptPayload")?.clone();
            if receipt["ok"].as_bool() != Some(true) || !crate::protocol::schema::bound(&receipt, STOP) { return None; }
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
}

#[cfg(leaf_storage_backup_drive_card)]
pub(crate) use backup_drive_card::read_card;
