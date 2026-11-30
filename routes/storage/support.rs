use crate::gate::{
    administrative_admits, api_error, api_error_signal, gated_json, missing_signal, ApiErrorBody,
};
#[cfg(leaf_storage_disk_census)]
use crate::routes::disk;
#[cfg(leaf_storage_disk_test)]
use crate::routes::drive_test;
use crate::storage_categories;
use axum::{
    extract::Json,
    http::{HeaderMap, StatusCode},
};
use serde_json::Value;
#[cfg(leaf_storage_disk_census)]
pub(crate) async fn disk_census_route(
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "disk census";
    administrative_admits(
        &headers,
        &Value::Null,
        "/api/v1/storage/disk/census",
    )
    .map_err(|signal| api_error_signal(COMMAND, &signal))?;
    disk::census_json().map(Json).map_err(|err| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiErrorBody {
                ok: false,
                command: COMMAND.to_string(),
                first_missing_signal: missing_signal(&err).to_string(),
            }),
        )
    })
}

#[cfg(leaf_storage_disk_test)]
pub(crate) async fn hard_drive_test_progress_route(
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    gated_json("disk test progress", drive_test::progress_json).await
}

pub(crate) async fn storage_categories_route(
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "storage categories";
    administrative_admits(
        &headers,
        &Value::Null,
        "/api/v1/storage/categories",
    )
    .map_err(|signal| api_error_signal(COMMAND, &signal))?;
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

pub(crate) async fn storage_categories_scan_route(
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    const COMMAND: &str = "storage categories scan";
    administrative_admits(
        &headers,
        &Value::Null,
        "/api/v1/storage/categories/scan",
    )
    .map_err(|signal| api_error_signal(COMMAND, &signal))?;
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
        signal: &str,
        page: Option<(Vec<Value>, Option<i64>)>,
        read_attempted: bool,
    ) -> (StatusCode, Value) {
        let ok = page.is_some();
        let (rows, next) = page.unwrap_or_default();
        let observed = ok.then(|| json!({"row_count": rows.len()}));
        (status, json!({
            "schema": "caduceus.staff.receipt.v1",
            "stop": {"noun": "storage/backup", "verb": "ledger"},
            "ok": ok, "rows": rows, "next": next, "firstMissingSignal": signal,
            "observed": observed,
            "could_change_to": null,
            "attempt": {"attempted": read_attempted},
            "final_receipt": {"ok": ok, "firstMissingSignal": signal},
        }))
    }

    let (before, limit) = match page_request(&body) {
        Ok(page) => page,
        Err((status, signal)) => return answer(status, signal, None, false),
    };
    match LogFilters::read_backup_page(before, limit) {
        Ok(page) => answer(StatusCode::OK, "none", Some(page), true),
        Err(_) => answer(StatusCode::SERVICE_UNAVAILABLE, "backup-ledger-unavailable", None, true),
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
    json!({"schema": "caduceus.staff.receipt.v1", "stop":{"noun":"storage/nas","verb":"prefire"},
        "ok":false,"lockedIn":false,"sizeBytes":0,"mainSizeBytes":null,"fits":null,
        "blank":false,"contents":[],"firstMissingSignal":signal,
        "observed":null,"could_change_to":null,"attempt":{"attempted":true},
        "final_receipt":{"ok":false,"firstMissingSignal":signal}})
}

#[cfg(leaf_storage_nas_prefire)]
pub(crate) fn observe(device: &str, role: &str) -> Option<Value> {
    let crossed = crate::gate::snake::crossing_path_with_timeout(STOP, &json!({"device":device,"role":role}), Duration::from_secs(60)).ok()?;
    if crossed["ok"] != true { return None; }
    let receipt = crossed.get("receiptPayload")?;
    if receipt["ok"] != true || !crate::routes::leaf_schema::bound(receipt, STOP)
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
    result["final_receipt"] = json!({"ok":ok,"firstMissingSignal":signal});
    result
}
