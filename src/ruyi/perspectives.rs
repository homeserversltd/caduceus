use axum::http::StatusCode;
use serde_json::Value;
use std::collections::BTreeMap;

use super::roster::{current_identity, normalize_services, valid_row, RuyiRow};
use super::{error, Failure};
use crate::{routes::leaf_schema::row_schema, shared::seat_identity::SeatIdentity};

type Snapshot = (
    Vec<RuyiRow>,
    BTreeMap<String, Value>,
    BTreeMap<String, u64>,
    SeatIdentity,
);

fn normalize_row_services(row: &mut Value) {
    let Some(row) = row.as_object_mut() else {
        return;
    };
    let services = normalize_services(row.remove("services").unwrap_or(Value::Null));
    if !services.is_empty() {
        row.insert("services".to_owned(), Value::Array(services));
    }
}

pub(super) fn validated_perspective(
    path_mac: &str,
    value: &mut Value,
) -> Result<Option<String>, Failure> {
    if let Some(own_row) = value
        .get_mut("perspective")
        .and_then(|perspective| perspective.get_mut("self"))
    {
        normalize_row_services(own_row);
    }
    let perspective = value.get("perspective").filter(|value| !value.is_null());
    if let Some(perspective) = perspective {
        if !crate::routes::leaf_schema::accepts("harmonia.ruyi-perspective.v1", perspective) {
            return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
        }
        if perspective["self"].get("mac").and_then(Value::as_str) != Some(path_mac) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "caduceus-ruyi-perspective-mac-mismatch",
            ));
        }
        if !crate::routes::leaf_schema::accepts_form(row_schema(), "row", &perspective["self"]) {
            return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
        }
        let own_row: RuyiRow = serde_json::from_value(perspective["self"].clone())
            .map_err(|_| error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"))?;
        if !valid_row(&own_row, path_mac) {
            return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
        }
    }
    Ok(perspective.map(Value::to_string))
}

pub(super) async fn load_snapshot() -> Result<Snapshot, Failure> {
    crate::gate::blocking_task("ruyi", || {
        let stored = crate::stats::ruyi_snapshot().map_err(|_| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "caduceus-ruyi-store-failed",
            )
        })?;
        let mut announced = Vec::with_capacity(stored.rows.len());
        for (_, row_json, last_seen) in stored.rows {
            let value: Value = serde_json::from_str(&row_json)
                .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            if !crate::routes::leaf_schema::accepts_form(row_schema(), "row", &value) {
                return Err(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "caduceus-ruyi-row-invalid",
                ));
            }
            let mut row: RuyiRow = serde_json::from_value(value)
                .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            row.last_seen = u64::try_from(last_seen)
                .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            announced.push(row);
        }
        let mut perspectives = BTreeMap::new();
        let mut received = BTreeMap::new();
        for (mac, bytes, received_at) in stored.perspectives {
            let value = serde_json::from_str(&bytes)
                .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            received.insert(
                mac.clone(),
                u64::try_from(received_at).map_err(|_| {
                    error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid")
                })?,
            );
            perspectives.insert(mac, value);
        }
        let identity = current_identity();
        Ok::<_, Failure>((announced, perspectives, received, identity))
    })
    .await?
}
