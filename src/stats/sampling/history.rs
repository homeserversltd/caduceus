use super::*;
use super::super::{
    now, stats_unavailable, HISTORY_LIMIT_MAX, MINUTE_HISTORY_DEFAULT_LIMIT,
    MINUTE_RETENTION_SECONDS, RAW_HISTORY_DEFAULT_LIMIT, RAW_RETENTION_SECONDS,
    STATE, StatsState, UNAVAILABLE,
};
use crate::error::CaduceusError;
use crate::shared::config;
use crate::stats::store::{stats_store_error, with_db_read_only};
use rusqlite::{params, Connection};
use std::sync::atomic::Ordering;
use crate::stats::updates::{canonical_update_check, update_check_state};
use flate2::read::DeflateDecoder;
use serde::Deserialize;
use std::{io::Read, sync::{Arc, RwLock}, time::Instant};

fn state() -> Result<Arc<RwLock<StatsState>>, CaduceusError> {
    STATE
        .get()
        .cloned()
        .ok_or_else(|| stats_unavailable(format!("{UNAVAILABLE}: not started")))
}

pub fn snapshot() -> Value {
    let mut hardware_cache = hardware::HardwareCache::default();
    let mut process_cache = ProcessCache::default();
    let mut tcp_cache = TcpCache::default();
    let mut fan_cache = FanCache::default();
    let mut interface_cache = InterfaceCache::default();
    let mut mount_cache = MountCache::default();
    let mut self_cache = SelfMetricsCache::default();
    snapshot_with_state(
        None,
        config::hardware_for_profile().as_ref(),
        &mut hardware_cache,
        &mut process_cache,
        &mut tcp_cache,
        &mut fan_cache,
        &mut interface_cache,
        &mut mount_cache,
        &mut self_cache,
        crate::routes::leaf_appliance_stats::door_stats(false),
        0,
        0,
        None,
        None,
        None,
    )
    .0
}

fn splice_model_lanes(raw: &str, model_lanes: &[Value]) -> String {
    let encoded = serde_json::to_string(model_lanes).unwrap_or_else(|_| "[]".to_owned());
    let Some(end) = raw.rfind('}') else {
        return raw.to_owned();
    };
    let mut output = raw.to_owned();
    output.insert_str(end, &format!(",\"model_lanes\":{encoded}"));
    output
}

pub fn current() -> Result<String, CaduceusError> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| stats_unavailable(format!("{UNAVAILABLE}: state lock")))?;
    if let Some(error) = &guard.error {
        return Err(stats_unavailable(error.clone()));
    }
    let latest = guard
        .latest
        .as_deref()
        .ok_or_else(|| stats_unavailable(format!("{UNAVAILABLE}: no samples yet")))?;
    let mut sample = splice_model_lanes(latest, &guard.model_lanes);
    let update = update_check_state().ok().and_then(|state| state.lock().ok().and_then(|row|
        row.as_ref().map(|(checked_at, answer)| json!({"checked_at": checked_at, "answer": canonical_update_check(answer.clone())}))))
        .unwrap_or(Value::Null);
    if let Some(end) = sample.rfind('}') {
        sample.insert_str(end, &format!(",\"update\":{update},\"local_ai_library\":{},\"hermes_assistant\":{}", crate::shared::local_ai_library::sample(), crate::shared::hermes_assistant::sample()));
    }
    Ok(sample)
}

pub fn current_admin() -> Result<String, CaduceusError> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| stats_unavailable(format!("{UNAVAILABLE}: state lock")))?;
    if let Some(error) = &guard.error {
        return Err(stats_unavailable(error.clone()));
    }
    guard
        .latest_admin
        .as_deref()
        .map(str::to_owned)
        .ok_or_else(|| stats_unavailable(format!("{UNAVAILABLE}: no admin samples yet")))
}

pub fn request_model_lane_pulse() -> Result<Value, CaduceusError> {
    let state = state()?;
    let guard = state
        .read()
        .map_err(|_| stats_unavailable(format!("{UNAVAILABLE}: state lock")))?;
    guard
        .model_lane_pulse_requested
        .store(true, Ordering::Release);
    Ok(json!(guard.model_lanes))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQuery {
    pub tier: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<usize>,
}

fn history_raw(since: i64, until: i64, limit: usize) -> Result<String, CaduceusError> {
    let since = since.max(now().saturating_sub(RAW_RETENTION_SECONDS));
    if since > until {
        return Ok("[]".to_owned());
    }
    let at = Instant::now();
    // Select the newest N from memory, then emit oldest first. Release the
    // collector lock before inflating the selected points into the reply.
    let rows = RAW_HISTORY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .by_time
        .range(since..=until)
        .rev()
        .filter(|(_, sample)| sample.is_recent(at))
        .take(limit)
        .map(|(_, sample)| sample.clone())
        .collect::<Vec<_>>();
    let capacity = rows.iter().map(|row| row.json_len + 1).sum::<usize>() + 2;
    let mut output = Vec::with_capacity(capacity);
    output.push(b'[');
    for (index, row) in rows.iter().rev().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        let start = output.len();
        output.resize(start + row.json_len, 0);
        DeflateDecoder::new(row.deflated.as_ref())
            .read_exact(&mut output[start..])
            .map_err(|error| stats_unavailable(format!("raw history: {error}")).caused_by(error))?;
    }
    output.push(b']');
    String::from_utf8(output).map_err(|error| stats_unavailable(format!("raw history: {error}")).caused_by(error))
}

fn history_array(
    c: &Connection,
    sql: &str,
    since: i64,
    until: i64,
    limit: usize,
) -> Result<String, CaduceusError> {
    // The SQL selects newest-first so a limit keeps the most recent rows;
    // the array is emitted oldest-first without parsing any stored JSON.
    let mut statement = c.prepare_cached(sql).map_err(stats_store_error)?;
    let rows = statement
        .query_map(params![since, until, limit], |row| row.get::<_, String>(0))
        .map_err(stats_store_error)?;
    let mut collected: Vec<String> = Vec::with_capacity(limit.min(HISTORY_LIMIT_MAX));
    for row in rows {
        collected.push(row.map_err(stats_store_error)?);
    }
    let bytes = collected.iter().map(|row| row.len() + 1).sum::<usize>();
    let mut output = String::with_capacity(bytes.saturating_add(2));
    output.push('[');
    for (index, row) in collected.iter().rev().enumerate() {
        if index != 0 {
            output.push(',');
        }
        output.push_str(row);
    }
    output.push(']');
    Ok(output)
}

pub fn history_with_query(query: HistoryQuery) -> Result<String, CaduceusError> {
    let tier = query.tier.as_deref().unwrap_or("both");
    if !matches!(tier, "raw" | "minute" | "both" | "self") {
        return Err(CaduceusError::bad_request("caduceus-stats-history-tier-invalid").with_wire_message(format!("{UNAVAILABLE}: invalid history tier")));
    }
    let raw_limit = query
        .limit
        .unwrap_or(RAW_HISTORY_DEFAULT_LIMIT)
        .clamp(1, HISTORY_LIMIT_MAX);
    let minute_limit = query
        .limit
        .unwrap_or(MINUTE_HISTORY_DEFAULT_LIMIT)
        .clamp(1, HISTORY_LIMIT_MAX);
    let limit_window = match query.limit {
        Some(limit) => json!(limit.clamp(1, HISTORY_LIMIT_MAX)),
        None => json!({"raw": RAW_HISTORY_DEFAULT_LIMIT, "minute": MINUTE_HISTORY_DEFAULT_LIMIT, "self": MINUTE_HISTORY_DEFAULT_LIMIT}),
    };
    let until = query.until.unwrap_or_else(now);
    let default_retention = if tier == "raw" {
        RAW_RETENTION_SECONDS
    } else {
        MINUTE_RETENTION_SECONDS
    };
    let since = query
        .since
        .unwrap_or_else(|| until.saturating_sub(default_retention));
    let raw_since = since.max(until.saturating_sub(RAW_RETENTION_SECONDS));
    let minute_points = MINUTE_RETENTION_SECONDS / 60;
    let raw = if matches!(tier, "raw" | "both") {
        history_raw(raw_since, until, raw_limit)?
    } else {
        "[]".to_owned()
    };
    let minute = if matches!(tier, "minute" | "both") {
        with_db_read_only(|connection| history_array(
            connection,
            "SELECT data FROM minute_samples WHERE bucket >= (?1 / 60) AND bucket <= (?2 / 60) ORDER BY bucket DESC,id DESC LIMIT ?3",
            since,
            until,
            minute_limit,
        ))?
    } else {
        "[]".to_owned()
    };
    let self_benchmark = if tier == "self" {
        with_db_read_only(|connection| history_array(
            connection,
            "SELECT data FROM self_benchmark WHERE bucket >= (?1 / 60) AND bucket <= (?2 / 60) ORDER BY bucket DESC,id DESC LIMIT ?3",
            since,
            until,
            minute_limit,
        ))?
    } else {
        "[]".to_owned()
    };
    Ok(format!(
        "{{\"schema\":\"caduceus.appliance.stats.history.v1\",\"retention\":{{\"rawSeconds\":{RAW_RETENTION_SECONDS},\"rawMaxPoints\":{RAW_RETENTION_SECONDS},\"minuteSeconds\":{MINUTE_RETENTION_SECONDS},\"minuteMaxPoints\":{minute_points},\"selfSeconds\":{MINUTE_RETENTION_SECONDS},\"selfMaxPoints\":{minute_points}}},\"consolidation\":{{\"raw\":\"memory-backed one-second samples\",\"minute\":{{\"averages\":[\"load.one\",\"load.five\",\"load.fifteen\",\"temperature.celsius\",\"gpu.utilizationPercent\",\"gpu.temperatureCelsius\",\"gpu.memoryUsedBytes\",\"gpu.memoryTotalBytes\",\"gpu.powerWatts\",\"gpu.fanPercent\",\"memory.usedBytes\",\"memory.usedBytesSwap\",\"network.throughput\",\"disk.throughput\",\"self.rssBytes\",\"self.tickMillis\",\"cpu.usagePercent\",\"pressure.io.someAvg10\",\"pressure.io.fullAvg10\",\"power.watts\"]}}}},\"window\":{{\"tier\":{},\"since\":{},\"until\":{},\"limit\":{}}},\"tiers\":{{\"raw\":{},\"minute\":{},\"self\":{}}}}}",
        serde_json::to_string(tier).unwrap_or_else(|_| "\"both\"".to_owned()),
        since,
        until,
        limit_window,
        raw,
        minute,
        self_benchmark,
    ))
}

pub fn history(query: HistoryQuery) -> Result<String, CaduceusError> {
    history_with_query(query)
}
