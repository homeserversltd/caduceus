use super::*;
use super::super::{
    now, stats_unavailable, COLLECTOR, INDICATOR_POKE_MASK,
    MINUTE_HISTORY_DEFAULT_LIMIT, MINUTE_RETENTION_SECONDS,
    MODEL_LANE_PULSE_INTERVAL, STATE, StatsState, UNAVAILABLE,
};
use crate::error::CaduceusError;
use crate::shared::config;
use crate::stats::{hardware, indicators, nas_drives};
#[cfg(leaf_storage_disk_census)]
use crate::stats::disk_census;
use crate::stats::store::open_db;
use crate::stats::updates::{pulse_update_check, update_check_state};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc, Mutex, RwLock},
    thread,
    time::{Duration, Instant},
};

fn sql_value(value: Option<f64>) -> Value {
    value.map_or(Value::Null, |value| json!(value))
}

// Fold at collection time so a retry of the minute writer needs neither a
// second raw queue nor the raw hour to retain an already sampled bucket.
#[derive(Default)]
struct MinuteAggregate {
    sums: [f64; 22],
    counts: [u64; 22],
    rss_max: Option<f64>,
    tick_max: Option<f64>,
    samples: u64,
}

impl MinuteAggregate {
    fn record(&mut self, value: &Value) {
        const PATHS: [&str; 22] = [
            "/load/one", "/load/five", "/load/fifteen", "/temperature/celsius",
            "/gpu/utilizationPercent", "/gpu/temperatureCelsius", "/memory/usedBytes",
            "/memory/usedBytesSwap", "/network/throughput/rxBytesPerSecond",
            "/network/throughput/txBytesPerSecond", "/disk/throughput/readBytesPerSecond",
            "/disk/throughput/writeBytesPerSecond", "/self/rssBytes", "/self/tickMillis",
            "/cpu/usagePercent", "/pressure/io/someAvg10", "/pressure/io/fullAvg10",
            "/power/watts", "/gpu/memoryUsedBytes", "/gpu/memoryTotalBytes",
            "/gpu/powerWatts", "/gpu/fanPercent",
        ];
        self.samples += 1;
        for (index, path) in PATHS.iter().enumerate() {
            if let Some(number) = value.pointer(path).and_then(Value::as_f64).filter(|number| number.is_finite()) {
                self.sums[index] += number;
                self.counts[index] += 1;
                if index == 12 {
                    self.rss_max = Some(self.rss_max.map_or(number, |v| v.max(number)));
                }
                if index == 13 {
                    self.tick_max = Some(self.tick_max.map_or(number, |v| v.max(number)));
                }
            }
        }
    }

    fn encode(&self, bucket: i64, partial: bool) -> String {
        let mean = |i: usize| {
            sql_value((self.counts[i] != 0).then(|| self.sums[i] / self.counts[i] as f64))
        };
        let mut result = json!({
            "schema": "caduceus.appliance.stats.minute.v1",
            "bucket": bucket,
            "samples": self.samples,
            "aggregation": {
                "loadOne": mean(0),
                "loadFive": mean(1),
                "loadFifteen": mean(2),
                "temperatureCelsius": mean(3),
                "gpuUtilizationPercent": mean(4),
                "gpuTemperatureCelsius": mean(5),
                "memoryUsedBytes": mean(6),
                "swapUsedBytes": mean(7),
                "networkRxBytesPerSecond": mean(8),
                "networkTxBytesPerSecond": mean(9),
                "diskReadBytesPerSecond": mean(10),
                "diskWriteBytesPerSecond": mean(11),
                "selfRssBytes": mean(12),
                "selfRssBytesMax": sql_value(self.rss_max),
                "selfTickMillis": mean(13),
                "selfTickMillisMax": sql_value(self.tick_max),
                "cpuUsagePercent": mean(14),
                "ioPressureSomeAvg10": mean(15),
                "ioPressureFullAvg10": mean(16),
                "powerWatts": mean(17),
                "gpuMemoryUsedBytes": mean(18),
                "gpuMemoryTotalBytes": mean(19),
                "gpuPowerWatts": mean(20),
                "gpuFanPercent": mean(21),
            },
        });
        if partial {
            result["partial"] = json!(true);
        }
        result.to_string()
    }
}

const MINUTE_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30 * 60);

fn prune_retention(c: &Connection, timestamp: i64) -> Result<(), String> {
    let before = timestamp
        .saturating_div(60)
        .saturating_sub(MINUTE_RETENTION_SECONDS / 60);
    let mut minute = c
        .prepare_cached("DELETE FROM minute_samples WHERE bucket < ?1")
        .map_err(|error| error.to_string())?;
    minute
        .execute(params![before])
        .map_err(|error| error.to_string())?;
    drop(minute);

    let mut self_benchmark = c
        .prepare_cached("DELETE FROM self_benchmark WHERE bucket < ?1")
        .map_err(|error| error.to_string())?;
    self_benchmark
        .execute(params![before])
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn persist_minute(
    c: &Connection,
    bucket: i64,
    data: &str,
    benchmark: Option<&str>,
) -> Result<(), String> {
    // Called inside the writer's IMMEDIATE transaction. The first persisted
    // slice of a cut minute wins; the next process never overwrites or appends
    // to it. The raw history of the next process still starts from its own tick.
    c.execute(
        "INSERT INTO minute_samples(bucket,data) SELECT ?1,?2
         WHERE NOT EXISTS (SELECT 1 FROM minute_samples WHERE bucket=?1)",
        params![bucket, data],
    )
        .map_err(|error| error.to_string())?;
    if let Some(benchmark) = benchmark {
        c.execute(
            "INSERT INTO self_benchmark(bucket,data) SELECT ?1,?2
             WHERE NOT EXISTS (SELECT 1 FROM self_benchmark WHERE bucket=?1)",
            params![bucket, benchmark],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn histogram_index(duration: Duration) -> usize {
    match duration.as_millis() {
        0..=1 => 0,
        2..=4 => 1,
        5..=9 => 2,
        10..=24 => 3,
        25..=49 => 4,
        50..=99 => 5,
        100..=249 => 6,
        _ => 7,
    }
}

fn percentile(histogram: &[u64; 8]) -> u64 {
    let total: u64 = histogram.iter().copied().sum();
    if total == 0 {
        return 0;
    }
    let target = (total.saturating_mul(95).saturating_add(99)) / 100;
    let mut seen = 0u64;
    for (index, count) in histogram.iter().copied().enumerate() {
        seen = seen.saturating_add(count);
        if seen >= target {
            return match index {
                0 => 1,
                1 => 4,
                2 => 9,
                3 => 24,
                4 => 49,
                5 => 99,
                6 => 249,
                _ => u64::MAX,
            };
        }
    }
    u64::MAX
}

fn scalar_percentiles(histogram: &[u64; 8]) -> Value {
    let p50 = {
        let total: u64 = histogram.iter().copied().sum();
        if total == 0 {
            0
        } else {
            let target = (total.saturating_add(1)) / 2;
            let mut seen: u64 = 0;
            let mut value = 0;
            for (index, count) in histogram.iter().copied().enumerate() {
                seen = seen.saturating_add(count);
                if seen >= target {
                    value = match index {
                        0 => 1,
                        1 => 4,
                        2 => 9,
                        3 => 24,
                        4 => 49,
                        5 => 99,
                        6 => 249,
                        _ => u64::MAX,
                    };
                    break;
                }
            }
            value
        }
    };
    let p95 = percentile(histogram);
    let max = histogram
        .iter()
        .rposition(|count| *count != 0)
        .map(|index| match index {
            0 => 1,
            1 => 4,
            2 => 9,
            3 => 24,
            4 => 49,
            5 => 99,
            6 => 249,
            _ => u64::MAX,
        })
        .unwrap_or(0);
    json!({"p50Millis":p50,"p95Millis":p95,"maxMillis":max})
}

fn route_percentiles(histogram: &[u64; 32]) -> (u64, u64, u64) {
    let total: u64 = histogram.iter().copied().sum();
    if total == 0 {
        return (0, 0, 0);
    }
    let quantile = |fraction: u64| {
        let target = (total.saturating_mul(fraction).saturating_add(99)) / 100;
        let mut seen = 0u64;
        for (index, count) in histogram.iter().copied().enumerate() {
            seen = seen.saturating_add(count);
            if seen >= target {
                return if index == 0 {
                    1
                } else {
                    (1u64 << (index + 1)).saturating_sub(1)
                };
            }
        }
        u64::MAX
    };
    let max = histogram
        .iter()
        .rposition(|count| *count != 0)
        .map(|index| {
            if index == 0 {
                1
            } else {
                (1u64 << (index + 1)).saturating_sub(1)
            }
        })
        .unwrap_or(0);
    (quantile(50), quantile(95), max)
}

fn route_benchmark(doors: &crate::routes::leaf_appliance_stats::DoorSnapshot) -> Value {
    let mut result = serde_json::Map::new();
    for (index, label) in crate::routes::leaf_appliance_stats::ROUTE_LABELS
        .iter()
        .enumerate()
    {
        let (p50, p95, max) = route_percentiles(&doors.latency_log2[index]);
        result.insert(
            (*label).to_owned(),
            json!({
                "requests": doors.requests[index],
                "errors": doors.errors[index],
                "p50Millis": p50,
                "p95Millis": p95,
                "maxMillis": max,
            }),
        );
    }
    Value::Object(result)
}

fn benchmark(
    bucket: i64,
    tick_histogram: &[u64; 8],
    persist_histogram: &[u64; 8],
    rss_start: u64,
    rss_end: u64,
    rss_max: u64,
    skipped_ticks: u64,
    anon_mappings_over_64_mib: u64,
    doors: &crate::routes::leaf_appliance_stats::DoorSnapshot,
    c: &Connection,
    raw_rows: usize,
) -> Result<String, String> {
    let (db_bytes, wal_bytes) = db_file_bytes();
    let minute_rows = c
        .query_row("SELECT COUNT(*) FROM minute_samples", [], |row| {
            row.get::<_, u64>(0)
        })
        .map_err(|error| error.to_string())?;
    let value = json!({
        "schema": "caduceus.self.benchmark.v1",
        "bucket": bucket,
        "tick": scalar_percentiles(tick_histogram),
        "skippedTicks": skipped_ticks,
        "persist": scalar_percentiles(persist_histogram),
        "rss": {
            "startBytes": rss_start,
            "endBytes": rss_end,
            "deltaBytes": rss_end.saturating_sub(rss_start),
            "maxBytes": rss_max,
        },
        "db": {
            "bytes": db_bytes,
            "walBytes": wal_bytes,
            // Keep the established key; it now counts live in-memory points.
            "rawRows": raw_rows,
            "minuteRows": minute_rows,
        },
        "arena": {
            "anonMappingsOver64MiB": anon_mappings_over_64_mib,
        },
        "doors": route_benchmark(doors),
        "mallocTrim": true,
    });
    Ok(value.to_string())
}

fn collector_error(state: &Arc<RwLock<StatsState>>, error: String) {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .error = Some(format!("{UNAVAILABLE}: {error}"));
}

fn clear_collector_error(state: &Arc<RwLock<StatsState>>) {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .error = None;
}

struct FlushResult {
    committed: bool,
    error: Option<String>,
}

fn flush_rollover(
    database: &'static Mutex<Connection>,
    minutes: &BTreeMap<i64, MinuteAggregate>,
    first_bucket: i64,
    through_bucket: i64,
    cut_buckets: [Option<i64>; 2],
    tick_histogram: &[u64; 8],
    persist_histogram: &[u64; 8],
    rss_start: u64,
    rss_end: u64,
    rss_max: u64,
    skipped_ticks: u64,
    anon_mappings_over_64_mib: u64,
    doors: &crate::routes::leaf_appliance_stats::DoorSnapshot,
    last_maintenance: &mut Instant,
) -> FlushResult {
    let first_retained_bucket = first_bucket.max(
        through_bucket.saturating_sub(MINUTE_RETENTION_SECONDS / 60),
    );
    let raw_rows = (first_retained_bucket == first_bucket
        && doors.requests.iter().any(|&requests| requests != 0))
        .then(raw_rows_in_memory);
    let mut connection = match database.lock() {
        Ok(connection) => connection,
        Err(_) => {
            return FlushResult {
                committed: false,
                error: Some("stats database lock poisoned".to_owned()),
            }
        }
    };
    let transaction = match connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    {
        Ok(transaction) => transaction,
        Err(error) => {
            return FlushResult {
                committed: false,
                error: Some(error.to_string()),
            }
        }
    };
    let maintain = first_retained_bucket < through_bucket
        && last_maintenance.elapsed() >= MINUTE_MAINTENANCE_INTERVAL;
    let write_result = (|| -> Result<(), String> {
        let empty_minute = MinuteAggregate::default();
        for bucket in first_retained_bucket..through_bucket {
            let minute = minutes
                .get(&bucket)
                .unwrap_or(&empty_minute)
                .encode(bucket, cut_buckets.contains(&Some(bucket)));
            let benchmark = raw_rows
                .filter(|_| bucket == first_bucket)
                .map(|raw_rows| {
                    benchmark(
                        bucket,
                        tick_histogram,
                        persist_histogram,
                        rss_start,
                        rss_end,
                        rss_max,
                        skipped_ticks,
                        anon_mappings_over_64_mib,
                        doors,
                        &transaction,
                        raw_rows,
                    )
                })
                .transpose()?;
            persist_minute(&transaction, bucket, &minute, benchmark.as_deref())?;
        }
        if maintain {
            prune_retention(&transaction, now())?;
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        drop(transaction);
        return FlushResult {
            committed: false,
            error: Some(error),
        };
    }
    if let Err(error) = transaction.commit() {
        return FlushResult {
            committed: false,
            error: Some(error.to_string()),
        };
    }
    let checkpoint_error = if maintain {
        let error = connection
            .execute_batch("PRAGMA incremental_vacuum(16); PRAGMA wal_checkpoint(PASSIVE);")
            .err()
            .map(|error| error.to_string());
        *last_maintenance = Instant::now();
        error
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
    FlushResult {
        committed: true,
        error: checkpoint_error,
    }
}

fn collect_loop(
    state: Arc<RwLock<StatsState>>,
    database: &'static Mutex<Connection>,
    stopping: Arc<AtomicBool>,
) -> Result<(), String> {
    let mut last_maintenance = Instant::now();
    let mut next = last_maintenance + Duration::from_secs(1);
    let mut previous: Option<Value> = None;
    let mut previous_self_ticks: Option<u64> = None;
    let mut previous_cpu: Option<CpuCounters> = None;
    let mut previous_persist_millis: Option<u64> = None;
    let started_at = now();
    let mut bucket = started_at / 60;
    // Coverage is about the collector's lifetime, not distinct tick times.
    let start_cut = (started_at % 60 != 0).then_some(bucket);
    let mut minutes = BTreeMap::<i64, MinuteAggregate>::new();
    let mut tick_histogram = [0u64; 8];
    let mut persist_histogram = [0u64; 8];
    let mut bucket_rss_start = 0u64;
    let mut bucket_rss_end = 0u64;
    let mut bucket_rss_max = 0u64;
    let mut minute_doors = crate::routes::leaf_appliance_stats::DoorSnapshot::default();
    let mut hardware_cache = hardware::HardwareCache::default();
    let mut process_cache = ProcessCache::default();
    let mut tcp_cache = TcpCache::default();
    let mut fan_cache = FanCache::default();
    let mut interface_cache = InterfaceCache::default();
    let mut mount_cache = MountCache::default();
    let mut self_cache = SelfMetricsCache::default();
    let mut indicators = indicators::Collector::start();
    let mut model_scan: Option<thread::JoinHandle<Vec<Value>>> = None;
    let mut skipped_ticks = 0u64;
    let mut collector_healthy = true;
    loop {
        if stopping.load(Ordering::Acquire) {
            if let Some(scan) = model_scan.take() {
                let _ = scan.join();
            }
            let stop_cut = Some(now() / 60);
            // Flush minute folds even when an indicator worker failed to stop cleanly.
            let indicators_stopped = indicators.stop();
            // No current samples means there is no partial minute to emit;
            // avoiding an empty shutdown row also prevents duplicate rows when
            // a process is repeatedly stopped before its first sample.
            let through_bucket = minutes
                .last_key_value()
                .filter(|(latest, _)| **latest >= bucket)
                .map_or(bucket, |(&latest, _)| latest.saturating_add(1));
            let flush = flush_rollover(
                database,
                &minutes,
                bucket,
                through_bucket,
                [start_cut, stop_cut],
                &tick_histogram,
                &persist_histogram,
                bucket_rss_start,
                bucket_rss_end,
                bucket_rss_max,
                skipped_ticks,
                self_cache.anon_mappings_over_64_mib,
                &minute_doors,
                &mut last_maintenance,
            );
            if let Some(error) = flush.error {
                collector_error(&state, error.clone());
                return Err(error);
            }
            if !flush.committed {
                return Err("stats shutdown flush did not commit".to_owned());
            }
            if let Err(error) = indicators_stopped {
                collector_error(&state, error.clone());
                return Err(error);
            }
            clear_collector_error(&state);
            return Ok(());
        }
        let behind = Instant::now().saturating_duration_since(next);
        if behind > Duration::from_secs(1) {
            // Stalled (suspend, slow tick, scheduler): resnap instead of bursting catch-up samples.
            skipped_ticks = skipped_ticks.saturating_add(behind.as_secs());
            next = Instant::now();
        }
        let delay = next.saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            thread::park_timeout(delay);
        }
        if stopping.load(Ordering::Acquire) {
            continue;
        }
        let indicator_pokes = INDICATOR_POKE_MASK.swap(0, Ordering::AcqRel) as u32;
        pulse_update_check();
        crate::shared::local_ai_library::warm_once();
        crate::shared::hermes_assistant::warm_once();
        crate::shared::harmonia_posture::warm_once();
        if indicator_pokes != 0 {
            indicators.wake(indicator_pokes);
        }
        next += Duration::from_secs(1);
        let instant = Instant::now();
        let elapsed = process_cache
            .sampled_at
            .map(|at| instant.saturating_duration_since(at));
        if model_scan.as_ref().is_some_and(|scan| scan.is_finished()) {
            let result = model_scan.take().unwrap().join();
            if let Ok(mut guard) = state.write() {
                if let Ok(lanes) = result {
                    guard.model_lanes = lanes;
                }
                guard.last_model_lane_pulse_unix.store(now().max(0) as u64, Ordering::Release);
            }
        }
        // Keep the last complete scan visible while a single worker probes.
        // Requests arriving during that scan coalesce into one pending pulse.
        if model_scan.is_none() && state.read().is_ok_and(|guard| {
            guard.model_lane_pulse_requested.swap(false, Ordering::AcqRel)
                || old_elapsed(guard.last_model_lane_pulse_unix.load(Ordering::Acquire))
        }) {
            let stopping = Arc::clone(&stopping);
            match thread::Builder::new().name("caduceus-model-lanes".into())
                .spawn(move || scan_model_lanes(&stopping))
            {
                Ok(scan) => model_scan = Some(scan),
                Err(error) => {
                    eprintln!("stats model scan outcome=failed signal={error}");
                    if let Ok(guard) = state.read() {
                        guard.last_model_lane_pulse_unix.store(now().max(0) as u64, Ordering::Release);
                    }
                }
            }
        }

        let current_bucket = now() / 60;
        if current_bucket > bucket {
            let flush = flush_rollover(
                database,
                &minutes,
                bucket,
                current_bucket,
                [start_cut, None],
                &tick_histogram,
                &persist_histogram,
                bucket_rss_start,
                bucket_rss_end,
                bucket_rss_max,
                skipped_ticks,
                self_cache.anon_mappings_over_64_mib,
                &minute_doors,
                &mut last_maintenance,
            );
            if flush.committed {
                bucket = current_bucket;
                // A tick that straddled the boundary belongs to its own bucket.
                minutes.retain(|&sample_bucket, _| sample_bucket >= bucket);
                tick_histogram = [0u64; 8];
                persist_histogram = [0u64; 8];
                bucket_rss_start = 0;
                bucket_rss_max = 0;
                minute_doors = crate::routes::leaf_appliance_stats::DoorSnapshot::default();
                skipped_ticks = 0;
            }
            match flush.error {
                Some(error) => {
                    collector_healthy = false;
                    collector_error(&state, error);
                }
                None if flush.committed => {
                    collector_healthy = true;
                    clear_collector_error(&state);
                }
                None => {
                    collector_healthy = false;
                    collector_error(&state, "stats rollover did not commit".to_owned());
                }
            }
        }
        let door_snapshot = crate::routes::leaf_appliance_stats::snapshot_and_reset();
        minute_doors.add_assign(&door_snapshot);
        let doors = door_snapshot.as_value();
        let sample_started = Instant::now();
        let hardware = config::hardware_for_profile();
        let (mut value, self_ticks, self_rss, cpu_counters) = snapshot_with_state(
            previous.as_ref(),
            hardware.as_ref(),
            &mut hardware_cache,
            &mut process_cache,
            &mut tcp_cache,
            &mut fan_cache,
            &mut interface_cache,
            &mut mount_cache,
            &mut self_cache,
            doors,
            0,
            previous_persist_millis.unwrap_or(0),
            previous_self_ticks,
            elapsed,
            previous_cpu,
        );
        let interface_snapshot = value
            .pointer("/network/interfaces")
            .cloned()
            .unwrap_or(Value::Null);
        let (indicator_blocks, admin_value) = indicators.sample(&interface_snapshot);
        if let Some(blocks) = indicator_blocks.as_object() {
            for (name, block) in blocks {
                value[name] = block.clone();
            }
        }
        let admin_data: Arc<str> = Arc::from(admin_value.to_string());
        let sample_millis = sample_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        value["self"]["tickMillis"] = json!(sample_millis);
        let tick_bin = histogram_index(Duration::from_millis(sample_millis));
        tick_histogram[tick_bin] = tick_histogram[tick_bin].saturating_add(1);
        previous_self_ticks = self_ticks;
        previous_cpu = cpu_counters;
        if bucket_rss_start == 0 {
            bucket_rss_start = self_rss;
        }
        bucket_rss_end = self_rss;
        bucket_rss_max = bucket_rss_max.max(self_rss);

        let ts = value["ts"].as_i64().unwrap_or_else(now);
        let power = project_power(&mut value, hardware.as_ref(), ts, sample_started);
        let data: Arc<str> = Arc::from(value.to_string());
        let persist_started = Instant::now();
        let sample_bucket = ts / 60;
        if sample_bucket >= bucket {
            minutes.entry(sample_bucket).or_default().record(&value);
            // During a prolonged write failure, retain no more than the
            // week of minute folds the writer could still persist.
            while minutes.len() > MINUTE_HISTORY_DEFAULT_LIMIT + 1 {
                minutes.pop_first();
            }
        }
        let raw_result = record_raw(ts, &data, sample_started, power);
        let persist_millis = persist_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let persist_bin = histogram_index(Duration::from_millis(persist_millis));
        persist_histogram[persist_bin] = persist_histogram[persist_bin].saturating_add(1);
        previous_persist_millis = Some(persist_millis);
        if let Err(error) = raw_result {
            collector_error(&state, format!("raw history: {error}"));
        } else if collector_healthy {
            clear_collector_error(&state);
        }
        {
            let mut guard = state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.latest = Some(Arc::clone(&data));
            guard.latest_admin = Some(Arc::clone(&admin_data));
            guard.latest_ts = ts;
        }
        previous = Some(value);
    }
}

fn old_elapsed(last: u64) -> bool {
    now().max(0) as u64 >= last.saturating_add(MODEL_LANE_PULSE_INTERVAL)
}

pub fn start() {
    if STATE.get().is_some() {
        return;
    }
    if let Err(error) = update_check_state() {
        eprintln!("harmonia check hydration outcome=failed signal={error}");
    }
    let state = Arc::new(RwLock::new(StatsState {
        latest: None,
        latest_admin: None,
        latest_ts: 0,
        model_lanes: Vec::new(),
        last_model_lane_pulse_unix: AtomicU64::new(0),
        model_lane_pulse_requested: AtomicBool::new(false),
        error: None,
    }));
    if STATE.set(Arc::clone(&state)).is_err() {
        return;
    }
    let collector = COLLECTOR.get_or_init(|| Mutex::new(None));
    match open_db() {
        Ok(database) => {
            let stopping = Arc::new(AtomicBool::new(false));
            match thread::Builder::new()
                .name("caduceus-stats".to_owned())
                .spawn({
                    let state = Arc::clone(&state);
                    let stopping = Arc::clone(&stopping);
                    move || collect_loop(state, database, stopping)
                })
            {
                Ok(handle) => {
                    *collector
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some((stopping, handle));
                }
                Err(error) => collector_error(&state, error.to_string()),
            }
        }
        Err(error) => collector_error(&state, error.into()),
    }
    #[cfg(leaf_storage_disk_census)]
    disk_census::start();
    nas_drives::start();
}

pub fn stop() -> Result<(), CaduceusError> {
    let Some(collector) = COLLECTOR.get() else {
        return Ok(());
    };
    let handle = {
        let mut collector = collector
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        collector.take().map(|(stopping, handle)| {
            stopping.store(true, Ordering::Release);
            handle.thread().unpark();
            handle
        })
    };
    match handle {
        Some(handle) => handle
            .join()
            .map_err(|_| CaduceusError::internal("stats collector thread panicked"))?
            .map_err(stats_unavailable),
        None => Ok(()),
    }
}
