use super::{db_path, now, MODEL_LANE_TIMEOUT, RAW_HISTORY_DEFAULT_LIMIT, RAW_RETENTION_SECONDS};
use super::hardware;
use flate2::{write::DeflateEncoder, Compression};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct RawHistory {
    by_time: BTreeMap<i64, RawSample>,
    by_collection: BTreeSet<(Instant, i64)>,
}

static RAW_HISTORY: Mutex<RawHistory> = Mutex::new(RawHistory {
    by_time: BTreeMap::new(),
    by_collection: BTreeSet::new(),
});

fn number(s: &str) -> Option<f64> {
    s.parse().ok()
}
fn read_text(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

#[derive(Clone, Copy)]
struct PowerWatts {
    cpu_power_watts: Option<f64>,
    gpu_power_watts: Option<f64>,
}

impl PowerWatts {
    fn total(self) -> Option<f64> {
        [self.cpu_power_watts, self.gpu_power_watts]
            .into_iter()
            .flatten()
            .reduce(|cpu, gpu| cpu + gpu)
    }

    fn calibrated(self, cpu_factor: f64, gpu_factor: f64) -> Self {
        Self {
            cpu_power_watts: self.cpu_power_watts.map(|watts| watts * cpu_factor),
            gpu_power_watts: self.gpu_power_watts.map(|watts| watts * gpu_factor),
        }
    }
}

#[derive(Clone)]
struct RawSample {
    collected_at: Instant,
    power: PowerWatts,
    json_len: usize,
    deflated: Arc<[u8]>,
}

impl RawSample {
    fn is_recent(&self, at: Instant) -> bool {
        at.saturating_duration_since(self.collected_at).as_secs() < RAW_RETENTION_SECONDS as u64
    }
}

fn record_raw(ts: i64, data: &str, collected_at: Instant, power: PowerWatts) -> std::io::Result<()> {
    // Compress each point outside the lock. A limited read can decode just the
    // points it returns, and the compact allocation retains no encoder slack.
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data.as_bytes())?;
    let sample = RawSample {
        collected_at,
        power,
        json_len: data.len(),
        deflated: Arc::from(encoder.finish()?),
    };
    let at = Instant::now();
    let cutoff = now().saturating_sub(RAW_RETENTION_SECONDS);
    let mut history = RAW_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    // Wall time and monotonic collection time can diverge on a clock step.
    // Evict from either ordered front without walking the live hour.
    while history.by_time.first_key_value().is_some_and(|(&ts, _)| ts < cutoff) {
        let (ts, sample) = history.by_time.pop_first().unwrap();
        history.by_collection.remove(&(sample.collected_at, ts));
    }
    while history.by_collection.first().is_some_and(|&(collected_at, _)| {
        at.saturating_duration_since(collected_at).as_secs() >= RAW_RETENTION_SECONDS as u64
    }) {
        let (_, ts) = history.by_collection.pop_first().unwrap();
        history.by_time.remove(&ts);
    }
    if ts >= cutoff && sample.is_recent(at) {
        // The newest reading wins when two ticks share a wall-clock second.
        if let Some(old) = history.by_time.insert(ts, sample) {
            history.by_collection.remove(&(old.collected_at, ts));
        }
        history.by_collection.insert((collected_at, ts));
        if history.by_time.len() > RAW_HISTORY_DEFAULT_LIMIT {
            let (_, ts) = history.by_collection.pop_first().unwrap();
            history.by_time.remove(&ts);
        }
    }
    Ok(())
}

fn power_averages(
    ts: i64,
    at: Instant,
    current: PowerWatts,
    cpu_factor: f64,
    gpu_factor: f64,
) -> [(Option<f64>, Option<f64>); 3] {
    let history = RAW_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    [5_i64, 30, 60].map(|window| {
        let mut raw = 0.0;
        let mut calibrated = 0.0;
        let mut count = 0_u64;
        // Equal timestamps are replaced by the current sample, including null.
        let samples = history.by_time.range(ts.saturating_sub(window)..ts)
            .filter_map(|(_, sample)| sample.is_recent(at).then_some(sample.power))
            .chain(std::iter::once(current));
        for sample in samples {
            let scaled = sample.calibrated(cpu_factor, gpu_factor);
            if let (Some(watts), Some(scaled)) = (sample.total(), scaled.total()) {
                raw += watts;
                calibrated += scaled;
                count += 1;
            }
        }
        let mean = |sum| (count != 0).then(|| sum / count as f64);
        (mean(raw), mean(calibrated))
    })
}

fn project_power(value: &mut Value, hardware: Option<&Value>, ts: i64, at: Instant) -> PowerWatts {
    let (calibration, _) = crate::shared::primitives::power_calibration_snapshot();
    let gpu_calibration = crate::shared::primitives::gpu_power_calibration_snapshot(hardware);
    let cpu_power_watts = value.pointer("/power/watts").and_then(Value::as_f64)
        .filter(|watts| watts.is_finite() && *watts >= 0.0);
    let mut gpu_devices = Vec::new();
    let mut gpu_sources = Vec::new();
    let mut gpu_power_watts: Option<f64> = None;
    for row in value.pointer("/gpu/devices").and_then(Value::as_array).into_iter().flatten() {
        let (Some(id), Some(source)) = (row["id"].as_str(), row["powerSource"].as_str()) else {
            continue;
        };
        let watts = row["powerWatts"].as_f64();
        if let Some(watts) = watts {
            gpu_power_watts = Some(gpu_power_watts.map_or(watts, |sum| sum + watts));
            if let Some(path) = row["powerSourcePath"].as_str() {
                gpu_sources.push(json!({"name": format!("gpu.{id}"), "path": path}));
            }
        }
        gpu_devices.push(json!({
            "id": id,
            "source": source,
            "watts": watts,
            "calibratedWatts": watts.map(|watts| watts * gpu_calibration.factor)
        }));
    }
    let raw = PowerWatts { cpu_power_watts, gpu_power_watts };
    let calibrated = raw.calibrated(calibration.factor, gpu_calibration.factor);
    let [(raw5, calibrated5), (raw30, calibrated30), (raw60, calibrated60)] =
        power_averages(ts, at, raw, calibration.factor, gpu_calibration.factor);
    let power = &mut value["power"];
    if let Some(sources) = power["sources"].as_array_mut() {
        sources.extend(gpu_sources);
    }
    power["watts"] = json!(raw.total());
    power["cpuWatts"] = json!(raw.cpu_power_watts);
    power["gpuWatts"] = json!(raw.gpu_power_watts);
    power["calibratedWatts"] = json!(calibrated.total());
    power["calibratedCpuWatts"] = json!(calibrated.cpu_power_watts);
    power["calibratedGpuWatts"] = json!(calibrated.gpu_power_watts);
    power["calibration"] = json!(calibration);
    power["gpuCalibration"] = json!(gpu_calibration);
    power["gpuDevices"] = json!(gpu_devices);
    power["averages"] = json!({"5s": raw5, "30s": raw30, "60s": raw60});
    power["calibratedAverages"] = json!({"5s": calibrated5, "30s": calibrated30, "60s": calibrated60});
    raw
}

fn raw_rows_in_memory() -> usize {
    let at = Instant::now();
    let cutoff = now().saturating_sub(RAW_RETENTION_SECONDS);
    RAW_HISTORY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .by_time
        .range(cutoff..)
        .filter(|(_, sample)| sample.is_recent(at))
        .count()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuCounters {
    total: u64,
    idle: u64,
    iowait: u64,
}

fn parse_cpu_counters(stat: &str) -> Option<CpuCounters> {
    let line = stat.lines().find(|line| line.starts_with("cpu "))?;
    let fields = line.split_whitespace().skip(1).collect::<Vec<_>>();
    if fields.len() < 8 {
        return None;
    }
    let counters = fields
        .iter()
        .map(|field| field.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    // Linux reports guest and guest_nice inside user and nice already; sum
    // user..steal only to avoid counting either guest counter twice.
    let total = counters[..8]
        .iter()
        .try_fold(0u64, |sum, counter| sum.checked_add(*counter))?;
    Some(CpuCounters {
        total,
        idle: counters[3],
        iowait: counters[4],
    })
}

fn cpu_usage_percent(previous: Option<CpuCounters>, current: Option<CpuCounters>) -> Value {
    let (Some(previous), Some(current)) = (previous, current) else {
        return Value::Null;
    };
    let (Some(total), Some(idle), Some(iowait)) = (
        current.total.checked_sub(previous.total),
        current.idle.checked_sub(previous.idle),
        current.iowait.checked_sub(previous.iowait),
    ) else {
        // A reset or stale counter snapshot is not a meaningful interval.
        return Value::Null;
    };
    if total == 0 {
        return Value::Null;
    }
    // Linux iowait is included in idle. Treating it as idle (not busy) makes
    // the reported value CPU execution pressure, rather than blocked time.
    let idle_delta = idle.saturating_add(iowait);
    let busy = total.saturating_sub(idle_delta.min(total));
    json!((busy as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

fn parse_io_pressure(contents: &str) -> Option<(f64, f64)> {
    let mut some = None;
    let mut full = None;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields.next()?;
        let mut avg10 = None;
        for field in fields {
            if let Some(value) = field.strip_prefix("avg10=") {
                avg10 = value
                    .parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite() && (0.0..=100.0).contains(value));
                break;
            }
        }
        match (kind, avg10) {
            ("some", Some(value)) => some = Some(value),
            ("full", Some(value)) => full = Some(value),
            _ => return None,
        }
    }
    Some((some?, full?))
}

fn io_pressure() -> Value {
    let Some(contents) = read_text("/proc/pressure/io") else {
        return json!({"someAvg10":Value::Null,"fullAvg10":Value::Null});
    };
    match parse_io_pressure(&contents) {
        Some((some, full)) => json!({"someAvg10":some,"fullAvg10":full}),
        None => json!({"someAvg10":Value::Null,"fullAvg10":Value::Null}),
    }
}
fn meminfo() -> Value {
    let mut m = serde_json::Map::new();
    if let Some(t) = read_text("/proc/meminfo") {
        for line in t.lines() {
            let mut p = line.split_whitespace();
            if let (Some(k), Some(v)) = (p.next(), p.next()) {
                if ["MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"].contains(&k) {
                    if let Ok(v) = v.parse::<u64>() {
                        m.insert(k.trim_end_matches(':').to_string(), json!(v * 1024));
                    }
                }
            }
        }
    }
    if let (Some(total), Some(avail)) = (
        m.get("MemTotal").and_then(Value::as_u64),
        m.get("MemAvailable").and_then(Value::as_u64),
    ) {
        m.insert("usedBytes".into(), json!(total.saturating_sub(avail)));
    }
    if let (Some(total), Some(free)) = (
        m.get("SwapTotal").and_then(Value::as_u64),
        m.get("SwapFree").and_then(Value::as_u64),
    ) {
        m.insert("usedBytesSwap".into(), json!(total.saturating_sub(free)));
    }
    Value::Object(m)
}
fn load() -> Value {
    read_text("/proc/loadavg")
        .and_then(|s| {
            s.split_whitespace()
                .take(3)
                .map(number)
                .collect::<Option<Vec<_>>>()
        })
        .map(|v| json!({"one":v[0],"five":v[1],"fifteen":v[2]}))
        .unwrap_or(Value::Null)
}
#[derive(Clone)]
pub(super) struct SensorMetadata {
    pub(super) source: String,
    pub(super) name: Option<String>,
    pub(super) sensor_label: Option<String>,
    pub(super) channel: String,
    pub(super) label: &'static str,
}

impl SensorMetadata {
    fn fields(&self) -> serde_json::Map<String, Value> {
        let mut fields = serde_json::Map::new();
        fields.insert("source".into(), json!(self.source));
        if let Some(name) = &self.name {
            fields.insert("name".into(), json!(name));
        }
        fields.insert(
            "sensor".into(),
            json!(self.sensor_label.as_deref().unwrap_or(&self.channel)),
        );
        fields.insert("channel".into(), json!(self.channel));
        fields.insert("label".into(), json!(self.label));
        fields
    }
}

pub(super) fn input_identity(path: &PathBuf) -> String {
    // Canonicalization collapses aliases of the exact same sysfs input file;
    // it does not infer that separate thermal/hwmon attributes are duplicates.
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.clone())
        .to_string_lossy()
        .into_owned()
}

#[derive(Clone)]
pub(super) struct TemperatureSource {
    pub(super) path: PathBuf,
    pub(super) validity_base: Option<PathBuf>,
    pub(super) metadata: SensorMetadata,
    pub(super) milli_celsius: bool,
}

#[derive(Clone)]
pub(super) struct TemperatureReading {
    pub(super) metadata: SensorMetadata,
    pub(super) celsius: f64,
    pub(super) sampled_at: i64,
}

#[derive(Clone)]
pub(super) struct UnavailableReading {
    pub(super) metadata: SensorMetadata,
    pub(super) reason: &'static str,
    pub(super) sampled_at: i64,
}

pub(super) fn indexed_input(name: &str, prefix: &str) -> Option<String> {
    let channel = name.strip_suffix("_input")?;
    let number = channel.strip_prefix(prefix)?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| channel.to_owned())
}

pub(super) fn clean_optional_text(path: &PathBuf) -> Option<String> {
    read_text(&path.to_string_lossy())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(super) fn temperature_unit_is_milli_celsius(name: Option<&str>, channel: &str) -> bool {
    let driver = name.unwrap_or_default().trim().to_ascii_lowercase();
    if driver == "vt1211" {
        // The v6.12 driver scales temp2; temp1 needs board gain/offset and
        // temp3-temp7 expose pin voltage/thermistor values, not Celsius.
        channel == "temp2"
    } else if driver == "sis5595" {
        // Its one exported temp1_input is converted to milli-Celsius in the
        // driver; voltage channels are inN_input, not tempN_input.
        channel == "temp1"
    } else {
        true
    }
}

fn optional_sensor_flag(base: &PathBuf, suffix: &str) -> Result<Option<i64>, &'static str> {
    let base_name = base
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let path = base.with_file_name(format!(
        "{}_{}",
        base_name, suffix
    ));
    match fs::read_to_string(&path) {
        Ok(value) => value
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|value| matches!(value, 0 | 1))
            .map(Some)
            .ok_or("malformed"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(&path) {
                Err(metadata_error)
                    if metadata_error.kind() == std::io::ErrorKind::NotFound =>
                {
                    Ok(None)
                }
                _ => Err("unreadable"),
            }
        }
        Err(_) => Err("unreadable"),
    }
}

fn sensor_status(
    validity_base: Option<&PathBuf>,
) -> Result<(), &'static str> {
    let Some(base) = validity_base else {
        return Ok(());
    };
    let enable = optional_sensor_flag(base, "enable")?;
    let fault = optional_sensor_flag(base, "fault")?;
    if enable == Some(0) {
        return Err("disabled");
    }
    if fault == Some(1) {
        return Err("faulted");
    }
    Ok(())
}

pub(super) fn read_numeric(path: &PathBuf) -> Result<f64, &'static str> {
    let text = fs::read_to_string(path).map_err(|_| "unreadable")?;
    let value = text.trim().parse::<f64>().map_err(|_| "malformed")?;
    if !value.is_finite() {
        return Err("non-finite");
    }
    Ok(value)
}

pub(super) fn read_temperature_sources(
    sources: &[TemperatureSource],
    storage: bool,
) -> (Vec<TemperatureReading>, Vec<UnavailableReading>) {
    let mut accepted = Vec::new();
    let mut unavailable = Vec::new();
    for source in sources
        .iter()
        .filter(|source| (source.metadata.label == "storage") == storage)
    {
        let result = (|| {
            sensor_status(source.validity_base.as_ref())?;
            if !source.milli_celsius {
                return Err("unknown-unit");
            }
            let celsius = read_numeric(&source.path)? / 1000.0;
            if !celsius.is_finite() {
                return Err("non-finite");
            }
            if !(-100.0..=250.0).contains(&celsius) {
                return Err("implausible");
            }
            Ok(celsius)
        })();
        let sampled_at = now();
        match result {
            Ok(celsius) => accepted.push(TemperatureReading {
                metadata: source.metadata.clone(),
                celsius,
                sampled_at,
            }),
            Err(reason) => unavailable.push(UnavailableReading {
                metadata: source.metadata.clone(),
                reason,
                sampled_at,
            }),
        }
    }
    (accepted, unavailable)
}

pub(super) fn temperature_reading_value(reading: &TemperatureReading) -> Value {
    let mut fields = reading.metadata.fields();
    fields.insert("celsius".into(), json!(reading.celsius));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

pub(super) fn unavailable_reading_value(reading: &UnavailableReading) -> Value {
    let mut fields = reading.metadata.fields();
    fields.insert("reason".into(), json!(reading.reason));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

#[derive(Clone)]
struct FanSource {
    path: PathBuf,
    validity_base: Option<PathBuf>,
    metadata: SensorMetadata,
}

#[derive(Clone)]
struct FanReading {
    metadata: SensorMetadata,
    value: f64,
    sampled_at: i64,
}

fn fan_reading_value(reading: &FanReading) -> Value {
    let mut fields = reading.metadata.fields();
    if let Some(name) = &reading.metadata.name {
        fields.insert("label".into(), json!(name));
    } else {
        fields.remove("label");
    }
    fields.insert("rpm".into(), json!(reading.value));
    fields.insert("sampledAt".into(), json!(reading.sampled_at));
    Value::Object(fields)
}

#[derive(Default)]
struct FanCache {
    discovered_at: Option<Instant>,
    paths: Vec<FanSource>,
}

fn discover_fan_sources() -> Vec<FanSource> {
    let mut by_input = BTreeMap::<String, FanSource>::new();
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let driver = clean_optional_text(&entry.path().join("name"));
            // GPU fan observations are device-scoped by the Rev collector.
            if driver.as_deref().map_or(false, |name| name == "amdgpu" || name.starts_with("nvidia")) {
                continue;
            }
            if let Ok(files) = fs::read_dir(entry.path()) {
                for file in files.flatten() {
                    let filename = file.file_name().to_string_lossy().to_string();
                    let Some(channel) = indexed_input(&filename, "fan") else {
                        continue;
                    };
                    let path = file.path();
                    let metadata = SensorMetadata {
                        source: input_identity(&path),
                        name: driver.clone(),
                        sensor_label: clean_optional_text(
                            &path.with_file_name(format!("{channel}_label")),
                        ),
                        channel: channel.clone(),
                        label: "fan",
                    };
                    let source = FanSource {
                        path,
                        validity_base: Some(file.path().with_file_name(channel)),
                        metadata,
                    };
                    by_input
                        .entry(source.metadata.source.clone())
                        .or_insert(source);
                }
            }
        }
    }
    by_input.into_values().collect()
}

fn read_fan_source(source: &FanSource) -> Result<f64, &'static str> {
    sensor_status(source.validity_base.as_ref())?;
    let rpm = read_numeric(&source.path)?;
    if rpm < 0.0 {
        return Err("implausible");
    }
    Ok(rpm)
}

fn fans(cache: &mut FanCache) -> (Vec<Value>, Vec<Value>) {
    if cache
        .discovered_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
    {
        cache.paths = discover_fan_sources();
        cache.discovered_at = Some(Instant::now());
    }
    let mut accepted = Vec::new();
    let mut unavailable = Vec::new();
    for source in &cache.paths {
        let result = read_fan_source(source);
        let sampled_at = now();
        match result {
            Ok(value) => accepted.push(fan_reading_value(&FanReading {
                metadata: source.metadata.clone(),
                value,
                sampled_at,
            })),
            Err(reason) => unavailable.push(unavailable_reading_value(&UnavailableReading {
                metadata: source.metadata.clone(),
                reason,
                sampled_at,
            })),
        }
    }
    (accepted, unavailable)
}
#[derive(Default)]
struct InterfaceCache {
    discovered_at: Option<Instant>,
    paths: Vec<(String, PathBuf)>,
}

fn excluded_interface(name: &str) -> bool {
    name == "lo"
        || name == "docker0"
        || name.starts_with("br-")
        || name.starts_with("virbr")
        || name.starts_with("vnet")
        || name.starts_with("zt")
}

fn network(cache: &mut InterfaceCache) -> Value {
    if cache
        .discovered_at
        .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
    {
        cache.paths = fs::read_dir("/sys/class/net")
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                (!excluded_interface(&name)).then(|| {
                    (name, entry.path().join("operstate"))
                })
            })
            .collect();
        cache.paths.sort_by(|a, b| a.0.cmp(&b.0));
        cache.discovered_at = Some(Instant::now());
    }
    let mut list = Vec::new();
    let counters = read_text("/proc/net/dev").unwrap_or_default();
    let counters = counters
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let fields = rest.split_whitespace().collect::<Vec<_>>();
            (fields.len() >= 9).then(|| {
                (
                    name.trim().to_owned(),
                    (
                        fields[0].parse::<u64>().unwrap_or(0),
                        fields[8].parse::<u64>().unwrap_or(0),
                    ),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    for (name, operstate) in &cache.paths {
        if let Some((rx, tx)) = counters.get(name) {
            let state = fs::read_to_string(operstate).ok().map(|value| value.trim().to_owned());
            let interface_dir = operstate.parent();
            let flags = interface_dir
                .and_then(|directory| fs::read_to_string(directory.join("flags")).ok())
                .and_then(|value| {
                    u32::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
                });
            let is_up = flags.map(|flags| flags & 0x1 != 0);
            let lower_up = interface_dir
                .and_then(|directory| fs::read_to_string(directory.join("carrier")).ok())
                .and_then(|value| match value.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });
            list.push(json!({"name":name,"rxBytes":rx,"txBytes":tx,"operstate":state,"isUp":is_up,"lowerUp":lower_up}));
        }
    }
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!(list)
}
fn tcp() -> Value {
    let mut counts = serde_json::Map::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Some(t) = read_text(file) {
            for line in t.lines().skip(1) {
                if let Some(state) = line.split_whitespace().nth(3) {
                    let k = match state {
                        "01" => "established",
                        "0A" => "listen",
                        "02" => "synSent",
                        "03" => "synRecv",
                        "04" => "finWait1",
                        "05" => "finWait2",
                        "06" => "timeWait",
                        "07" => "close",
                        "08" => "closeWait",
                        "09" => "lastAck",
                        "0B" => "closing",
                        _ => "other",
                    };
                    *counts.entry(k).or_insert(json!(0)) =
                        json!(counts.get(k).and_then(Value::as_u64).unwrap_or(0) + 1);
                }
            }
        }
    }
    Value::Object(counts)
}
fn disk_io(usage: &Value) -> Value {
    let mut wanted = BTreeSet::new();
    if let Some(rows) = usage.as_array() {
        for row in rows {
            if let (Some(fs), Some(mount)) = (row["filesystem"].as_str(), row["path"].as_str()) {
                wanted.insert((
                    fs.rsplit('/').next().unwrap_or(fs).to_string(),
                    mount.to_string(),
                ));
            }
        }
    }
    let mut stats = std::collections::BTreeMap::new();
    if let Some(t) = read_text("/proc/diskstats") {
        for l in t.lines() {
            let p: Vec<_> = l.split_whitespace().collect();
            if p.len() > 9 {
                stats.insert(
                    p[2].to_string(),
                    (
                        p[5].parse::<u64>().unwrap_or(0) * 512,
                        p[9].parse::<u64>().unwrap_or(0) * 512,
                    ),
                );
            }
        }
    }
    let mut out = Vec::new();
    for (device, mount) in wanted {
        if let Some((r, w)) = stats.get(&device) {
            out.push(json!({"device":device,"mount":mount,"readBytes":r,"writeBytes":w}));
        }
    }
    json!(out)
}
#[derive(Clone, Default)]
pub(super) struct NvidiaGpuCache {
    pub(super) metrics: serde_json::Map<String, Value>,
    pub(super) temperatures: Vec<TemperatureReading>,
    pub(super) temperature_unavailable: Vec<UnavailableReading>,
    pub(super) fans_unavailable: Vec<Value>,
    pub(super) temperature_seen: bool,
    pub(super) sampled_at: i64,
}

pub(super) fn nvidia_gpu_output(output: &str) -> NvidiaGpuCache {
    let mut cache = NvidiaGpuCache {
        sampled_at: now(),
        ..NvidiaGpuCache::default()
    };
    let sampled_at = cache.sampled_at;
    for (row_index, line) in output.lines().filter(|line| !line.trim().is_empty()).enumerate() {
        let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        let uuid = fields.first().copied().filter(|value| {
            !value.is_empty() && !value.trim_matches(['[', ']']).eq_ignore_ascii_case("N/A")
        });
        let source_for = |channel: &str| {
            let identity = uuid.map_or_else(
                || format!("row/{row_index}"),
                |uuid| format!("{uuid}"),
            );
            format!("nvidia-smi://{identity}/{channel}")
        };
        let metadata = |channel: &str, label: &'static str| SensorMetadata {
            source: source_for(channel),
            name: Some("nvidia-smi".to_owned()),
            sensor_label: None,
            channel: channel.to_owned(),
            label,
        };

        cache.temperature_seen = true;
        let temp_metadata = metadata("temperature.gpu", "gpu");
        let temp_result = fields
            .get(2)
            .ok_or("malformed")
            .and_then(|value| value.parse::<f64>().map_err(|_| "malformed"))
            .and_then(|value| {
                if !value.is_finite() {
                    Err("non-finite")
                } else if !(-100.0..=250.0).contains(&value) {
                    Err("implausible")
                } else {
                    Ok(value)
                }
            });
        match temp_result {
            Ok(celsius) => cache.temperatures.push(TemperatureReading {
                metadata: temp_metadata,
                celsius,
                sampled_at,
            }),
            Err(reason) => cache.temperature_unavailable.push(UnavailableReading {
                metadata: temp_metadata,
                reason,
                sampled_at,
            }),
        }

        let fan_metadata = metadata("fan.speed", "fan");
        let fan_result = fields
            .get(3)
            .ok_or("malformed")
            .and_then(|value| value.parse::<f64>().map_err(|_| "malformed"))
            .and_then(|value| {
                if !value.is_finite() {
                    Err("non-finite")
                } else if !(0.0..=100.0).contains(&value) {
                    Err("implausible")
                } else {
                    Ok(value)
                }
            });
        match fan_result {
            Ok(_) => {}
            Err(reason) => cache.fans_unavailable.push(unavailable_reading_value(
                &UnavailableReading {
                    metadata: fan_metadata,
                    reason,
                    sampled_at,
                },
            )),
        }

        // Preserve the pre-existing first-row metric projection, but each
        // field is independent so N/A fan/temperature data cannot erase GPU
        // utilization or memory.
        if row_index == 0 {
            if let Some(value) = fields
                .get(1)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|value| value.is_finite())
            {
                cache.metrics.insert("utilizationPercent".into(), json!(value));
            }
            if let Some(value) = fields
                .get(3)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|value| value.is_finite() && (0.0..=100.0).contains(value))
            {
                cache.metrics.insert("fanPercent".into(), json!(value));
            }
            let mib = |index: usize| {
                fields
                    .get(index)?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)?
                    .checked_mul(1024)
            };
            if let Some(used) = mib(4) {
                cache.metrics.insert("memoryUsedBytes".into(), json!(used));
            }
            if let Some(total) = mib(5) {
                cache.metrics.insert("memoryTotalBytes".into(), json!(total));
            }
            if let Some(watts) = fields.get(6)
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|watts| watts.is_finite() && *watts >= 0.0)
            {
                cache.metrics.insert("powerWatts".into(), json!(watts));
                cache.metrics.insert("powerSourcePath".into(), json!(source_for("power.draw")));
            }
        }
    }
    cache
}

fn statvfs_bytes(path: &str) -> Option<(u64, u64, u64)> {
    let path = CString::new(path).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    let block = st.f_frsize.max(1) as u64;
    Some((
        (st.f_blocks as u64).checked_mul(block)?,
        (st.f_blocks as u64)
            .saturating_sub(st.f_bfree as u64)
            .checked_mul(block)?,
        (st.f_bavail as u64).checked_mul(block)?,
    ))
}
fn unescape_mountinfo(s: &str) -> String {
    let mut o = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if i + 4 <= b.len()
            && b[i] == b'\\'
            && b[i + 1..i + 4].iter().all(|x| (b'0'..=b'7').contains(x))
        {
            o.push((b[i + 1..i + 4].iter().fold(0, |n, x| n * 8 + x - b'0')) as char);
            i += 4
        } else {
            o.push(b[i] as char);
            i += 1
        }
    }
    o
}
pub(crate) fn statvfs_mount_allowed(fs_type: &str) -> bool {
    !fs_type.starts_with("fuse.") && !matches!(fs_type,
        "proc" | "sysfs" | "cgroup" | "cgroup2" | "devpts" | "nsfs" | "debugfs"
        | "tracefs" | "securityfs" | "pstore" | "bpf" | "autofs" | "mqueue"
        | "hugetlbfs" | "configfs" | "fusectl" | "efivarfs" | "devtmpfs" | "ramfs"
        | "tmpfs" | "rootfs" | "rpc_pipefs" | "fuse" | "fuseblk" | "nfs" | "nfs4"
        | "cifs" | "smb3" | "smbfs" | "sshfs" | "9p" | "davfs" | "davfs2" | "glusterfs" | "ceph")
}

const STATS_MOUNT_PATHS: [&str; 4] = ["/", "/home", "/vault", "/mnt/nas"];

#[derive(Default)]
struct MountCache {
    refreshed_at: Option<Instant>,
    owners: [Option<(String, String, bool)>; STATS_MOUNT_PATHS.len()],
}

impl MountCache {
    fn refresh_if_due(&mut self) {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
        {
            self.owners = Default::default();
            let mountinfo = read_text("/proc/self/mountinfo").unwrap_or_default();
            for (mount, fstype, source) in mountinfo.lines().filter_map(|line| {
                let (left, right) = line.split_once(" - ")?;
                let mut right = right.split_whitespace();
                Some((unescape_mountinfo(left.split_whitespace().nth(4)?), right.next()?, right.next()?))
            }) {
                for (path, owner) in STATS_MOUNT_PATHS.iter().zip(&mut self.owners) {
                    let covers = *path == mount || mount == "/"
                        || path.strip_prefix(mount.as_str()).is_some_and(|tail| tail.starts_with('/'));
                    // A later mount stacked at the same path hides the older one.
                    if covers && owner.as_ref().is_none_or(|(_, current, _)| mount.len() >= current.len()) {
                        *owner = Some((unescape_mountinfo(source), mount.clone(), statvfs_mount_allowed(fstype)));
                    }
                }
            }
            self.refreshed_at = Some(Instant::now());
        }
    }
}

fn disk_usage(cache: &MountCache) -> Value {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (path, owner) in STATS_MOUNT_PATHS.iter().zip(&cache.owners) {
        let Some((fsname, mount, true)) = owner.as_ref() else { continue };
        if seen.contains(mount) {
            continue;
        }
        let Some((total, used, available)) = statvfs_bytes(path) else {
            continue;
        };
        seen.insert(mount);
        let d = used.saturating_add(available);
        let pct = if d == 0 {
            0
        } else {
            used.saturating_mul(100).saturating_add(d - 1) / d
        };
        out.push(json!({"filesystem":fsname,"path":mount,"totalBytes":total,"usedBytes":used,"availableBytes":available,"usePercent":format!("{pct}%")}));
    }
    json!(out)
}
const PROC_STAT_BUFFER_SIZE: usize = 4096;

fn processes(
    previous: &BTreeMap<u32, u64>,
    elapsed: Option<Duration>,
    stat_buffer: &mut Vec<u8>,
    statm_buffer: &mut String,
) -> (Value, BTreeMap<u32, u64>) {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
    let mut next = BTreeMap::new();
    let mut candidates = Vec::new();
    if let Ok(es) = fs::read_dir("/proc") {
        for e in es.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            stat_buffer.resize(PROC_STAT_BUFFER_SIZE, 0);
            let Ok(mut stat_file) = File::open(e.path().join("stat")) else {
                continue;
            };
            let Ok(bytes_read) = stat_file.read(stat_buffer.as_mut_slice()) else {
                continue;
            };
            if bytes_read == 0 {
                continue;
            }
            stat_buffer.truncate(bytes_read);
            let stat = String::from_utf8_lossy(&stat_buffer[..]);
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let Some(open) = stat.find('(').filter(|open| *open < close) else {
                continue;
            };
            let f: Vec<_> = stat[close + 2..].split_whitespace().collect();
            if f.len() <= 19 {
                continue;
            }
            let Ok(u) = f[11].parse::<u64>() else {
                continue;
            };
            let Ok(st) = f[12].parse::<u64>() else {
                continue;
            };
            let ticks = u + st;
            next.insert(pid, ticks);
            let command = stat[open + 1..close].to_string();
            let cpu = match (previous.get(&pid), elapsed) {
                (Some(old), Some(dt)) if dt.as_secs_f64() > 0.0 => {
                    ticks.saturating_sub(*old) as f64 / hz / dt.as_secs_f64() * 100.0
                }
                _ => 0.0,
            };
            let rss_pages = f
                .get(21)
                .and_then(|field| field.parse::<i64>().ok())
                .unwrap_or(0);
            if !["ps", "sh", "bash", "sudo", "python3"].contains(&command.as_str())
                && (cpu > 0.0 || rss_pages > 0)
            {
                candidates.push((pid, command, cpu, ticks, e.path()));
            }
        }
    }
    candidates.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    let rows = candidates
        .into_iter()
        .take(10)
        .map(|(_, command, cpu, _, path)| {
            statm_buffer.clear();
            let rss = File::open(path.join("statm"))
                .and_then(|mut file| file.read_to_string(statm_buffer))
                .ok()
                .and_then(|_| statm_buffer.split_whitespace().nth(1)?.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(page);
            json!({"command":command,"cpuPercent":cpu,"rssBytes":rss,"processCount":1})
        })
        .collect::<Vec<_>>();
    (json!(rows), next)
}

fn loopback_listener_ports() -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for (path, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Some(contents) = read_text(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            let Some((address, port)) = fields[1].split_once(':') else {
                continue;
            };
            let loopback = if ipv6 {
                if address.len() != 32 {
                    false
                } else {
                    let mut bytes = [0u8; 16];
                    let parsed = (0..16).all(|i| {
                        u8::from_str_radix(&address[i * 2..i * 2 + 2], 16)
                            .map(|v| bytes[i] = v)
                            .is_ok()
                    });
                    for chunk in bytes.chunks_exact_mut(4) {
                        chunk.reverse();
                    }
                    parsed
                        && (bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                            || (0..10).all(|i| bytes[i] == 0)
                                && bytes[10..12] == [255, 255]
                                && bytes[12..] == [127, 0, 0, 1])
                }
            } else if address.len() == 8 {
                u32::from_str_radix(address, 16)
                    .ok()
                    .map(|v| v.to_le_bytes() == [127, 0, 0, 1])
                    .unwrap_or(false)
            } else {
                false
            };
            if loopback {
                if let Ok(port) = u16::from_str_radix(port, 16) {
                    ports.insert(port);
                }
            }
        }
    }
    ports
}

fn http_json(port: u16, path: &str) -> Option<Value> {
    const MAX_RESPONSE: usize = 256 * 1024;
    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        MODEL_LANE_TIMEOUT,
    )
    .ok()?;
    stream.set_write_timeout(Some(MODEL_LANE_TIMEOUT)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut bytes = Vec::new();
    let mut chunk = [0; 8192];
    let deadline = Instant::now() + MODEL_LANE_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return None; }
        stream.set_read_timeout(Some(remaining)).ok()?;
        let limit = chunk.len().min(MAX_RESPONSE + 1 - bytes.len());
        let n = stream.read(&mut chunk[..limit]).ok()?;
        if n == 0 { break; }
        if bytes.len() + n > MAX_RESPONSE { return None; }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&bytes[..split]).ok()?;
    if !headers.lines().next()?.contains(" 200 ") {
        return None;
    }
    serde_json::from_slice(&bytes[split + 4..]).ok()
}

fn model_lane(port: u16) -> Option<Value> {
    let props = http_json(port, "/props");
    if let Some(props) = props.as_ref() {
        let total_slots = props.get("total_slots").and_then(Value::as_i64);
        let alias = props
            .get("model_alias")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let (Some(alias), Some(total_slots)) = (alias, total_slots) {
            let n_ctx_per_slot = props
                .pointer("/default_generation_settings/n_ctx")
                .and_then(Value::as_i64);
            let busy_slots = if props.get("endpoint_slots").and_then(Value::as_bool) == Some(true) {
                http_json(port, "/slots").and_then(|slots| {
                    slots.as_array().map(|items| {
                        items
                            .iter()
                            .filter(|item| {
                                item.get("is_processing").and_then(Value::as_bool) == Some(true)
                            })
                            .count() as i64
                    })
                })
            } else {
                None
            };
            return Some(
                json!({"alias":alias,"total_slots":total_slots,"n_ctx_per_slot":n_ctx_per_slot,"busy_slots":busy_slots}),
            );
        }
    }
    let models = http_json(port, "/v1/models")?;
    let first = models.get("data")?.as_array()?.first()?;
    let n_ctx = first.pointer("/meta/n_ctx").and_then(Value::as_i64)?;
    let alias = first
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            first
                .pointer("/meta/model_alias")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })?;
    Some(
        json!({"alias":alias,"total_slots":Value::Null,"n_ctx_per_slot":n_ctx,"busy_slots":Value::Null}),
    )
}

fn scan_model_lanes(stopping: &std::sync::atomic::AtomicBool) -> Vec<Value> {
    loopback_listener_ports()
        .into_iter()
        .take_while(|_| !stopping.load(std::sync::atomic::Ordering::Acquire))
        .filter_map(model_lane)
        .collect()
}

fn proc_status_value(status: &str, key: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name != key {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

fn proc_stat_fields(stat: &str) -> Option<(u64, u64, u64)> {
    let close = stat.rfind(')')?;
    let fields: Vec<_> = stat[close + 2..].split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    Some((
        fields[11].parse().ok()?,
        fields[12].parse().ok()?,
        fields[19].parse().ok()?,
    ))
}

fn proc_maps_metrics(maps: &str) -> (u64, u64) {
    const LARGE_ANON: u64 = 64 * 1024 * 1024;
    let mut large_anonymous = 0u64;
    let mut arenas = 0u64;
    for line in maps.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(range) = fields.first() else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        let size = end.saturating_sub(start);
        if fields.get(1) == Some(&"rw-p") && fields.len() == 5 && size >= LARGE_ANON {
            large_anonymous = large_anonymous.saturating_add(1);
        }
        if fields.last() == Some(&"[heap]") {
            arenas = arenas.saturating_add(1);
        }
    }
    (large_anonymous, arenas.min(1024))
}

fn proc_uptime_seconds() -> Option<f64> {
    read_text("/proc/uptime")
        .and_then(|value| value.split_whitespace().next()?.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
}

fn file_bytes(path: &PathBuf) -> u64 {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

fn db_file_bytes() -> (u64, u64) {
    let path = db_path();
    (
        file_bytes(&path),
        file_bytes(&PathBuf::from(format!("{}-wal", path.display()))),
    )
}

#[derive(Default)]
struct SelfMetricsCache {
    refreshed_at: Option<Instant>,
    fd_count: u64,
    anon_mappings_over_64_mib: u64,
    fd_sampled_at: i64,
    maps_sampled_at: i64,
}

impl SelfMetricsCache {
    fn refresh_if_due(&mut self) {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(60))
        {
            self.fd_count = fs::read_dir("/proc/self/fd")
                .map(|entries| entries.flatten().count() as u64)
                .unwrap_or(0)
                .min(65_536);
            let maps = read_text("/proc/self/maps").unwrap_or_default();
            self.anon_mappings_over_64_mib = proc_maps_metrics(&maps).0;
            let sampled_at = now();
            self.fd_sampled_at = sampled_at;
            self.maps_sampled_at = sampled_at;
            self.refreshed_at = Some(Instant::now());
        }
    }
}

fn self_sample(
    doors: Value,
    tick_millis: u64,
    persist_millis: u64,
    previous_ticks: Option<u64>,
    elapsed: Option<Duration>,
    cache: &mut SelfMetricsCache,
    uptime: Option<f64>,
) -> (Value, Option<u64>, u64, i64, i64) {
    cache.refresh_if_due();
    let status = read_text("/proc/self/status").unwrap_or_default();
    let stat = read_text("/proc/self/stat").and_then(|value| proc_stat_fields(&value));
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let (user_ticks, system_ticks, start_ticks) = stat.unwrap_or((0, 0, 0));
    let total_ticks = user_ticks.saturating_add(system_ticks);
    let cpu_percent = match (previous_ticks, elapsed) {
        (Some(previous), Some(elapsed)) if elapsed.as_secs_f64() > 0.0 => {
            (total_ticks.saturating_sub(previous) as f64 / hz / elapsed.as_secs_f64() * 100.0)
                .clamp(0.0, 100_000.0)
        }
        _ => 0.0,
    };
    let uptime_seconds = uptime
        .map(|uptime| (uptime - start_ticks as f64 / hz).max(0.0))
        .unwrap_or(0.0);
    let rss = proc_status_value(&status, "VmRSS")
        .unwrap_or(0)
        .saturating_mul(1024);
    let hwm = proc_status_value(&status, "VmHWM")
        .unwrap_or(0)
        .saturating_mul(1024);
    let swap = proc_status_value(&status, "VmSwap")
        .unwrap_or(0)
        .saturating_mul(1024);
    let data = proc_status_value(&status, "VmData")
        .unwrap_or(0)
        .saturating_mul(1024);
    let threads = proc_status_value(&status, "Threads")
        .unwrap_or(0)
        .min(65_536);
    let (db_bytes, wal_bytes) = db_file_bytes();
    (
        json!({
            "pid": std::process::id(),
            "uptimeSeconds": uptime_seconds,
            "rssBytes": rss,
            "hwmBytes": hwm,
            "swapBytes": swap,
            "dataBytes": data,
            "threads": threads,
            "fdCount": cache.fd_count,
            "cpuPercent": cpu_percent,
            "tickMillis": tick_millis,
            "persistMillis": persist_millis,
            "dbBytes": db_bytes,
            "walBytes": wal_bytes,
            "anonMappingsOver64MiB": cache.anon_mappings_over_64_mib,
            "doors": doors,
        }),
        Some(total_ticks),
        rss,
        cache.maps_sampled_at,
        cache.fd_sampled_at,
    )
}

#[derive(Default)]
struct ProcessCache {
    sampled_at: Option<Instant>,
    sampled_ts: i64,
    value: Value,
    ticks: BTreeMap<u32, u64>,
    stat_buffer: Vec<u8>,
    statm_buffer: String,
}

impl ProcessCache {
    fn refresh_if_due(&mut self) {
        let instant = Instant::now();
        if self
            .sampled_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(5))
        {
            let elapsed = self.sampled_at.map(|at| instant.saturating_duration_since(at));
            let (value, ticks) = processes(
                &self.ticks,
                elapsed,
                &mut self.stat_buffer,
                &mut self.statm_buffer,
            );
            self.value = value;
            self.ticks = ticks;
            self.sampled_at = Some(Instant::now());
            self.sampled_ts = now();
        }
    }
}

#[derive(Default)]
struct TcpCache {
    refreshed_at: Option<Instant>,
    sampled_ts: i64,
    value: Value,
}

impl TcpCache {
    fn refresh_if_due(&mut self) {
        if self
            .refreshed_at
            .map_or(true, |at| at.elapsed() >= Duration::from_secs(10))
        {
            self.value = tcp();
            self.sampled_ts = now();
            self.refreshed_at = Some(Instant::now());
        }
    }
}

fn snapshot_with_state(
    previous: Option<&Value>,
    hardware: Option<&Value>,
    hardware_cache: &mut hardware::HardwareCache,
    process_cache: &mut ProcessCache,
    tcp_cache: &mut TcpCache,
    fan_cache: &mut FanCache,
    interface_cache: &mut InterfaceCache,
    mount_cache: &mut MountCache,
    self_cache: &mut SelfMetricsCache,
    doors: Value,
    tick_millis: u64,
    persist_millis: u64,
    previous_self_ticks: Option<u64>,
    elapsed: Option<Duration>,
    previous_cpu: Option<CpuCounters>,
) -> (Value, Option<u64>, u64, Option<CpuCounters>) {
    process_cache.refresh_if_due();
    tcp_cache.refresh_if_due();
    let ts = now();
    let cpu_counters = read_text("/proc/stat").and_then(|stat| parse_cpu_counters(&stat));
    let cpu_usage = cpu_usage_percent(previous_cpu, cpu_counters);
    let net = network(interface_cache);
    mount_cache.refresh_if_due();
    let usage = disk_usage(mount_cache);
    let io = disk_io(&usage);
    let uptime = proc_uptime_seconds();
    let (self_value, self_ticks, self_rss, maps_ts, fd_ts) = self_sample(
        doors,
        tick_millis,
        persist_millis,
        previous_self_ticks,
        elapsed,
        self_cache,
        uptime,
    );
    let (temperature, gpu, gpu_fans_unavailable, gpu_cache_ts) =
        hardware::collect(hardware_cache, hardware);
    let temperature_ts = if hardware.is_some() { ts } else { 0 };
    let storage_temperature_ts = 0;
    let (accepted_fans, mut unavailable_fans) = if hardware.is_some() {
        fans(fan_cache)
    } else {
        (Vec::new(), Vec::new())
    };
    unavailable_fans.extend(gpu_fans_unavailable);
    let fan_value = if accepted_fans.is_empty() {
        Value::Null
    } else {
        json!(accepted_fans)
    };
    let mut value = json!({
        "schema":"caduceus.appliance.stats.sample.v1",
        "ts":ts,
        "collectedAt":chrono::DateTime::<chrono::Utc>::from_timestamp(ts,0).map(|d|d.to_rfc3339()),
        "cpu":{"usagePercent":cpu_usage},
        "uptime":{"seconds":uptime},
        "pressure":{"io":io_pressure()},
        "load":load(),
        "temperature":temperature,
        "temperatureTs":temperature_ts,
        "storageTemperatureTs":storage_temperature_ts,
        "fans":fan_value,
        "gpu":gpu,
        "gpuCacheTs":gpu_cache_ts,
        "memory":meminfo(),
        "network":{"interfaces":net,"throughput":Value::Null},
        "tcp":tcp_cache.value,
        "tcpTs":tcp_cache.sampled_ts,
        "disk":{"io":io,"usage":usage,"throughput":Value::Null},
        "processes":process_cache.value,
        "processesTs":process_cache.sampled_ts,
        "selfMapsTs":maps_ts,
        "selfFdTs":fd_ts,
        "self":self_value
    });
    if hardware.is_none() {
        value["gaps"] = json!(["hardware-rev-unknown"]);
        value["quality"] = json!("partial");
    }
    if !unavailable_fans.is_empty() {
        value["fansUnavailable"] = json!(unavailable_fans);
    }
    if let Some(prev) = previous {
        let dt = (ts - prev.get("ts").and_then(Value::as_i64).unwrap_or(ts)).max(1) as f64;
        let mut throughput = json!({});
        if let (Some(a), Some(b)) = (
            prev.pointer("/network/interfaces")
                .and_then(Value::as_array),
            value
                .pointer("/network/interfaces")
                .and_then(Value::as_array),
        ) {
            let total = |items: &[Value], key: &str| {
                items
                    .iter()
                    .filter_map(|item| item[key].as_u64())
                    .sum::<u64>()
            };
            throughput = json!({
                "rxBytesPerSecond": total(b, "rxBytes").saturating_sub(total(a, "rxBytes")) as f64 / dt,
                "txBytesPerSecond": total(b, "txBytes").saturating_sub(total(a, "txBytes")) as f64 / dt,
            });
        }
        value["network"]["throughput"] = throughput;
        let total = |items: &Value, key: &str| {
            items
                .as_array()
                .map(|array| {
                    array
                        .iter()
                        .filter_map(|row| row[key].as_u64())
                        .sum::<u64>()
                })
                .unwrap_or(0)
        };
        if let (Some(a), Some(b)) = (prev.pointer("/disk/io"), value.pointer("/disk/io")) {
            value["disk"]["throughput"] = json!({
                "readBytesPerSecond": total(b, "readBytes").saturating_sub(total(a, "readBytes")) as f64 / dt,
                "writeBytesPerSecond": total(b, "writeBytes").saturating_sub(total(a, "writeBytes")) as f64 / dt,
            });
        }
    }
    (value, self_ticks, self_rss, cpu_counters)
}

pub(super) mod collection;
pub(super) mod history;
