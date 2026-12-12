//! Gateway observation and demand-driven satellite relay. Only this worker does IO.
use super::{named_signal, now_ts, InternetObservation, INTERNET_CADENCE};
use crate::routes::leaf_schema;
use crate::shared::{config, seat_identity};
use serde_json::Value;
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    time::{Duration, Instant},
};
#[path = "internet/flows.rs"]
mod flows;
#[path = "internet/gateway.rs"]
mod gateway;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const PEER_TIMEOUT: Duration = Duration::from_millis(500);
const PEER_MAX: usize = 64 * 1024;
const RECENT: Duration = Duration::from_secs(30);

fn read_text(relative: &str) -> Option<String> {
    let file = fs::File::open(config::path(relative)).ok()?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= 1024 * 1024)
        .then(|| String::from_utf8(bytes).ok())
        .flatten()
}

fn default_gateway() -> Option<Ipv4Addr> {
    read_text("proc/net/route")?
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.get(1) != Some(&"00000000") || fields.get(7) != Some(&"00000000") {
                return None;
            }
            let flags = u32::from_str_radix(fields.get(3)?, 16).ok()?;
            let gateway = u32::from_str_radix(fields.get(2)?, 16).ok()?;
            let metric = fields.get(6)?.parse::<u32>().ok()?;
            (flags & 3 == 3 && gateway != 0)
                .then_some((metric, Ipv4Addr::from(gateway.to_le_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

fn readable_perspective() -> Option<Value> {
    read_text("etc/appliance/ruyi.json")
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(|value| value["schema"] == "harmonia.ruyi-perspective.v1")
}

fn perspective() -> Value {
    readable_perspective().unwrap_or(Value::Null)
}

fn gateway_is_local(perspective: &Value, gateway: Option<Ipv4Addr>) -> bool {
    let interfaces = seat_identity::local_ipv4_interfaces();
    if gateway.is_some_and(|gateway| interfaces.iter().any(|local| local.address == gateway)) {
        return true;
    }
    // The house gateway itself normally has an upstream default route. Its
    // existing Ruyi seat is compared to the current interfaces, not a hostname
    // guess or a call to our own HTTP door. A stale foreign seat cannot elect us.
    let seat_ip = perspective
        .pointer("/gateway_seat/ipv4")
        .and_then(Value::as_str)
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok());
    let seat_mac = perspective
        .pointer("/gateway_seat/mac")
        .and_then(Value::as_str);
    interfaces.iter().any(|local| {
        Some(local.address) == seat_ip
            && local
                .mac
                .as_deref()
                .zip(seat_mac)
                .is_some_and(|(local, seat)| local.eq_ignore_ascii_case(seat))
    })
}

fn house_seat(perspective: &Value) -> Option<(Ipv4Addr, u16)> {
    perspective
        .pointer("/gateway_seat/ipv4")
        .and_then(Value::as_str)
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        .zip(
            perspective.pointer("/gateway_seat/caduceus_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0),
        )
}

pub(super) fn public_ip_house_state() -> (bool, bool) {
    let perspective = readable_perspective();
    let readable = perspective.is_some();
    let perspective = perspective.unwrap_or(Value::Null);
    let held =
        !gateway_is_local(&perspective, default_gateway()) && house_seat(&perspective).is_some();
    (readable, held)
}

pub(super) struct Sampler {
    gateway: Option<gateway::Gateway>,
    next_role_check: Instant,
    echo_not_before: Option<Instant>,
    satellite: InternetObservation,
    last_demand: Option<Instant>,
}

impl Sampler {
    pub(super) fn new() -> Self {
        Self {
            gateway: None,
            next_role_check: Instant::now(),
            echo_not_before: None,
            satellite: InternetObservation::unavailable("caduceus-stats-internet-gateway-only"),
            last_demand: None,
        }
    }

    pub(super) fn observe(&mut self, demand: bool) -> InternetObservation {
        if Instant::now() < self.next_role_check {
            if let Some(road) = self.gateway.as_mut() {
                return road.observe(&mut self.echo_not_before);
            }
        }
        self.next_role_check = Instant::now() + INTERNET_CADENCE;
        let gateway = default_gateway();
        let perspective = perspective();
        if gateway_is_local(&perspective, gateway) {
            super::super::INTERNET_ROLE.store(1, std::sync::atomic::Ordering::Release);
            return self
                .gateway
                .get_or_insert_with(gateway::Gateway::new)
                .observe(&mut self.echo_not_before);
        }
        // Role changes retire evidence/listeners, never the body's echo budget.
        self.gateway = None;
        super::super::INTERNET_ROLE.store(2, std::sync::atomic::Ordering::Release);
        if demand && self.last_demand.is_none_or(|last| last.elapsed() >= Duration::from_secs(15))
        {
            self.last_demand = Some(Instant::now());
            super::super::INTERNET_NEXT_DEMAND.fetch_max(
                super::super::internet_clock_ms() + super::super::INTERNET_DEMAND_WINDOW_MS,
                std::sync::atomic::Ordering::AcqRel,
            );
            self.satellite = pull_house(&perspective);
        }
        self.satellite.clone()
    }

    pub(super) fn cadence(&self) -> Duration {
        self.gateway
            .as_ref()
            .map_or(INTERNET_CADENCE, |road| road.cadence(self.echo_not_before))
    }
}

fn pull_house(perspective: &Value) -> InternetObservation {
    let Some((host, port)) = house_seat(perspective) else {
        return InternetObservation::unavailable("caduceus-stats-internet-no-gateway-seat");
    };
    let unreachable = || InternetObservation {
        ts: now_ts(),
        status: Some("disconnected".to_owned()),
        source: Some("gateway"),
        first_missing_signal: named_signal("caduceus-stats-internet-house-unreachable"),
    };
    // A declared seat is a LAN seat, never permission to dial a public address.
    if !host.is_private() && !host.is_link_local() {
        return unreachable();
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return unreachable();
    };
    let (value, _) = runtime.block_on(fetch_peer_stats(&host.to_string(), port));
    let Some(block) = value.as_ref().and_then(|value| value.get("internet")) else {
        return unreachable();
    };
    let Some(source) = block.get("source").filter(|source| source.is_null() || source.is_string())
    else {
        return unreachable();
    };
    let Some(status) = block.get("status").and_then(Value::as_str) else {
        return unreachable();
    };
    let Some(ts) = block.get("ts").and_then(Value::as_i64) else {
        return unreachable();
    };
    if source.as_str() == Some("gateway") {
        return unreachable();
    }
    let (status, signal) = match status {
        "connected" if (-7..=30).contains(&now_ts().saturating_sub(ts)) => ("connected", None),
        "connected" => ("disconnected", named_signal("caduceus-stats-internet-gateway-stale")),
        "disconnected" => (
            "disconnected",
            Some(block.get("firstMissingSignal")
                .and_then(Value::as_str)
                .filter(|signal| !signal.trim().is_empty())
                .unwrap_or("caduceus-stats-internet-house-unreachable")
                .to_owned()),
        ),
        _ => return unreachable(),
    };
    InternetObservation {
        ts,
        status: Some(status.to_owned()),
        source: Some("gateway"),
        first_missing_signal: signal,
    }
}

// A one-second projection does no IO and cannot renew old evidence while the
// worker is blocked. Gateway projections stay unchanged.
pub(super) fn project(observation: &InternetObservation) -> InternetObservation {
    let mut answer = observation.clone();
    if answer.source == Some("gateway")
        && answer.status.as_deref() == Some("connected")
        && now_ts().saturating_sub(answer.ts) > RECENT.as_secs() as i64
    {
        answer.status = Some("disconnected".to_owned());
        answer.first_missing_signal = named_signal("caduceus-stats-internet-gateway-stale");
    }
    if matches!(answer.source, Some("flows" | "isp-hop"))
        && answer.status.as_deref() == Some("connected")
    {
        let age = now_ts().saturating_sub(answer.ts);
        if !(0..RECENT.as_secs() as i64).contains(&age) {
            answer.status = Some("disconnected".to_owned());
            answer.first_missing_signal = answer.first_missing_signal.or_else(|| {
                named_signal(if answer.source == Some("flows") {
                    "caduceus-stats-internet-flows-evidence-expired"
                } else {
                    "caduceus-stats-internet-isp-hop-evidence-expired"
                })
            });
        }
    }
    answer
}

/// Shared with the Ruyi roster: one native HTTP read, 500 ms including connect,
/// write, read and EOF, and at most 64 KiB. No staff crossing or roster sweep.
pub(crate) async fn fetch_peer_stats(host: &str, port: u16) -> (Option<Value>, Option<String>) {
    let path = "/api/v1/appliance/appliance-stats-sampler/read-the-latest-appliance-stats-sample-with-model-lanes-and-last-update-check";
    let read = async {
        let mut stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes()).await?;
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let count = stream.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            if bytes.len() + count > PEER_MAX {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "peer too large"));
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        Ok::<_, io::Error>(bytes)
    };
    let bytes = match timeout(PEER_TIMEOUT, read).await {
        Err(_) => return (None, Some("timeout".to_owned())),
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
            return (None, Some("too-large".to_owned()))
        }
        Ok(Err(_)) => return (None, Some("unreachable".to_owned())),
        Ok(Ok(bytes)) => bytes,
    };
    let parse = || {
        let split = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .ok_or("malformed".to_owned())?;
        let headers = std::str::from_utf8(&bytes[..split]).map_err(|_| "malformed".to_owned())?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or("malformed".to_owned())?;
        if status != 200 {
            return Err(if (100..=599).contains(&status) {
                format!("refused-{status}")
            } else {
                "malformed".to_owned()
            });
        }
        let value: Value =
            serde_json::from_slice(&bytes[split + 4..]).map_err(|_| "malformed".to_owned())?;
        if !leaf_schema::accepts("caduceus.appliance.stats.sample.v1", &value)
            && !leaf_schema::bound_http_reply(&value, path)
        {
            return Err("malformed".to_owned());
        }
        Ok(value)
    };
    match parse() {
        Ok(value) => (Some(value), None),
        Err(signal) => (None, Some(signal)),
    }
}
