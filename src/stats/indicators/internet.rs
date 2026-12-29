//! Gateway subscription and explicitly requested satellite relay.
use crate::shared::paths;
use super::{named_signal, now_ts, InternetObservation};
use crate::protocol::schema;
use crate::shared::{config, seat_identity};
use serde_json::Value;
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    time::{Duration, Instant},
};
pub(super) mod gateway;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const PEER_TIMEOUT: Duration = Duration::from_millis(500);
const PEER_MAX: usize = 256 * 1024;
const RECENT: Duration = Duration::from_secs(30);
const HOUSE_TTL: Duration = Duration::from_secs(15);
const HOUSE_RETRY: Duration = Duration::from_secs(5);

struct HouseCache {
    seat: (Ipv4Addr, u16),
    observed_at: Instant,
    ttl: Duration,
    observation: InternetObservation,
}

// The gate protects the entry and stays held during the bounded peer read.
static HOUSE_CACHE: tokio::sync::Mutex<Option<HouseCache>> = tokio::sync::Mutex::const_new(None);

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
    read_text(paths::RUYI_PERSPECTIVE)
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(|value| value["schema"] == "harmonia.ruyi-perspective.v1")
}

fn perspective() -> Value {
    readable_perspective().unwrap_or(Value::Null)
}

fn gateway_is_local(known_perspective: Option<&Value>) -> bool {
    if crate::protocol::profile_routes::ACTIVE_PROFILE == "homeserver" {
        return true;
    }
    let loaded_perspective;
    let perspective = match known_perspective {
        Some(perspective) => perspective,
        None => {
            loaded_perspective = perspective();
            &loaded_perspective
        }
    };
    let gateway = default_gateway();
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
    let held = !gateway_is_local(Some(&perspective)) && house_seat(&perspective).is_some();
    (readable, held)
}

pub(super) fn is_gateway() -> bool {
    gateway_is_local(None)
}

pub(super) async fn pull_house() -> InternetObservation {
    // Serialize seat observations with cache refreshes, but revalidate the
    // route on a blocking worker even on a cache hit.
    let mut cache = HOUSE_CACHE.lock().await;
    let seat = crate::gate::blocking_task("internet house seat", || {
        let gateway = default_gateway();
        house_seat(&perspective()).filter(|seat| gateway == Some(seat.0))
    }).await.ok().flatten();
    let Some(seat) = seat else {
        *cache = None;
        let mut observation = tokio::task::spawn_blocking(gateway::snapshot_once)
            .await
            .unwrap_or_else(|_| InternetObservation {
                ts: now_ts(),
                status: None,
                source: Some("netlink"),
                first_missing_signal: named_signal("caduceus-stats-internet-netlink-unavailable"),
            });
        if observation.status.as_deref() == Some("connected") {
            observation.status = Some("non-sovereign".to_owned());
        }
        return observation;
    };
    if let Some(entry) = cache.as_ref() {
        if entry.seat == seat && entry.observed_at.elapsed() < entry.ttl {
            return entry.observation.clone();
        }
    }
    let observation = pull_house_from(seat.0, seat.1).await;
    let ttl = if matches!(observation.first_missing_signal.as_deref(),
        Some("caduceus-stats-internet-house-unreachable"
            | "caduceus-stats-internet-house-timeout"
            | "caduceus-stats-internet-house-too-large"
            | "caduceus-stats-internet-house-malformed"
            | "caduceus-stats-internet-house-refused")) {
        HOUSE_RETRY
    } else {
        HOUSE_TTL
    };
    *cache = Some(HouseCache {
        seat,
        observed_at: Instant::now(),
        ttl,
        observation: observation.clone(),
    });
    observation
}

async fn pull_house_from(host: Ipv4Addr, port: u16) -> InternetObservation {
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
    let (value, reason) = fetch_peer_internet(&host.to_string(), port).await;
    if value.is_none() {
        let signal = match reason.as_deref() {
            Some("timeout") => "caduceus-stats-internet-house-timeout",
            Some("too-large") => "caduceus-stats-internet-house-too-large",
            Some("malformed") => "caduceus-stats-internet-house-malformed",
            Some(reason) if reason.starts_with("refused-") => "caduceus-stats-internet-house-refused",
            _ => "caduceus-stats-internet-house-unreachable",
        };
        let mut observation = unreachable();
        observation.first_missing_signal = named_signal(signal);
        return observation;
    }
    let Some(block) = value.as_ref().and_then(|value| value.get("internet")) else {
        return unreachable();
    };
    let Some(status) = block.get("status") else {
        return unreachable();
    };
    let source = block.get("source");
    if source.is_some_and(|source| !source.is_null() && !source.is_string())
        || (source.is_none() && !status.is_null())
    {
        return unreachable();
    }
    let Some(ts) = block.get("ts").and_then(Value::as_i64) else {
        return unreachable();
    };
    if source.and_then(Value::as_str) == Some("gateway") {
        return unreachable();
    }
    if status.is_null() {
        return InternetObservation {
            ts,
            status: None,
            source: Some("gateway"),
            first_missing_signal: Some(block.get("firstMissingSignal")
                .and_then(Value::as_str)
                .filter(|signal| !signal.trim().is_empty())
                .unwrap_or("caduceus-stats-internet-house-unreachable")
                .to_owned()),
        };
    }
    let Some(status) = status.as_str() else {
        return unreachable();
    };
    let (status, signal) = match status {
        "connected" if (-7..=30).contains(&now_ts().saturating_sub(ts)) => (Some("connected"), None),
        "connected" => (None, named_signal("caduceus-stats-internet-gateway-stale")),
        "disconnected" => (
            Some("disconnected"),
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
        status: status.map(str::to_owned),
        source: Some("gateway"),
        first_missing_signal: signal,
    }
}

// Gateway subscription evidence is live until the subscriber reports failure;
// a satellite preserves its last explicit observation without inventing age.
pub(super) fn project(observation: &InternetObservation) -> InternetObservation {
    let mut answer = observation.clone();
    if answer.source == Some("netlink") && answer.status.is_some() {
        answer.ts = now_ts();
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
/// write, read and EOF, and at most 256 KiB. No staff crossing or roster sweep.
pub(crate) async fn fetch_peer_stats(host: &str, port: u16) -> (Option<Value>, Option<String>) {
    fetch_peer_stats_with_timeout(host, port, PEER_TIMEOUT).await
}

pub(crate) async fn fetch_peer_stats_with_timeout(
    host: &str,
    port: u16,
    budget: Duration,
) -> (Option<Value>, Option<String>) {
    fetch_peer_stats_with_body(host, port, "{}", budget.min(PEER_TIMEOUT)).await
}

async fn fetch_peer_internet(host: &str, port: u16) -> (Option<Value>, Option<String>) {
    fetch_peer_stats_with_body(host, port, r#"{"internet_only":true}"#, PEER_TIMEOUT).await
}

async fn fetch_peer_stats_with_body(
    host: &str,
    port: u16,
    body: &str,
    budget: Duration,
) -> (Option<Value>, Option<String>) {
    if budget.is_zero() {
        return (None, Some("timeout".to_owned()));
    }
    let path = "/api/v1/appliance/appliance-stats-sampler/read-the-latest-appliance-stats-sample-with-model-lanes-and-last-update-check";
    let read = async {
        let mut stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await?;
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
    let bytes = match timeout(budget, read).await {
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
        if !schema::accepts("caduceus.appliance.stats.sample.v1", &value)
            && !schema::bound_http_reply(&value, path)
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
