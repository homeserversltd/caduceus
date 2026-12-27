use crate::error::CaduceusError;
use axum::{
    body::{Body, Bytes},
    extract::{OriginalUri, Path},
    http::{header::CONTENT_TYPE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Error, ErrorKind, Write};
use std::{
    fs,
    net::Ipv4Addr,
    path::Path as FsPath,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{timeout, timeout_at, Duration, Instant},
};

use crate::routes::leaf_schema::{self, row_schema};

pub(crate) mod gateway;
pub(crate) mod road;

const TEXT_MAX: usize = 64;
const MAX_PROJECTION_BYTES: u64 = 1024 * 1024;
const CADUCEUS_DEFAULT_PORT: u16 = 8787;
const RUYI_PEER_TIMEOUT: Duration = Duration::from_millis(500);
const RUYI_STREAM_SWEEP_TIMEOUT: Duration = Duration::from_secs(2);
const RUYI_STREAM_SEND_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_PEER_RESPONSE_BYTES: usize = 64 * 1024;
const PEER_BEAM_PATH: &str = "/api/v1/beam";

fn peer_probe_port() -> u16 {
    #[cfg(debug_assertions)]
    if let Some(port) = std::env::var("CADUCEUS_RUYI_TEST_PEER_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
    {
        return port;
    }
    CADUCEUS_DEFAULT_PORT
}

#[derive(Clone, Deserialize, Serialize)]
struct RuyiLastUpdate {
    run_id: String,
    converged: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct RuyiRow {
    schema: String,
    mac: String,
    hostname: String,
    canonical_name: String,
    ipv4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caduceus_port: Option<u16>,
    #[serde(
        default,
        deserialize_with = "deserialize_services",
        skip_serializing_if = "Vec::is_empty"
    )]
    services: Vec<Value>,
    ipv4_source: Option<String>,
    profile: String,
    gui_face: Option<String>,
    caduceus_sha: String,
    env_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    harmonia_rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rustc_installed: Option<String>,
    harmonia_sha: String,
    syzygy_sha: Option<String>,
    #[serde(default)]
    stamp_sha: Option<String>,
    // Keep the complete seal projection; unknown additive fields cross unchanged.
    #[serde(default)]
    fire_seal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_identity: Option<Value>,
    #[serde(default)]
    last_seen: u64,
    last_update: RuyiLastUpdate,
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    stats: Option<Option<Value>>,
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    stats_signal: Option<String>,
}

#[derive(Clone, Serialize)]
struct RuyiSeat {
    mac: String,
    hostname: String,
    ipv4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv4_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<Option<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats_signal: Option<String>,
}

#[derive(Clone, Serialize)]
struct DiscoveredRuyiRow {
    schema: String,
    mac: String,
    hostname: String,
    canonical_name: String,
    ipv4: String,
    ipv4_source: String,
    profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gui_face: Option<String>,
    caduceus_sha: String,
    env_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rustc_version: Option<String>,
    harmonia_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    syzygy_sha: Option<String>,
    stamp_sha: Option<String>,
    fire_seal: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_identity: Option<Value>,
    last_seen: u64,
    last_update: Option<RuyiLastUpdate>,
    discovered_via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<Option<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats_signal: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(untagged)]
enum RuyiStaff {
    Announced(RuyiRow),
    Discovered(DiscoveredRuyiRow),
}

impl RuyiStaff {
    fn mac(&self) -> &str {
        match self {
            Self::Announced(row) => &row.mac,
            Self::Discovered(row) => &row.mac,
        }
    }

}

struct PeerReadback {
    hostname: String,
    canonical_name: String,
    stats: Option<Value>,
    stats_signal: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct RuyiListBody {
    schema: &'static str,
    ok: bool,
    service: &'static str,
    seat: RuyiSeat,
    staves: Vec<RuyiStaff>,
    perspectives: BTreeMap<String, Value>,
    trust: Vec<Value>,
    dns_unresolved: Vec<Value>,
}

impl RuyiListBody {
    #[cfg(leaf_notifications)]
    pub(crate) fn notification_projection(self) -> Value {
        let staves = self.staves.into_iter().map(|staff| match staff {
            RuyiStaff::Announced(row) => json!({
                "mac": row.mac,
                "ipv4": row.ipv4,
                "caduceus_port": row.caduceus_port,
                "hostname": row.hostname,
                "canonical_name": row.canonical_name,
                "services": row.services,
            }),
            RuyiStaff::Discovered(row) => json!({
                "mac": row.mac,
                "ipv4": row.ipv4,
                "caduceus_port": null,
                "hostname": row.hostname,
                "canonical_name": row.canonical_name,
                "services": null,
            }),
        }).collect::<Vec<_>>();
        json!({"ok": self.ok, "seat": self.seat, "staves": staves})
    }
}

fn error(
    status: StatusCode,
    signal: &'static str,
) -> (StatusCode, Json<crate::gate::ApiErrorBody>) {
    crate::gate::api_error_from("ruyi", CaduceusError::refusal(status, signal))
}

fn valid_mac(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 17
        && bytes.iter().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                *byte == b':'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_fire_seal(value: &Value) -> bool {
    let Some(seal) = value.as_object() else {
        return false;
    };
    let Some(band) = seal.get("band").and_then(Value::as_str) else {
        return false;
    };
    let Some(_licensee) = seal.get("licensee").and_then(Value::as_str) else {
        return false;
    };
    let Some(issued) = seal.get("issued").and_then(Value::as_str) else {
        return false;
    };
    valid_hex(band, 64) && chrono::DateTime::parse_from_rfc3339(issued).is_ok()
}

fn valid_release_identity(value: &Value) -> bool {
    let Some(identity) = value.as_object() else {
        return false;
    };
    identity.get("fire_seal_verified").is_some_and(Value::is_boolean)
        && identity.get("all_aligned").is_some_and(Value::is_boolean)
        && identity.get("profile").map_or(true, Value::is_string)
        && identity.get("binaries").and_then(Value::as_array).is_some_and(|binaries| {
            binaries.len() <= 16 && binaries.iter().all(|binary| {
                binary.as_object().is_some_and(|binary| {
                    binary.get("component").is_some_and(Value::is_string)
                        && binary.get("status").is_some_and(Value::is_string)
                })
            })
        })
}

fn valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_bounded_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= TEXT_MAX
}

fn valid_service_token(value: &str) -> bool {
    value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

// Announcements are optional facts, never a reason to refuse their owning row.
// Keep each accepted object's unknown fields alongside the fields we understand.
fn normalize_services(value: Value) -> Vec<Value> {
    let Value::Array(entries) = value else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter_map(|mut entry| {
            let service = entry.as_object_mut()?;
            if !service
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(valid_service_token)
                || !service
                    .get("protocol")
                    .and_then(Value::as_str)
                    .is_some_and(valid_service_token)
                || !service
                    .get("port")
                    .and_then(Value::as_u64)
                    .is_some_and(|port| (1..=65535).contains(&port))
                || !service
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| path.starts_with('/'))
                || service
                    .get("model")
                    .is_some_and(|model| !model.is_null() && !model.is_string())
            {
                return None;
            }
            service.entry("model").or_insert(Value::Null);
            Some(entry)
        })
        .collect()
}

fn deserialize_services<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Value>, D::Error> {
    Ok(normalize_services(Value::deserialize(deserializer)?))
}

fn normalize_row_services(row: &mut Value) {
    let Some(row) = row.as_object_mut() else {
        return;
    };
    let services = normalize_services(row.remove("services").unwrap_or(Value::Null));
    if !services.is_empty() {
        row.insert("services".to_owned(), Value::Array(services));
    }
}

fn valid_row(row: &RuyiRow, path_mac: &str) -> bool {
    row.schema == row_schema()
        && path_mac == row.mac
        && valid_mac(path_mac)
        && valid_hostname(&row.hostname)
        && crate::shared::seat_identity::resolver_target(&row.hostname).as_deref()
            == Some(row.canonical_name.as_str())
        && row.ipv4.parse::<Ipv4Addr>().is_ok()
        && row.caduceus_port.map_or(true, |port| port != 0)
        && valid_hostname(&row.profile)
        && row.gui_face.as_deref().map_or(true, |face| {
            crate::routes::profile_routes::RUYI_GUI_FACES.contains(&face)
        })
        && valid_hex(&row.caduceus_sha, 40)
        && valid_hex(&row.env_sha, 64)
        && valid_hex(&row.harmonia_sha, 40)
        && row
            .syzygy_sha
            .as_deref()
            .map_or(true, |sha| valid_hex(sha, 64))
        && row
            .stamp_sha
            .as_deref()
            .map_or(true, |sha| valid_hex(sha, 64))
        && row.fire_seal.as_ref().map_or(true, valid_fire_seal)
        && row.release_identity.as_ref().map_or(true, valid_release_identity)
        && valid_bounded_text(&row.last_update.run_id)
}

fn server_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn current_identity() -> crate::shared::seat_identity::SeatIdentity {
    let hostname = crate::shared::seat_identity::local_hostname();
    let dns_ipv4 = crate::shared::seat_identity::resolve_home_arpa_ipv4(&hostname);
    let bind_ipv4 = crate::shared::config::declared_bind()
        .ok()
        .and_then(|bind| match bind.ip() {
            std::net::IpAddr::V4(ipv4) => Some(ipv4),
            std::net::IpAddr::V6(_) => None,
        });
    crate::shared::seat_identity::current(dns_ipv4, bind_ipv4)
}

fn bounded_read(path: &FsPath) -> Option<String> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_PROJECTION_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn canonical_dns_name(value: &str) -> Option<(String, String)> {
    let name = value.trim().trim_end_matches('.').to_ascii_lowercase();
    let hostname = if name == "home.arpa" {
        "home"
    } else {
        let hostname = name.strip_suffix(".home.arpa")?;
        (hostname != "home").then_some(hostname)?
    };
    valid_hostname(hostname).then(|| {
        crate::shared::seat_identity::resolver_target(hostname)
            .map(|canonical_name| (canonical_name, hostname.to_owned()))
    })?
}

fn local_data_record(line: &str) -> Option<(String, String, Ipv4Addr)> {
    let (directive, remainder) = line.trim().split_once(':')?;
    if !directive.eq_ignore_ascii_case("local-data") {
        return None;
    }
    let remainder = remainder.trim();
    let record = if let Some(stripped) = remainder.strip_prefix('"') {
        stripped.split_once('"')?.0
    } else {
        remainder.split('#').next()?.trim()
    };
    let mut fields = record.split_whitespace();
    let name = fields.next()?;
    let mut record_type = fields.next()?;
    if record_type.eq_ignore_ascii_case("IN") {
        record_type = fields.next()?;
    }
    if !record_type.eq_ignore_ascii_case("A") {
        return None;
    }
    let ipv4 = fields.next()?.parse().ok()?;
    let (canonical_name, hostname) = canonical_dns_name(name)?;
    Some((canonical_name, hostname, ipv4))
}

fn unbound_records(root: &FsPath) -> Vec<(String, String, Ipv4Addr)> {
    let mut paths = Vec::new();
    let root_file = root.join("unbound.conf");
    if bounded_read(&root_file).is_some() {
        paths.push(root_file);
    }
    let directory = root.join("unbound.conf.d");
    let mut entries: Vec<_> = fs::read_dir(directory)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.flatten())
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "conf")
                && fs::symlink_metadata(entry.path())
                    .is_ok_and(|metadata| metadata.file_type().is_file())
        })
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    paths.extend(entries.into_iter().map(|entry| entry.path()));
    paths
        .into_iter()
        .flat_map(|path| bounded_read(&path).into_iter())
        .flat_map(|text| {
            text.lines()
                .filter_map(local_data_record)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn unbound_dns_view(root: &FsPath) -> Option<Vec<(String, String, Ipv4Addr)>> {
    let records = unbound_records(root);
    (!records.is_empty()).then_some(records)
}

fn unbound_ipv4_for_hostname(
    records: &[(String, String, Ipv4Addr)],
    hostname: &str,
) -> Option<Ipv4Addr> {
    let canonical_name = crate::shared::seat_identity::resolver_target(hostname)?;
    records.iter().find_map(|(name, dns_hostname, ipv4)| {
        (name == &canonical_name && dns_hostname == hostname).then_some(*ipv4)
    })
}

async fn fetch_peer(host: &str, port: u16, path: &str) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..count]);
        if response.len() > MAX_PEER_RESPONSE_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "ruyi peer response too large",
            ));
        }
    }
    Ok(response)
}

async fn post_peer(host: &str, port: u16, body: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;
    let headers = format!("POST /api/v1/ruyi/road HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 { break; }
        if response.len() + count > MAX_PEER_RESPONSE_BYTES {
            return Err(Error::new(ErrorKind::InvalidData, "ruyi peer response too large"));
        }
        response.extend_from_slice(&buffer[..count]);
    }
    Ok(response)
}

fn valid_peer_beam(response: &[u8]) -> bool {
    let Some(body_start) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let Ok(headers) = std::str::from_utf8(&response[..body_start]) else {
        return false;
    };
    let Some(status) = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
    else {
        return false;
    };
    if status != "200" {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(&response[body_start + 4..]) else {
        return false;
    };
    (leaf_schema::accepts("caduceus.beam.v1", &value)
        || leaf_schema::bound_http_reply(&value, PEER_BEAM_PATH))
        && value.get("ok").and_then(Value::as_bool) == Some(true)
        && value.get("service").and_then(Value::as_str) == Some("caduceus")
}

async fn probe_peer(row: RuyiRow, include_stats: bool) -> Option<(String, PeerReadback)> {
    let host = if row.ipv4.parse::<Ipv4Addr>().is_ok() {
        row.ipv4.as_str()
    } else {
        row.canonical_name.as_str()
    };
    let port = row.caduceus_port.unwrap_or_else(peer_probe_port);
    let deadline = Instant::now() + RUYI_PEER_TIMEOUT;
    let response = timeout_at(deadline, fetch_peer(host, port, PEER_BEAM_PATH))
        .await
        .ok()?
        .ok()?;
    if !valid_peer_beam(&response) {
        return None;
    }
    let beam = response_json_200(&response)?;
    // The seat-only query prevents a reciprocal roster sweep on newer peers;
    // older peers ignore it and return their ordinary roster within this deadline.
    let seat_target = "/api/v1/ruyi?seat=1";
    let seat_response = timeout_at(deadline, fetch_peer(host, port, seat_target))
        .await
        .ok()?
        .ok()?;
    let roster = response_json_200(&seat_response)?;
    if (roster.get("schema").and_then(Value::as_str) != Some(row_schema())
        && !leaf_schema::bound_http_reply(&roster, seat_target))
        || roster.get("ok").and_then(Value::as_bool) != Some(true)
        || roster.get("service").and_then(Value::as_str) != Some("caduceus")
    {
        return None;
    }
    let seat_mac = roster.pointer("/seat/mac")?.as_str()?;
    if seat_mac != "unknown" && normalized_mac(seat_mac).as_deref() != Some(row.mac.as_str()) {
        return None;
    }
    let hostname = beam
        .get("hostname")
        .and_then(Value::as_str)
        .filter(|hostname| !hostname.trim().is_empty())
        .unwrap_or(&row.hostname)
        .to_owned();
    let canonical_name = crate::shared::seat_identity::resolver_target(&hostname)?;
    let (stats, stats_signal) = if include_stats {
        fetch_peer_stats(host, port).await
    } else {
        (None, None)
    };
    Some((
        row.mac,
        PeerReadback {
            hostname,
            canonical_name,
            stats,
            stats_signal,
        },
    ))
}

fn stats_requested(uri: &axum::http::Uri) -> bool {
    uri.query()
        .is_some_and(|query| query.split('&').any(|part| part == "stats=1"))
}

fn stream_requested(uri: &axum::http::Uri) -> bool {
    uri.query()
        .is_some_and(|query| query.split('&').any(|part| part == "stream=1"))
}

const RUYI_STREAM_SCHEMA: &str = "caduceus.ruyi.stream.v1";

fn stream_event_line(sequence: &mut u64, event: &str, payload: Value) -> std::io::Result<Vec<u8>> {
    let sequence_value = *sequence;
    let next_sequence = sequence_value
        .checked_add(1)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "ruyi stream sequence exhausted"))?;
    let mut fields = payload.as_object().cloned().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidData,
            "ruyi stream event payload is not an object",
        )
    })?;
    fields.insert(
        "schema".to_owned(),
        Value::String(RUYI_STREAM_SCHEMA.to_owned()),
    );
    fields.insert("event".to_owned(), Value::String(event.to_owned()));
    fields.insert("sequence".to_owned(), Value::from(sequence_value));
    let mut line = serde_json::to_vec(&Value::Object(fields))
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    line.push(b'\n');
    *sequence = next_sequence;
    Ok(line)
}

fn stream_member_payload(staff: RuyiStaff, perspective: Option<&Value>) -> Value {
    json!({
        "member": staff,
        "perspective": perspective.cloned().unwrap_or(Value::Null),
    })
}

async fn fetch_peer_stats(host: &str, port: u16) -> (Option<Value>, Option<String>) {
    crate::stats::indicators::internet::fetch_peer_stats(host, port).await
}

fn local_stats() -> (Option<Value>, Option<String>) {
    match crate::stats::current()
        .ok()
        .and_then(|sample| serde_json::from_str::<Value>(&sample).ok())
        .filter(|value| {
            crate::routes::leaf_schema::accepts("caduceus.appliance.stats.sample.v1", value)
        })
    {
        Some(Value::Object(mut fields)) => {
            crate::shared::load_trace::stamp_receipt_fields(&mut fields, true, ("appliance", "stats"));
            (Some(Value::Object(fields)), None)
        }
        _ => (None, Some("unreachable".to_owned())),
    }
}

async fn local_stats_on_worker() -> (Option<Value>, Option<String>) {
    crate::gate::blocking_task("ruyi", local_stats).await
        .unwrap_or_else(|_| (None, Some("unreachable".to_owned())))
}

fn normalized_mac(value: &str) -> Option<String> {
    let compact = value.trim().replace('-', ":").to_ascii_lowercase();
    let parts: Vec<_> = compact.split(':').collect();
    (parts.len() == 6 && parts.iter().all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())))
        .then(|| parts.join(":"))
}

#[derive(Clone)]
struct KeaCandidate { mac: String, address: Ipv4Addr, hostname: String, fallback_hostname: Option<String> }

#[derive(serde::Deserialize)]
struct KeaRow {
    mac: String,
    ip: String,
    hostname: String,
}

type Candidates = BTreeMap<String, KeaCandidate>;
type DnsView = Vec<(String, String, Ipv4Addr)>;

fn merge_kea_candidates(
    leases: impl IntoIterator<Item = KeaRow>,
    reservations: impl IntoIterator<Item = KeaRow>,
) -> Candidates {
    use std::collections::btree_map::Entry;

    let mut candidates = Candidates::new();
    for lease in leases {
        if let (Some(mac), Ok(address)) = (normalized_mac(&lease.mac), lease.ip.parse()) {
            candidates.insert(
                mac.clone(),
                KeaCandidate {
                    mac,
                    address,
                    hostname: lease.hostname,
                    fallback_hostname: None,
                },
            );
        }
    }
    for reservation in reservations {
        if let (Some(mac), Ok(address)) = (normalized_mac(&reservation.mac), reservation.ip.parse()) {
            match candidates.entry(mac.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(KeaCandidate {
                        mac,
                        address,
                        hostname: reservation.hostname,
                        fallback_hostname: None,
                    });
                }
                Entry::Occupied(mut entry) => {
                    if valid_hostname(&reservation.hostname) {
                        entry.get_mut().fallback_hostname = Some(reservation.hostname);
                    }
                }
            }
        }
    }
    candidates
}

#[cfg(carapace_feature_kea)]
fn local_kea_candidates() -> Candidates {
    use crate::routes::native_kea_read::{read_leases, read_reservations};

    match (read_leases(), read_reservations()) {
        (Ok(leases), Ok(reservations)) => merge_kea_candidates(
            leases.into_iter().map(|row| KeaRow {
                mac: row.mac,
                ip: row.ip,
                hostname: row.hostname,
            }),
            reservations.into_iter().map(|row| KeaRow {
                mac: row.mac,
                ip: row.ip,
                hostname: row.hostname,
            }),
        ),
        _ => Candidates::new(),
    }
}

async fn gateway_read_payload(
    seat: (Ipv4Addr, u16),
    path: &'static str,
    budget: Duration,
) -> Option<Value> {
    let mut reply = gateway::get_json(seat, path, budget).await?;
    if (reply["schema"] != "caduceus.network.read.v1"
        && !leaf_schema::bound_http_reply(&reply, path))
        || reply["ok"] != true
        || reply["payload"]["ok"] != true
    {
        return None;
    }
    Some(reply["payload"].take())
}

async fn gateway_kea_rows(
    seat: (Ipv4Addr, u16),
    path: &'static str,
    actuator: &'static str,
    schema: &'static str,
    budget: Duration,
) -> Option<Vec<KeaRow>> {
    let mut reply = gateway::post_json(seat, path, budget).await?;
    if (reply["schema"] != "caduceus.network.read.v1"
        && !leaf_schema::bound_http_reply(&reply, path))
        || reply["ok"] != true
        || reply["payload"]["ok"] != true
    {
        return None;
    }
    let mut payload = reply["payload"].take();
    // Older native replies shared a schema; the actuator still names the door.
    if payload["actuator"] != actuator
        || (payload["schema"] != schema && payload["schema"] != "caduceus.staff.network.dhcp.v1")
    {
        return None;
    }
    serde_json::from_value(payload["result"].take()).ok()
}

async fn gateway_kea_candidates(seat: (Ipv4Addr, u16), budget: Duration) -> Candidates {
    let (leases, reservations) = tokio::join!(
        gateway_kea_rows(
            seat,
            "/api/v1/network/kea-dhcp/list-the-dhcp-leases-from-the-kea-lease-file",
            "network.dhcp.leases",
            "caduceus.network.dhcp.leases.v1",
            budget,
        ),
        gateway_kea_rows(
            seat,
            "/api/v1/network/kea-dhcp/list-the-dhcp-reservations-from-the-kea-configuration",
            "network.dhcp.reservations",
            "caduceus.network.dhcp.reservations.v1",
            budget,
        ),
    );
    match (leases, reservations) {
        (Some(leases), Some(reservations)) => merge_kea_candidates(leases, reservations),
        _ => Candidates::new(),
    }
}

async fn gateway_dns_view(seat: (Ipv4Addr, u16), budget: Duration) -> DnsView {
    let Some(payload) = gateway_read_payload(seat, "/api/v1/network/dns/read", budget).await else {
        return Vec::new();
    };
    let Some(devices) = payload.pointer("/result/devices").and_then(Value::as_array) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter_map(|device| {
            let (name, hostname) = canonical_dns_name(device["name"].as_str()?)?;
            let ipv4 = device["a"]
                .as_array()?
                .iter()
                .find_map(|value| value.as_str()?.parse().ok())?;
            Some((name, hostname, ipv4))
        })
        .collect()
}

async fn discovery_sources(
    stream_deadline: Option<Instant>,
) -> Result<(DnsView, Candidates), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let (dns, candidates, seat) = crate::gate::blocking_task("ruyi", || {
        let dns = if cfg!(carapace_feature_unbound) {
            unbound_records(&crate::shared::config::path("etc/unbound"))
        } else {
            Vec::new()
        };
        #[cfg(carapace_feature_kea)]
        let candidates = local_kea_candidates();
        #[cfg(not(carapace_feature_kea))]
        let candidates = Candidates::new();
        let seat = if cfg!(all(carapace_feature_kea, carapace_feature_unbound)) {
            None
        } else {
            gateway::resolve()
        };
        (dns, candidates, seat)
    })
    .await?;
    let Some(seat) = seat else {
        return Ok((dns, candidates));
    };

    // Leave time for the stream's existing peer sweep and first frame.
    let budget = stream_deadline.map_or(gateway::TIMEOUT, |deadline| {
        deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(RUYI_PEER_TIMEOUT + RUYI_STREAM_SEND_TIMEOUT)
    });
    Ok(tokio::join!(
        async {
            if cfg!(carapace_feature_unbound) {
                dns
            } else {
                gateway_dns_view(seat, budget).await
            }
        },
        async {
            if cfg!(carapace_feature_kea) {
                candidates
            } else {
                gateway_kea_candidates(seat, budget).await
            }
        },
    ))
}

async fn probe_candidate(
    candidate: KeaCandidate,
    dns: &[(String, String, Ipv4Addr)],
    peer_port: u16,
    include_stats: bool,
) -> Option<DiscoveredRuyiRow> {
    let host = candidate.address.to_string();
    let deadline = Instant::now() + RUYI_PEER_TIMEOUT;
    let beam_bytes = timeout(
        RUYI_PEER_TIMEOUT,
        fetch_peer(&host, peer_port, PEER_BEAM_PATH),
    )
    .await
    .ok()?
    .ok()?;
    if !valid_peer_beam(&beam_bytes) { return None; }
    let beam = response_json_200(&beam_bytes)?;
    let beam_hostname = beam
        .get("hostname")
        .and_then(Value::as_str)
        .filter(|hostname| !hostname.trim().is_empty())
        .map(str::to_owned);
    // Peer roster enrichment is optional. A valid beam already establishes a candidate;
    // cap both requests together so this sweep cannot consume two full peer timeouts.
    let seat_host = if beam_hostname.is_some() {
        None
    } else {
        let path = "/api/v1/ruyi";
        match deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => timeout(
                remaining,
                fetch_peer(&host, peer_port, path),
            )
                .await.ok().and_then(Result::ok).and_then(|bytes| response_json_200(&bytes))
                .filter(|roster| {
                    (leaf_schema::accepts_form(row_schema(), "roster", roster)
                        || leaf_schema::bound_http_reply(roster, path))
                        && roster.get("ok").and_then(Value::as_bool) == Some(true)
                        && roster.get("service").and_then(Value::as_str) == Some("caduceus")
                })
                .and_then(|roster| roster.get("seat").and_then(|seat| seat.get("hostname")).and_then(Value::as_str).map(str::to_owned)),
            _ => None,
        }
    };
    let hostname = beam_hostname
        .or_else(|| seat_host.filter(|name| valid_hostname(name)))
        .or_else(|| valid_hostname(&candidate.hostname).then(|| candidate.hostname.clone()))
        .or_else(|| candidate.fallback_hostname.filter(|name| valid_hostname(name)))?;
    let canonical_name = crate::shared::seat_identity::resolver_target(&hostname)?;
    let dns_hostname = hostname.trim().to_ascii_lowercase();
    let (ipv4, source) = unbound_ipv4_for_hostname(dns, &dns_hostname)
        .map(|ip| (ip, "dns"))
        .unwrap_or((candidate.address, "declared"));
    let profile = beam.get("profile")?.as_str()?.to_owned();
    let caduceus_sha = beam.get("caduceus_sha")?.as_str()?.to_owned();
    let env_sha = beam.get("env_sha")?.as_str()?.to_owned();
    let gui_face = beam.get("gui_face").and_then(Value::as_str).map(str::to_owned);
    let rustc_version = beam.get("rustc_version").and_then(Value::as_str).map(str::to_owned);
    let syzygy_sha = beam.get("syzygy_sha").and_then(Value::as_str).map(str::to_owned);
    let stamp_sha = beam.get("stamp_sha").and_then(Value::as_str).map(str::to_owned);
    let (stats, stats_signal) = if include_stats {
        fetch_peer_stats(&host, peer_port).await
    } else {
        (None, None)
    };
    Some(DiscoveredRuyiRow { schema: row_schema().to_owned(), mac: candidate.mac, hostname, canonical_name, ipv4: ipv4.to_string(), ipv4_source: source.to_owned(), profile, gui_face, caduceus_sha, env_sha, rustc_version, harmonia_sha: None, syzygy_sha, stamp_sha, fire_seal: None, release_identity: None, last_seen: server_now(), last_update: None, discovered_via: "lease-sweep".to_owned(), stats: include_stats.then_some(stats), stats_signal })
}

fn response_json_200(response: &[u8]) -> Option<Value> {
    let split = response.windows(4).position(|window| window == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&response[..split]).ok()?;
    if headers.lines().next()?.split_whitespace().nth(1)? != "200" { return None; }
    serde_json::from_slice(&response[split+4..]).ok()
}

async fn put(
    Path(path_mac): Path<String>,
    payload: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<RuyiRow>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let Json(value) =
        payload.map_err(|_| error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"))?;
    put_row(path_mac, value).await
}

pub(crate) async fn put_row(path_mac: String, mut value: Value) -> Result<(StatusCode, Json<RuyiRow>), (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    if !crate::routes::leaf_schema::accepts_form(row_schema(), "row", &value) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
    }
    if value.get("mac").and_then(Value::as_str) != Some(path_mac.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-mac-mismatch"));
    }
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
        if perspective["self"].get("mac").and_then(Value::as_str) != Some(path_mac.as_str()) {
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
        if !valid_row(&own_row, &path_mac) {
            return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
        }
    }
    let perspective_json = perspective.map(Value::to_string);
    let row: RuyiRow = serde_json::from_value(value)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"))?;
    if !valid_row(&row, &path_mac) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
    }
    let canonical_name = crate::shared::seat_identity::resolver_target(&row.hostname)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"))?;
    let row = crate::gate::blocking_task("ruyi", move || {
        let mut row = row;
        row.ipv4_source = Some("declared".to_owned());
        if let Some(dns_ipv4) = unbound_dns_view(&crate::shared::config::path("etc/unbound"))
            .and_then(|records| unbound_ipv4_for_hostname(&records, &row.hostname))
        {
            row.ipv4 = dns_ipv4.to_string();
            row.ipv4_source = Some("dns".to_owned());
        }
        row.canonical_name = canonical_name;
        row.last_seen = server_now();
        let row_json = serde_json::to_string(&row).map_err(|_| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "caduceus-ruyi-store-failed",
            )
        })?;
        crate::stats::ruyi_put(
            &row.mac,
            &row_json,
            row.last_seen as i64,
            perspective_json.as_deref(),
        )
        .map_err(|_| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "caduceus-ruyi-store-failed",
            )
        })?;
        Ok::<_, (StatusCode, Json<crate::gate::ApiErrorBody>)>(row)
    })
    .await??;
    #[cfg(leaf_notifications)]
    {
        match serde_json::to_value(&row) {
            Ok(notification_row) => {
                if let Err((_, signal)) = crate::routes::leaf_notifications::post_stave(notification_row.clone()).await {
                    crate::routes::leaf_notifications::record_stave_failure(Some(&notification_row), signal);
                }
            }
            Err(_) => crate::routes::leaf_notifications::record_stave_failure(None, "notification-state-unavailable"),
        }
        crate::routes::leaf_notifications::signal_child_portals().await;
    }
    Ok((StatusCode::OK, Json(row)))
}

async fn list(
    OriginalUri(uri): OriginalUri,
) -> Result<Response, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let seat = uri.query().is_some_and(|query| query.split('&').any(|part| part == "seat=1"));
    let include_stats = stats_requested(&uri);
    if !seat && include_stats && stream_requested(&uri) {
        return stream_list(include_stats, Instant::now() + RUYI_STREAM_SWEEP_TIMEOUT).await;
    }
    list_roster(seat, include_stats).await.map(|roster| Json(roster).into_response())
}

pub(crate) async fn list_roster(seat: bool, include_stats: bool) -> Result<RuyiListBody, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    // A peer may ask for the seat without recursively starting another sweep.
    if seat {
        let identity = crate::gate::blocking_task("ruyi", current_identity).await?;
        let beam = crate::routes::leaf_beam::beam_body().await?;
        let (stats, stats_signal) = if include_stats { local_stats_on_worker().await } else { (None, None) };
        return Ok(RuyiListBody {
            schema: row_schema(), ok: true, service: "caduceus",
            seat: RuyiSeat {
                mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()),
                hostname: beam.hostname.filter(|name| !name.trim().is_empty()).unwrap_or_else(|| "unknown".to_owned()),
                ipv4: identity.ipv4.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".to_owned()),
                ipv4_source: identity.ipv4_source.map(str::to_owned),
                stats: include_stats.then_some(stats), stats_signal,
            },
            staves: Vec::new(), perspectives: BTreeMap::new(), trust: Vec::new(), dns_unresolved: Vec::new(),
        });
    }
    let (announced, mut perspectives, mut received, identity) =
        crate::gate::blocking_task("ruyi", || {
            let stored = crate::stats::ruyi_snapshot().map_err(|_| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "caduceus-ruyi-store-failed",
                )
            })?;
            let mut announced = Vec::with_capacity(stored.rows.len());
            for (_, row_json, last_seen) in stored.rows {
                let value: Value = serde_json::from_str(&row_json).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                if !crate::routes::leaf_schema::accepts_form(row_schema(), "row", &value) {
                    return Err(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    ));
                }
                let mut row: RuyiRow = serde_json::from_value(value).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                row.last_seen = u64::try_from(last_seen).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                announced.push(row);
            }
            let mut perspectives = BTreeMap::new();
            let mut received = BTreeMap::new();
            for (mac, bytes, received_at) in stored.perspectives {
                let value = serde_json::from_str(&bytes).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                received.insert(
                    mac.clone(),
                    u64::try_from(received_at).map_err(|_| {
                        error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "caduceus-ruyi-row-invalid",
                        )
                    })?,
                );
                perspectives.insert(mac, value);
            }
            let identity = current_identity();
            Ok::<_, (StatusCode, Json<crate::gate::ApiErrorBody>)>(
                (announced, perspectives, received, identity),
            )
        })
        .await??;
    let self_mac = identity.mac.clone();
    let self_beam = crate::routes::leaf_beam::beam_body().await?;
    let self_beam_hostname = self_beam
        .hostname
        .filter(|hostname| !hostname.trim().is_empty());
    let (dns, mut candidates) = discovery_sources(None).await?;
    let dns = Arc::new(dns);
    let stored_macs: BTreeSet<_> = announced.iter().map(|row| row.mac.to_ascii_lowercase()).collect();
    candidates.retain(|mac, _| !stored_macs.contains(mac) && self_mac.as_deref() != Some(mac.as_str()));
    let mut staves: Vec<RuyiStaff> = announced.iter().cloned().map(RuyiStaff::Announced).collect();
    let local_row = self_mac
        .as_ref()
        .and_then(|mac| announced.iter().find(|row| &row.mac == mac));
    let local_seat_hostname = self_beam_hostname
        .or_else(|| local_row.map(|row| row.hostname.clone()));
    let mut live_names = BTreeMap::<String, (String, String)>::new();
    let mut answered = BTreeSet::new();
    if let (Some(row), Some(hostname)) = (local_row, local_seat_hostname.as_ref()) {
        if let Some(canonical_name) = crate::shared::seat_identity::resolver_target(hostname) {
            answered.insert(row.mac.clone());
            live_names.insert(row.mac.clone(), (hostname.clone(), canonical_name));
        }
    }
    let mut probes = JoinSet::new();
    for row in announced.iter().filter(|row| self_mac.as_deref() != Some(row.mac.as_str())).cloned() {
        probes.spawn(async move { (probe_peer(row, include_stats).await, None) });
    }
    let peer_port = peer_probe_port();
    for candidate in candidates.into_values() {
        let dns = Arc::clone(&dns);
        probes.spawn(async move { (None, probe_candidate(candidate, &dns, peer_port, include_stats).await) });
    }
    let mut peer_stats = BTreeMap::<String, (Option<Value>, Option<String>)>::new();
    while let Some(result) = probes.join_next().await {
        if let Ok((stored_result, discovered_result)) = result {
            if let Some((mac, peer)) = stored_result {
                answered.insert(mac.clone());
                live_names.insert(mac.clone(), (peer.hostname, peer.canonical_name));
                peer_stats.insert(mac, (peer.stats, peer.stats_signal));
            }
            if let Some(row) = discovered_result { answered.insert(row.mac.clone()); staves.push(RuyiStaff::Discovered(row)); }
        }
    }
    for staff in &mut staves {
        if let RuyiStaff::Announced(row) = staff {
            if let Some((hostname, canonical_name)) = live_names.remove(&row.mac) {
                row.hostname = hostname;
                row.canonical_name = canonical_name;
            }
        }
    }
    if include_stats {
        for staff in &mut staves {
            if let RuyiStaff::Announced(row) = staff {
                if let Some((stats, stats_signal)) = peer_stats.remove(&row.mac) {
                    row.stats = Some(stats);
                    row.stats_signal = stats_signal;
                }
            }
        }
    }
    staves.retain(|row| matches!(row, RuyiStaff::Discovered(_)) || answered.contains(row.mac()));
    perspectives.retain(|mac, _| answered.contains(mac));
    received.retain(|mac, _| answered.contains(mac));
    let discovered_macs: BTreeSet<_> = staves.iter().filter_map(|staff| match staff { RuyiStaff::Discovered(row) => Some(row.mac.clone()), _ => None }).collect();
    let trust_rows: Vec<_> = staves
        .iter()
        .map(|staff| match staff {
            RuyiStaff::Announced(row) => TrustRow {
                mac: row.mac.clone(),
                caduceus_sha: row.caduceus_sha.clone(),
                env_sha: row.env_sha.clone(),
                syzygy_sha: row.syzygy_sha.clone(),
                stamp_sha: row.stamp_sha.clone(),
                last_seen: row.last_seen,
            },
            RuyiStaff::Discovered(row) => TrustRow {
                mac: row.mac.clone(),
                caduceus_sha: row.caduceus_sha.clone(),
                env_sha: row.env_sha.clone(),
                syzygy_sha: row.syzygy_sha.clone(),
                stamp_sha: row.stamp_sha.clone(),
                last_seen: row.last_seen,
            },
        })
        .collect();
    let mut trust = derive_trust(&trust_rows, &perspectives, &received, &discovered_macs);
    trust.extend(derive_stamp_trust(
        &trust_rows,
        &perspectives,
        &received,
        &discovered_macs,
    ));
    let dns_unresolved = if !dns.is_empty() { staves.iter().filter_map(|staff| {
        let value = match staff { RuyiStaff::Announced(row) => (row.mac.as_str(), row.hostname.as_str(), row.canonical_name.as_str(), row.ipv4.as_str(), row.ipv4_source.as_deref()), RuyiStaff::Discovered(row) => (row.mac.as_str(), row.hostname.as_str(), row.canonical_name.as_str(), row.ipv4.as_str(), Some(row.ipv4_source.as_str())) };
        (value.4 == Some("declared")).then(|| json!({"mac":value.0,"hostname":value.1,"canonical_name":value.2,"ipv4":value.3}))
    }).collect() } else { Vec::new() };
    let (seat_stats, seat_stats_signal) = if include_stats { local_stats_on_worker().await } else { (None, None) };
    Ok(RuyiListBody { schema: row_schema(), ok: true, service: "caduceus", seat: RuyiSeat {
        mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()), hostname: local_seat_hostname.unwrap_or_else(|| "unknown".to_owned()),
        ipv4: identity.ipv4.map(|ipv4| ipv4.to_string()).unwrap_or_else(|| "unknown".to_owned()), ipv4_source: identity.ipv4_source.map(str::to_owned),
        stats: include_stats.then_some(seat_stats), stats_signal: seat_stats_signal,
    }, staves, perspectives, trust, dns_unresolved })
}

fn stream_terminal_frame(sequence: u64, signal: &'static str) -> Option<Vec<u8>> {
    let mut sequence = sequence;
    stream_event_line(&mut sequence, "failed", json!({"signal": signal})).ok()
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum StreamSendFailure {
    Closed,
    SweepTimeout,
    BackpressureTimeout,
}

async fn send_stream_frame(
    sender: &mpsc::Sender<Vec<u8>>,
    frame: Vec<u8>,
    deadline: Instant,
) -> Result<(), StreamSendFailure> {
    let permit = match sender.try_reserve() {
        Ok(permit) => permit,
        Err(mpsc::error::TrySendError::Closed(_)) => return Err(StreamSendFailure::Closed),
        Err(mpsc::error::TrySendError::Full(_)) => {
            let send_deadline = std::cmp::min(deadline, Instant::now() + RUYI_STREAM_SEND_TIMEOUT);
            match timeout_at(send_deadline, sender.reserve()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return Err(StreamSendFailure::Closed),
                Err(_) if Instant::now() >= deadline => {
                    return Err(StreamSendFailure::SweepTimeout)
                }
                Err(_) => return Err(StreamSendFailure::BackpressureTimeout),
            }
        }
    };
    if Instant::now() >= deadline {
        return Err(StreamSendFailure::SweepTimeout);
    }
    permit.send(frame);
    Ok(())
}

fn store_stream_terminal(slot: &Arc<Mutex<Option<Vec<u8>>>>, sequence: u64, signal: &'static str) {
    if let (Some(frame), Ok(mut terminal)) = (stream_terminal_frame(sequence, signal), slot.lock())
    {
        *terminal = Some(frame);
    }
}

async fn stream_list(
    include_stats: bool,
    deadline: Instant,
) -> Result<Response, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let (announced, mut perspectives, mut received, identity) =
        crate::gate::blocking_task("ruyi", || {
            let stored = crate::stats::ruyi_snapshot().map_err(|_| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "caduceus-ruyi-store-failed",
                )
            })?;
            let mut announced = Vec::with_capacity(stored.rows.len());
            for (_, row_json, last_seen) in stored.rows {
                let value: Value = serde_json::from_str(&row_json).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                if !crate::routes::leaf_schema::accepts_form(row_schema(), "row", &value) {
                    return Err(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    ));
                }
                let mut row: RuyiRow = serde_json::from_value(value).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                row.last_seen = u64::try_from(last_seen).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                announced.push(row);
            }
            let mut perspectives = BTreeMap::new();
            let mut received = BTreeMap::new();
            for (mac, bytes, received_at) in stored.perspectives {
                let value: Value = serde_json::from_str(&bytes).map_err(|_| {
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "caduceus-ruyi-row-invalid",
                    )
                })?;
                received.insert(
                    mac.clone(),
                    u64::try_from(received_at).map_err(|_| {
                        error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "caduceus-ruyi-row-invalid",
                        )
                    })?,
                );
                perspectives.insert(mac, value);
            }
            let identity = current_identity();
            Ok::<_, (StatusCode, Json<crate::gate::ApiErrorBody>)>(
                (announced, perspectives, received, identity),
            )
        })
        .await??;
    let self_mac = identity.mac.clone();
    let self_beam = crate::routes::leaf_beam::beam_body().await?;
    let self_beam_hostname = self_beam
        .hostname
        .filter(|hostname| !hostname.trim().is_empty());
    let (dns, mut candidates) = discovery_sources(Some(deadline)).await?;
    let dns = Arc::new(dns);
    let stored_macs: BTreeSet<_> = announced
        .iter()
        .map(|row| row.mac.to_ascii_lowercase())
        .collect();
    candidates
        .retain(|mac, _| !stored_macs.contains(mac) && self_mac.as_deref() != Some(mac.as_str()));
    let candidates = candidates.into_values().collect::<Vec<_>>();
    let local_row = self_mac
        .as_ref()
        .and_then(|mac| announced.iter().find(|row| &row.mac == mac));
    let local_seat_hostname =
        self_beam_hostname.or_else(|| local_row.map(|row| row.hostname.clone()));
    let (seat_stats, seat_stats_signal) = if include_stats {
        local_stats_on_worker().await
    } else {
        (None, None)
    };
    let seat = RuyiSeat {
        mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()),
        hostname: local_seat_hostname
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        ipv4: identity
            .ipv4
            .map(|ipv4| ipv4.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        ipv4_source: identity.ipv4_source.map(str::to_owned),
        stats: include_stats.then_some(seat_stats.clone()),
        stats_signal: seat_stats_signal.clone(),
    };
    let mut begin_payload = json!({
        "snapshot_at": server_now(),
        "seat": seat.clone(),
    });
    if let Some(perspective) = self_mac.as_ref().and_then(|mac| perspectives.get(mac)) {
        begin_payload["perspective"] = perspective.clone();
    }

    let (sender, mut receiver) = mpsc::channel(1);
    let terminal = Arc::new(Mutex::new(None));
    let producer_terminal = Arc::clone(&terminal);
    let producer = tokio::spawn(async move {
        let mut sequence = 0u64;
        macro_rules! emit_failure {
            ($signal:expr) => {{
                let mut next_sequence = sequence;
                if let Ok(frame) = stream_event_line(
                    &mut next_sequence,
                    "failed",
                    json!({"signal": $signal}),
                ) {
                    match send_stream_frame(&sender, frame, deadline).await {
                        Ok(()) => {},
                        Err(StreamSendFailure::Closed) => return,
                        Err(StreamSendFailure::SweepTimeout) => {
                            store_stream_terminal(&producer_terminal, sequence, "sweep-timeout");
                            return;
                        }
                        Err(StreamSendFailure::BackpressureTimeout) => {
                            store_stream_terminal(
                                &producer_terminal,
                                sequence,
                                "backpressure-timeout",
                            );
                            return;
                        }
                    }
                }
                return;
            }};
        }
        macro_rules! emit_event {
            ($event:expr, $payload:expr $(, $advance:ident)?) => {{
                let mut next_sequence = sequence;
                match stream_event_line(&mut next_sequence, $event, $payload) {
                    Ok(frame) => match send_stream_frame(&sender, frame, deadline).await {
                        Ok(()) => { $( $advance = next_sequence; )? },
                        Err(StreamSendFailure::Closed) => return,
                        Err(StreamSendFailure::SweepTimeout) => {
                            store_stream_terminal(&producer_terminal, sequence, "sweep-timeout");
                            return;
                        }
                        Err(StreamSendFailure::BackpressureTimeout) => {
                            store_stream_terminal(
                                &producer_terminal,
                                sequence,
                                "backpressure-timeout",
                            );
                            return;
                        }
                    },
                    Err(_) => emit_failure!("serialization-failed"),
                }
            }};
        }

        emit_event!("begin", begin_payload, sequence);

        let mut staves: Vec<RuyiStaff> = announced
            .iter()
            .cloned()
            .map(RuyiStaff::Announced)
            .collect();
        let mut live_names = BTreeMap::<String, (String, String)>::new();
        let mut answered = BTreeSet::new();
        if let (Some(row), Some(hostname)) = (
            self_mac
                .as_ref()
                .and_then(|mac| announced.iter().find(|row| &row.mac == mac)),
            local_seat_hostname.as_ref(),
        ) {
            if let Some(canonical_name) = crate::shared::seat_identity::resolver_target(hostname) {
                answered.insert(row.mac.clone());
                live_names.insert(row.mac.clone(), (hostname.clone(), canonical_name));
            }
        }

        let mut probes = JoinSet::new();
        for row in announced
            .iter()
            .filter(|row| self_mac.as_deref() != Some(row.mac.as_str()))
            .cloned()
        {
            probes.spawn(async move { (probe_peer(row, include_stats).await, None) });
        }
        let peer_port = peer_probe_port();
        for candidate in candidates {
            let dns = Arc::clone(&dns);
            probes.spawn(async move {
                (
                    None,
                    probe_candidate(candidate, &dns, peer_port, include_stats).await,
                )
            });
        }
        let mut peer_stats = BTreeMap::<String, (Option<Value>, Option<String>)>::new();
        loop {
            let joined = match timeout_at(deadline, probes.join_next()).await {
                Ok(joined) => joined,
                Err(_) => {
                    probes.abort_all();
                    drop(probes);
                    emit_failure!("sweep-timeout");
                }
            };
            let Some(result) = joined else { break };
            let (stored_result, discovered_result) = match result {
                Ok(result) => result,
                Err(_) => {
                    probes.abort_all();
                    drop(probes);
                    emit_failure!("probe-task-failed");
                }
            };
            if let Some((mac, peer)) = stored_result {
                answered.insert(mac.clone());
                peer_stats.insert(mac.clone(), (peer.stats.clone(), peer.stats_signal.clone()));
                let Some(mut observed) = announced.iter().find(|row| row.mac == mac).cloned()
                else {
                    probes.abort_all();
                    drop(probes);
                    emit_failure!("probe-result-unmatched");
                };
                observed.hostname = peer.hostname.clone();
                observed.canonical_name = peer.canonical_name.clone();
                if include_stats {
                    observed.stats = Some(peer.stats.clone());
                    observed.stats_signal = peer.stats_signal.clone();
                }
                live_names.insert(mac.clone(), (peer.hostname, peer.canonical_name));
                let payload =
                    stream_member_payload(RuyiStaff::Announced(observed), perspectives.get(&mac));
                emit_event!("member", payload, sequence);
            }
            if let Some(row) = discovered_result {
                let mac = row.mac.clone();
                answered.insert(mac.clone());
                let payload = stream_member_payload(
                    RuyiStaff::Discovered(row.clone()),
                    perspectives.get(&mac),
                );
                emit_event!("member", payload, sequence);
                staves.push(RuyiStaff::Discovered(row));
            }
        }

        for staff in &mut staves {
            if let RuyiStaff::Announced(row) = staff {
                if let Some((hostname, canonical_name)) = live_names.remove(&row.mac) {
                    row.hostname = hostname;
                    row.canonical_name = canonical_name;
                }
            }
        }
        if include_stats {
            for staff in &mut staves {
                if let RuyiStaff::Announced(row) = staff {
                    if let Some((stats, stats_signal)) = peer_stats.remove(&row.mac) {
                        row.stats = Some(stats);
                        row.stats_signal = stats_signal;
                    }
                }
            }
        }
        staves
            .retain(|row| matches!(row, RuyiStaff::Discovered(_)) || answered.contains(row.mac()));
        perspectives.retain(|mac, _| answered.contains(mac));
        received.retain(|mac, _| answered.contains(mac));
        let discovered_macs: BTreeSet<_> = staves
            .iter()
            .filter_map(|staff| match staff {
                RuyiStaff::Discovered(row) => Some(row.mac.clone()),
                _ => None,
            })
            .collect();
        let trust_rows: Vec<_> = staves
            .iter()
            .map(|staff| match staff {
                RuyiStaff::Announced(row) => TrustRow {
                    mac: row.mac.clone(),
                    caduceus_sha: row.caduceus_sha.clone(),
                    env_sha: row.env_sha.clone(),
                    syzygy_sha: row.syzygy_sha.clone(),
                    stamp_sha: row.stamp_sha.clone(),
                    last_seen: row.last_seen,
                },
                RuyiStaff::Discovered(row) => TrustRow {
                    mac: row.mac.clone(),
                    caduceus_sha: row.caduceus_sha.clone(),
                    env_sha: row.env_sha.clone(),
                    syzygy_sha: row.syzygy_sha.clone(),
                    stamp_sha: row.stamp_sha.clone(),
                    last_seen: row.last_seen,
                },
            })
            .collect();
        let mut trust = derive_trust(&trust_rows, &perspectives, &received, &discovered_macs);
        trust.extend(derive_stamp_trust(
            &trust_rows,
            &perspectives,
            &received,
            &discovered_macs,
        ));
        let dns_unresolved = if !dns.is_empty() {
            staves
                .iter()
                .filter_map(|staff| {
                    let value = match staff {
                        RuyiStaff::Announced(row) => (
                            row.mac.as_str(),
                            row.hostname.as_str(),
                            row.canonical_name.as_str(),
                            row.ipv4.as_str(),
                            row.ipv4_source.as_deref(),
                        ),
                        RuyiStaff::Discovered(row) => (
                            row.mac.as_str(),
                            row.hostname.as_str(),
                            row.canonical_name.as_str(),
                            row.ipv4.as_str(),
                            Some(row.ipv4_source.as_str()),
                        ),
                    };
                    (value.4 == Some("declared")).then(|| {
                        json!({
                            "mac": value.0,
                            "hostname": value.1,
                            "canonical_name": value.2,
                            "ipv4": value.3,
                        })
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut final_seat = seat;
        if include_stats {
            let (stats, stats_signal) = local_stats_on_worker().await;
            final_seat.stats = Some(stats);
            final_seat.stats_signal = stats_signal;
        }
        let roster = match serde_json::to_value(RuyiListBody {
            schema: row_schema(),
            ok: true,
            service: "caduceus",
            seat: final_seat,
            staves,
            perspectives,
            trust,
            dns_unresolved,
        }) {
            Ok(roster) => roster,
            Err(_) => emit_failure!("serialization-failed"),
        };
        emit_event!("complete", json!({"roster": roster}));
    });
    let producer_guard = AbortOnDrop(producer);
    let stream = async_stream::stream! {
        let _producer_guard = producer_guard;
        while let Some(frame) = receiver.recv().await {
            yield Ok::<Bytes, Error>(Bytes::from(frame));
        }
        if let Some(frame) = terminal.lock().ok().and_then(|mut slot| slot.take()) {
            yield Ok::<Bytes, Error>(Bytes::from(frame));
        }
    };
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    Ok(response)
}

struct TrustRow {
    mac: String,
    caduceus_sha: String,
    env_sha: String,
    syzygy_sha: Option<String>,
    stamp_sha: Option<String>,
    last_seen: u64,
}

fn agrees(target: &TrustRow, evidence: &Value) -> bool {
    match target.syzygy_sha.as_deref() {
        Some(sha) => evidence.get("syzygy_sha").and_then(Value::as_str) == Some(sha),
        None => evidence.get("beam_pair").is_some_and(|pair| {
            pair.get("caduceus_sha").and_then(Value::as_str) == Some(target.caduceus_sha.as_str())
                && pair.get("env_sha").and_then(Value::as_str) == Some(target.env_sha.as_str())
        }),
    }
}

fn stamp_agrees(stamp_sha: &str, evidence: &Value) -> bool {
    evidence.get("stamp_sha").and_then(Value::as_str) == Some(stamp_sha)
}

/// Trust is a projection of the registered roster, never a second stored roster.
/// A body's own row attests itself; seen[target] supplies its peer attestations.
fn derive_trust(
    staves: &[TrustRow],
    perspectives: &BTreeMap<String, Value>,
    received: &BTreeMap<String, u64>,
    discovered: &BTreeSet<String>,
) -> Vec<Value> {
    staves
        .iter()
        .map(|target| {
            let mut witnesses = if discovered.contains(&target.mac) { BTreeSet::new() } else { BTreeSet::from([target.mac.clone()]) };
            let mut first_seen = target.last_seen;
            let mut last_seen = target.last_seen;
            let mut last_event = target.last_seen;
            for witness in staves {
                let Some(perspective) = perspectives.get(&witness.mac) else {
                    continue;
                };
                let fallback = perspective
                    .get("written_at")
                    .and_then(Value::as_u64)
                    .or_else(|| received.get(&witness.mac).copied())
                    .unwrap_or(witness.last_seen);
                let Some(peer) = perspective
                    .get("seen")
                    .and_then(|seen| seen.get(&target.mac))
                else {
                    continue;
                };
                // Malformed optional observations remain raw but cannot become attestations.
                if peer.get("mac").and_then(Value::as_str) != Some(target.mac.as_str()) {
                    continue;
                }
                let at = peer
                    .get("last_checked_in_at")
                    .and_then(Value::as_u64)
                    .unwrap_or(fallback);
                last_event = last_event.max(at);
                if agrees(target, peer) {
                    witnesses.insert(witness.mac.clone());
                    first_seen = first_seen.min(at);
                    last_seen = last_seen.max(at);
                }
            }
            json!({"mac":target.mac,"syzygy_sha":target.syzygy_sha,
            "beam_pair":{"caduceus_sha":target.caduceus_sha,"env_sha":target.env_sha},
            "agree":witnesses.len(),"of":staves.len(),"witnesses":witnesses,
            "first_seen":first_seen,"last_seen":last_seen,"last_event":last_event})
        })
        .collect()
}

fn derive_stamp_trust(
    staves: &[TrustRow],
    perspectives: &BTreeMap<String, Value>,
    received: &BTreeMap<String, u64>,
    discovered: &BTreeSet<String>,
) -> Vec<Value> {
    staves
        .iter()
        .filter_map(|target| {
            let stamp_sha = target.stamp_sha.as_deref()?;
            let mut witnesses = if discovered.contains(&target.mac) {
                BTreeSet::new()
            } else {
                BTreeSet::from([target.mac.clone()])
            };
            let mut first_seen = target.last_seen;
            let mut last_seen = target.last_seen;
            let mut last_event = target.last_seen;
            for witness in staves {
                let Some(perspective) = perspectives.get(&witness.mac) else {
                    continue;
                };
                let fallback = perspective
                    .get("written_at")
                    .and_then(Value::as_u64)
                    .or_else(|| received.get(&witness.mac).copied())
                    .unwrap_or(witness.last_seen);
                let Some(peer) = perspective
                    .get("seen")
                    .and_then(|seen| seen.get(&target.mac))
                else {
                    continue;
                };
                if peer.get("mac").and_then(Value::as_str) != Some(target.mac.as_str()) {
                    continue;
                }
                let at = peer
                    .get("last_checked_in_at")
                    .and_then(Value::as_u64)
                    .unwrap_or(fallback);
                last_event = last_event.max(at);
                if stamp_agrees(stamp_sha, peer) {
                    witnesses.insert(witness.mac.clone());
                    first_seen = first_seen.min(at);
                    last_seen = last_seen.max(at);
                }
            }
            Some(json!({"mac":target.mac,"kind":"stamp","stamp_sha":stamp_sha,
            "agree":witnesses.len(),"of":staves.len(),"witnesses":witnesses,
            "first_seen":first_seen,"last_seen":last_seen,"last_event":last_event}))
        })
        .collect()
}

pub(crate) fn local_syzygy() -> Result<Option<String>, String> {
    let Some(mac) = current_identity().mac else {
        return Ok(None);
    };
    let Some(row) = crate::stats::ruyi_row(&mac)? else {
        return Ok(None);
    };
    let row: RuyiRow =
        serde_json::from_str(&row).map_err(|_| "caduceus-ruyi-row-invalid".to_owned())?;
    Ok(row.syzygy_sha)
}

pub(crate) fn local_stamp_sha() -> Result<Option<String>, String> {
    let Some(mac) = current_identity().mac else {
        return Ok(None);
    };
    let Some(row) = crate::stats::ruyi_row(&mac)? else {
        return Ok(None);
    };
    let row: RuyiRow =
        serde_json::from_str(&row).map_err(|_| "caduceus-ruyi-row-invalid".to_owned())?;
    Ok(row.stamp_sha)
}

async fn remove(
    Path(mac): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    remove_row(mac).await
}

pub(crate) async fn remove_row(mac: String) -> Result<Json<Value>, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let started = Instant::now();
    if !valid_mac(&mac) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
    }
    crate::gate::blocking_task("ruyi", move || {
        crate::stats::ruyi_delete(&mac)
            .map_err(|_| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "caduceus-ruyi-store-failed",
                )
            })?
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "caduceus-ruyi-row-absent"))?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Err(error) = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "organ": "ruyi",
            "kind": "deed",
            "correlation_id": mac.clone(),
            "ok": true,
            "message": "ruyi removal",
            "attributes_redacted": {
                "who": "caduceus",
                "verb": "remove",
                "target": "ruyi",
                "outcome": "success",
                "duration_ms": duration_ms,
                "signal": "none"
            }
        })) {
            let signal = error.split(':').next().unwrap_or("hyalos-reflection-failed");
            let _ = writeln!(
                std::io::stderr().lock(),
                "hyalos-deed-failed ruyi/remove: {signal}"
            );
        }
        Ok::<_, (StatusCode, Json<crate::gate::ApiErrorBody>)>(Json(json!({
            "schema":row_schema(),"ok":true,"removed":mac
        })))
    })
    .await?
}

pub fn register(router: axum::Router) -> axum::Router {
    router
        .route("/api/v1/ruyi/road", axum::routing::get(road::get).post(road::post_http))
        .route("/api/v1/ruyi/:mac", axum::routing::put(put).delete(remove))
        .route("/api/v1/ruyi", axum::routing::get(list))
}
