use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Error, ErrorKind},
    net::Ipv4Addr,
    path::Path as FsPath,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, timeout_at, Duration, Instant},
};

use super::roster::{server_now, valid_hostname, RuyiLastUpdate, RuyiRow};
use super::stream::RUYI_STREAM_SEND_TIMEOUT;
use super::{gateway, Failure};
use crate::protocol::schema::{self, row_schema};

const MAX_PROJECTION_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Serialize)]
pub(super) struct DiscoveredRuyiRow {
    schema: String,
    pub(super) mac: String,
    pub(super) hostname: String,
    pub(super) canonical_name: String,
    pub(super) ipv4: String,
    pub(super) ipv4_source: String,
    profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gui_face: Option<String>,
    pub(super) caduceus_sha: String,
    pub(super) env_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rustc_version: Option<String>,
    harmonia_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) syzygy_sha: Option<String>,
    pub(super) stamp_sha: Option<String>,
    fire_seal: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_identity: Option<Value>,
    pub(super) last_seen: u64,
    last_update: Option<RuyiLastUpdate>,
    discovered_via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<Option<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats_signal: Option<String>,
}

pub(super) struct BeamOverlay {
    pub(super) caduceus_sha: Option<String>,
    pub(super) env_sha: Option<String>,
    pub(super) rustc_version: Option<String>,
    pub(super) profile: Option<String>,
    pub(super) gui_face: Option<String>,
    pub(super) syzygy_sha: Option<String>,
    pub(super) stamp_sha: Option<String>,
}

impl BeamOverlay {
    fn from_json(beam: &Value) -> Self {
        let text = |key: &str| beam.get(key).and_then(Value::as_str).map(str::to_owned);
        Self {
            caduceus_sha: text("caduceus_sha"),
            env_sha: text("env_sha"),
            rustc_version: text("rustc_version"),
            profile: text("profile"),
            gui_face: text("gui_face"),
            syzygy_sha: text("syzygy_sha"),
            stamp_sha: text("stamp_sha"),
        }
    }
}

pub(super) struct PeerReadback {
    pub(super) hostname: String,
    pub(super) canonical_name: String,
    pub(super) beam: BeamOverlay,
    pub(super) stats: Option<Value>,
    pub(super) stats_signal: Option<String>,
}

const CADUCEUS_DEFAULT_PORT: u16 = 8787;
pub(crate) const RUYI_PEER_TIMEOUT: Duration = Duration::from_millis(500);

pub(crate) const MAX_PEER_RESPONSE_BYTES: usize = 64 * 1024;
pub(crate) const PEER_BEAM_PATH: &str = "/api/v1/beam";

pub(crate) fn peer_probe_port() -> u16 {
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
    if record_type.bytes().all(|byte| byte.is_ascii_digit()) {
        record_type = fields.next()?;
    }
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

pub(super) fn unbound_dns_view(root: &FsPath) -> Option<Vec<(String, String, Ipv4Addr)>> {
    let records = unbound_records(root);
    (!records.is_empty()).then_some(records)
}

pub(super) fn unbound_ipv4_for_hostname(
    records: &[(String, String, Ipv4Addr)],
    hostname: &str,
) -> Option<Ipv4Addr> {
    let canonical_name = crate::shared::seat_identity::resolver_target(hostname)?;
    records.iter().find_map(|(name, dns_hostname, ipv4)| {
        (name == &canonical_name && dns_hostname == hostname).then_some(*ipv4)
    })
}

pub(crate) async fn fetch_peer(host: &str, port: u16, path: &str) -> std::io::Result<Vec<u8>> {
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

pub(crate) async fn post_peer(host: &str, port: u16, body: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;
    let headers = format!("POST /api/v1/ruyi/road HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        if response.len() + count > MAX_PEER_RESPONSE_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "ruyi peer response too large",
            ));
        }
        response.extend_from_slice(&buffer[..count]);
    }
    Ok(response)
}

pub(crate) fn valid_peer_beam(response: &[u8]) -> bool {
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
    (schema::accepts("caduceus.beam.v1", &value)
        || schema::bound_http_reply(&value, PEER_BEAM_PATH))
        && value.get("ok").and_then(Value::as_bool) == Some(true)
        && value.get("service").and_then(Value::as_str) == Some("caduceus")
}

pub(super) async fn probe_peer(
    mut row: RuyiRow,
    lease_ip: Option<Ipv4Addr>,
    include_stats: bool,
) -> Option<(RuyiRow, PeerReadback)> {
    let port = row.caduceus_port.unwrap_or_else(peer_probe_port);
    let started = Instant::now();
    let deadline = started + RUYI_PEER_TIMEOUT;
    let stored_ip = row.ipv4.parse::<Ipv4Addr>().ok();
    if let Some(ip) = lease_ip.filter(|ip| Some(*ip) != stored_ip) {
        let host = ip.to_string();
        // Reserve part of the existing peer budget for the stored address if the lease stalls.
        let lease_deadline = started + RUYI_PEER_TIMEOUT / 2;
        if let Some(mut peer) = probe_peer_at(&row, &host, port, lease_deadline).await {
            if include_stats {
                (peer.stats, peer.stats_signal) =
                    fetch_peer_stats_before(&host, port, deadline).await;
            }
            row.ipv4 = host;
            // The answering lease address did not come from the stored DNS projection.
            row.ipv4_source = Some("declared".to_owned());
            return Some((row, peer));
        }
    }
    let host = if stored_ip.is_some() {
        row.ipv4.as_str()
    } else {
        row.canonical_name.as_str()
    };
    let mut peer = probe_peer_at(&row, host, port, deadline).await?;
    if include_stats {
        (peer.stats, peer.stats_signal) = fetch_peer_stats_before(host, port, deadline).await;
    }
    Some((row, peer))
}

async fn probe_peer_at(
    row: &RuyiRow,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Option<PeerReadback> {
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
        && !schema::bound_http_reply(&roster, seat_target))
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
    Some(PeerReadback {
        hostname,
        canonical_name,
        beam: BeamOverlay::from_json(&beam),
        stats: None,
        stats_signal: None,
    })
}

pub(crate) async fn fetch_peer_stats(host: &str, port: u16) -> (Option<Value>, Option<String>) {
    crate::stats::indicators::internet::fetch_peer_stats(host, port).await
}

async fn fetch_peer_stats_before(
    host: &str,
    port: u16,
    deadline: Instant,
) -> (Option<Value>, Option<String>) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return (None, Some("timeout".to_owned()));
    }
    timeout_at(
        deadline,
        crate::stats::indicators::internet::fetch_peer_stats_with_timeout(host, port, remaining),
    )
    .await
    .unwrap_or_else(|_| (None, Some("timeout".to_owned())))
}

fn local_stats() -> (Option<Value>, Option<String>) {
    match crate::stats::current()
        .ok()
        .and_then(|sample| serde_json::from_str::<Value>(&sample).ok())
        .filter(|value| {
            crate::protocol::schema::accepts("caduceus.appliance.stats.sample.v1", value)
        }) {
        Some(Value::Object(mut fields)) => {
            crate::shared::load_trace::stamp_receipt_fields(
                &mut fields,
                true,
                ("appliance", "stats"),
            );
            (Some(Value::Object(fields)), None)
        }
        _ => (None, Some("unreachable".to_owned())),
    }
}

pub(crate) async fn local_stats_on_worker() -> (Option<Value>, Option<String>) {
    crate::gate::blocking_task("ruyi", local_stats)
        .await
        .unwrap_or_else(|_| (None, Some("unreachable".to_owned())))
}

pub(crate) fn normalized_mac(value: &str) -> Option<String> {
    let compact = value.trim().replace('-', ":").to_ascii_lowercase();
    let parts: Vec<_> = compact.split(':').collect();
    (parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())))
    .then(|| parts.join(":"))
}

#[derive(Clone)]
pub(crate) struct KeaCandidate {
    mac: String,
    pub(crate) address: Ipv4Addr,
    from_lease: bool,
    pub(crate) hostname: String,
    pub(crate) fallback_hostname: Option<String>,
}

#[derive(serde::Deserialize)]
struct KeaRow {
    mac: String,
    ip: String,
    hostname: String,
}

pub(super) type Candidates = BTreeMap<String, KeaCandidate>;
pub(super) type DnsView = Vec<(String, String, Ipv4Addr)>;

pub(super) fn split_stored_leases(
    candidates: &mut Candidates,
    announced: &[RuyiRow],
    self_mac: Option<&str>,
) -> BTreeMap<String, Ipv4Addr> {
    let stored_macs: BTreeSet<_> = announced.iter().map(|row| row.mac.as_str()).collect();
    let mut stored_leases = BTreeMap::new();
    candidates.retain(|mac, candidate| {
        if Some(mac.as_str()) == self_mac {
            return false;
        }
        if stored_macs.contains(mac.as_str()) {
            if candidate.from_lease {
                stored_leases.insert(mac.clone(), candidate.address);
            }
            return false;
        }
        true
    });
    stored_leases
}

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
                    from_lease: true,
                    hostname: lease.hostname,
                    fallback_hostname: None,
                },
            );
        }
    }
    for reservation in reservations {
        if let (Some(mac), Ok(address)) = (normalized_mac(&reservation.mac), reservation.ip.parse())
        {
            match candidates.entry(mac.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(KeaCandidate {
                        mac,
                        address,
                        from_lease: false,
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
pub(crate) fn local_kea_candidates() -> Candidates {
    use crate::shared::native_kea_read::read_leases_and_reservations;

    match read_leases_and_reservations() {
        Ok((leases, reservations)) => merge_kea_candidates(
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
        && !schema::bound_http_reply(&reply, path))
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
        && !schema::bound_http_reply(&reply, path))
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

pub(crate) async fn gateway_kea_candidates(seat: (Ipv4Addr, u16), budget: Duration) -> Candidates {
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
    merge_kea_candidates(leases.unwrap_or_default(), reservations.unwrap_or_default())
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

pub(super) async fn discovery_sources(
    stream_deadline: Option<Instant>,
) -> Result<(DnsView, Candidates), Failure> {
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

pub(super) async fn probe_candidate(
    candidate: KeaCandidate,
    dns: &[(String, String, Ipv4Addr)],
    peer_port: u16,
    include_stats: bool,
) -> Option<DiscoveredRuyiRow> {
    let host = candidate.address.to_string();
    let deadline = Instant::now() + RUYI_PEER_TIMEOUT;
    let beam_bytes = timeout_at(deadline, fetch_peer(&host, peer_port, PEER_BEAM_PATH))
        .await
        .ok()?
        .ok()?;
    if !valid_peer_beam(&beam_bytes) {
        return None;
    }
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
        let path = "/api/v1/ruyi?seat=1";
        match deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => {
                timeout(remaining, fetch_peer(&host, peer_port, path))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .and_then(|bytes| response_json_200(&bytes))
                    .filter(|roster| {
                        (schema::accepts_form(row_schema(), "roster", roster)
                            || schema::bound_http_reply(roster, path))
                            && roster.get("ok").and_then(Value::as_bool) == Some(true)
                            && roster.get("service").and_then(Value::as_str) == Some("caduceus")
                    })
                    .and_then(|roster| {
                        roster
                            .get("seat")
                            .and_then(|seat| seat.get("hostname"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
            }
            _ => None,
        }
    };
    let hostname = beam_hostname
        .or_else(|| seat_host.filter(|name| valid_hostname(name)))
        .or_else(|| valid_hostname(&candidate.hostname).then(|| candidate.hostname.clone()))
        .or_else(|| {
            candidate
                .fallback_hostname
                .filter(|name| valid_hostname(name))
        })?;
    let canonical_name = crate::shared::seat_identity::resolver_target(&hostname)?;
    let dns_hostname = hostname.trim().to_ascii_lowercase();
    let (ipv4, source) = unbound_ipv4_for_hostname(dns, &dns_hostname)
        .map(|ip| (ip, "dns"))
        .unwrap_or((candidate.address, "declared"));
    let profile = beam.get("profile")?.as_str()?.to_owned();
    let caduceus_sha = beam.get("caduceus_sha")?.as_str()?.to_owned();
    let env_sha = beam.get("env_sha")?.as_str()?.to_owned();
    let gui_face = beam
        .get("gui_face")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let rustc_version = beam
        .get("rustc_version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let syzygy_sha = beam
        .get("syzygy_sha")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let stamp_sha = beam
        .get("stamp_sha")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let (stats, stats_signal) = if include_stats {
        fetch_peer_stats_before(&host, peer_port, deadline).await
    } else {
        (None, None)
    };
    Some(DiscoveredRuyiRow {
        schema: row_schema().to_owned(),
        mac: candidate.mac,
        hostname,
        canonical_name,
        ipv4: ipv4.to_string(),
        ipv4_source: source.to_owned(),
        profile,
        gui_face,
        caduceus_sha,
        env_sha,
        rustc_version,
        harmonia_sha: None,
        syzygy_sha,
        stamp_sha,
        fire_seal: None,
        release_identity: None,
        last_seen: server_now(),
        last_update: None,
        discovered_via: "lease-sweep".to_owned(),
        stats: include_stats.then_some(stats),
        stats_signal,
    })
}

pub(crate) fn response_json_200(response: &[u8]) -> Option<Value> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&response[..split]).ok()?;
    if headers.lines().next()?.split_whitespace().nth(1)? != "200" {
        return None;
    }
    serde_json::from_slice(&response[split + 4..]).ok()
}
