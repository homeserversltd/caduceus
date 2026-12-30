use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    net::Ipv4Addr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{task::JoinSet, time::Instant};

use super::peers::{
    discovery_sources, local_stats_on_worker, peer_probe_port, probe_candidate, probe_peer,
    unbound_dns_view, unbound_ipv4_for_hostname, BeamOverlay, DiscoveredRuyiRow, PeerReadback,
};
use super::perspectives::{load_snapshot, validated_perspective};
use super::trust::derive;
use super::{error, Failure};
use crate::protocol::schema::row_schema;

const TEXT_MAX: usize = 64;

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct RuyiLastUpdate {
    run_id: String,
    converged: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct RuyiRow {
    schema: String,
    pub(crate) mac: String,
    pub(crate) hostname: String,
    pub(super) canonical_name: String,
    pub(crate) ipv4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) caduceus_port: Option<u16>,
    #[serde(
        default,
        deserialize_with = "deserialize_services",
        skip_serializing_if = "Vec::is_empty"
    )]
    services: Vec<Value>,
    pub(super) ipv4_source: Option<String>,
    profile: String,
    gui_face: Option<String>,
    pub(super) caduceus_sha: String,
    pub(super) env_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    harmonia_rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rustc_installed: Option<String>,
    harmonia_sha: String,
    pub(super) syzygy_sha: Option<String>,
    #[serde(default)]
    pub(super) stamp_sha: Option<String>,
    // Keep the complete seal projection; unknown additive fields cross unchanged.
    #[serde(default)]
    fire_seal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_identity: Option<Value>,
    #[serde(default)]
    pub(crate) last_seen: u64,
    last_update: RuyiLastUpdate,
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub(super) stats: Option<Option<Value>>,
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub(super) stats_signal: Option<String>,
}

impl RuyiRow {
    pub(super) fn apply_live_beam(&mut self, overlay: &BeamOverlay) {
        if let Some(sha) = overlay
            .caduceus_sha
            .as_ref()
            .filter(|sha| valid_hex(sha, 40))
        {
            self.caduceus_sha.clone_from(sha);
        }
        if let Some(sha) = overlay.env_sha.as_ref().filter(|sha| valid_hex(sha, 64)) {
            self.env_sha.clone_from(sha);
        }
        if let Some(version) = overlay
            .rustc_version
            .as_ref()
            .filter(|version| !version.is_empty() && version.as_str() != "unset")
        {
            self.rustc_version = Some(version.clone());
        }
        if let Some(profile) = overlay
            .profile
            .as_ref()
            .filter(|profile| valid_hostname(profile))
        {
            self.profile.clone_from(profile);
        }
        if let Some(face) = overlay
            .gui_face
            .as_ref()
            .filter(|face| crate::protocol::profile_routes::RUYI_GUI_FACES.contains(&face.as_str()))
        {
            self.gui_face = Some(face.clone());
        }
        // A satellite may have announced to the gateway but not to its own store.
        if let Some(sha) = overlay.syzygy_sha.as_ref().filter(|sha| valid_hex(sha, 64)) {
            self.syzygy_sha = Some(sha.clone());
        }
        if let Some(sha) = overlay.stamp_sha.as_ref().filter(|sha| valid_hex(sha, 64)) {
            self.stamp_sha = Some(sha.clone());
        }
    }

    pub(super) fn observe_peer(mut self, peer: PeerReadback, include_stats: bool) -> Self {
        self.hostname = peer.hostname;
        self.canonical_name = peer.canonical_name;
        self.apply_live_beam(&peer.beam);
        if include_stats {
            self.stats = Some(peer.stats);
            self.stats_signal = peer.stats_signal;
        }
        self
    }

    pub(super) fn observe_local(
        &self,
        hostname: &str,
        beam: &BeamOverlay,
        stats: Option<Option<Value>>,
        stats_signal: Option<String>,
    ) -> Option<Self> {
        let canonical_name = crate::shared::seat_identity::resolver_target(hostname)?;
        let mut row = self.clone();
        row.hostname = hostname.to_owned();
        row.canonical_name = canonical_name;
        row.apply_live_beam(beam);
        row.stats = stats;
        row.stats_signal = stats_signal;
        Some(row)
    }
}

#[derive(Clone, Serialize)]
pub(super) struct RuyiSeat {
    pub(super) mac: String,
    pub(super) hostname: String,
    pub(super) ipv4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ipv4_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stats: Option<Option<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stats_signal: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(untagged)]
pub(super) enum RuyiStaff {
    Announced(RuyiRow),
    Discovered(DiscoveredRuyiRow),
}

impl RuyiStaff {
    pub(super) fn mac(&self) -> &str {
        match self {
            Self::Announced(row) => &row.mac,
            Self::Discovered(row) => &row.mac,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct RuyiListBody {
    pub(super) schema: &'static str,
    pub(super) ok: bool,
    pub(super) service: &'static str,
    pub(super) seat: RuyiSeat,
    pub(super) staves: Vec<RuyiStaff>,
    pub(super) perspectives: BTreeMap<String, Value>,
    pub(super) trust: Vec<Value>,
    pub(super) dns_unresolved: Vec<Value>,
}

impl RuyiListBody {
    #[cfg(leaf_notifications)]
    pub(crate) fn notification_projection(self) -> Value {
        let staves = self
            .staves
            .into_iter()
            .map(|staff| match staff {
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
            })
            .collect::<Vec<_>>();
        json!({"ok": self.ok, "seat": self.seat, "staves": staves})
    }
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
    identity
        .get("fire_seal_verified")
        .is_some_and(Value::is_boolean)
        && identity.get("all_aligned").is_some_and(Value::is_boolean)
        && identity.get("profile").map_or(true, Value::is_string)
        && identity
            .get("binaries")
            .and_then(Value::as_array)
            .is_some_and(|binaries| {
                binaries.len() <= 16
                    && binaries.iter().all(|binary| {
                        binary.as_object().is_some_and(|binary| {
                            binary.get("component").is_some_and(Value::is_string)
                                && binary.get("status").is_some_and(Value::is_string)
                        })
                    })
            })
}

pub(crate) fn valid_hostname(value: &str) -> bool {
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
pub(super) fn normalize_services(value: Value) -> Vec<Value> {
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

pub(super) fn valid_row(row: &RuyiRow, path_mac: &str) -> bool {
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
            crate::protocol::profile_routes::RUYI_GUI_FACES.contains(&face)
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
        && row
            .release_identity
            .as_ref()
            .map_or(true, valid_release_identity)
        && valid_bounded_text(&row.last_update.run_id)
}

pub(super) fn server_now() -> u64 {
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

pub(crate) async fn put_row(path_mac: String, mut value: Value) -> Result<RuyiRow, Failure> {
    if !crate::protocol::schema::accepts_form(row_schema(), "row", &value) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
    }
    if value.get("mac").and_then(Value::as_str) != Some(path_mac.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-mac-mismatch"));
    }
    let perspective_json = validated_perspective(&path_mac, &mut value)?;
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
        Ok::<_, Failure>(row)
    })
    .await??;
    #[cfg(leaf_notifications)]
    {
        match serde_json::to_value(&row) {
            Ok(notification_row) => {
                if let Err((_, signal)) =
                    crate::gate::notifications::post_stave(notification_row.clone()).await
                {
                    crate::gate::notifications::record_stave_failure(
                        Some(&notification_row),
                        signal,
                    );
                }
            }
            Err(_) => crate::gate::notifications::record_stave_failure(
                None,
                "notification-state-unavailable",
            ),
        }
        crate::gate::notifications::signal_child_portals().await;
    }
    Ok(row)
}

pub(crate) async fn list_roster(seat: bool, include_stats: bool) -> Result<RuyiListBody, Failure> {
    // A peer may ask for the seat without recursively starting another sweep.
    if seat {
        let identity = crate::gate::blocking_task("ruyi", current_identity).await?;
        let beam = crate::ruyi::beam::beam_body().await?;
        let (stats, stats_signal) = if include_stats {
            local_stats_on_worker().await
        } else {
            (None, None)
        };
        return Ok(RuyiListBody {
            schema: row_schema(),
            ok: true,
            service: "caduceus",
            seat: RuyiSeat {
                mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()),
                hostname: beam
                    .hostname
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| "unknown".to_owned()),
                ipv4: identity
                    .ipv4
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "unknown".to_owned()),
                ipv4_source: identity.ipv4_source.map(str::to_owned),
                stats: include_stats.then_some(stats),
                stats_signal,
            },
            staves: Vec::new(),
            perspectives: BTreeMap::new(),
            trust: Vec::new(),
            dns_unresolved: Vec::new(),
        });
    }
    let (announced, mut perspectives, mut received, identity) = load_snapshot().await?;
    let self_mac = identity.mac.clone();
    let (self_beam_hostname, self_beam) = super::beam::beam_body().await?.into_roster_parts();
    let (dns, mut candidates) = discovery_sources(None).await?;
    let dns = Arc::new(dns);
    let stored_macs: BTreeSet<_> = announced
        .iter()
        .map(|row| row.mac.to_ascii_lowercase())
        .collect();
    candidates
        .retain(|mac, _| !stored_macs.contains(mac) && self_mac.as_deref() != Some(mac.as_str()));
    let local_row = self_mac
        .as_ref()
        .and_then(|mac| announced.iter().find(|row| &row.mac == mac));
    let local_seat_hostname = self_beam_hostname
        .filter(|hostname| !hostname.trim().is_empty())
        .or_else(|| local_row.map(|row| row.hostname.clone()));
    let (seat_stats, seat_stats_signal) = if include_stats {
        local_stats_on_worker().await
    } else {
        (None, None)
    };
    let seat_stats = include_stats.then_some(seat_stats);
    let mut observed = BTreeMap::new();
    if let (Some(row), Some(hostname)) = (local_row, local_seat_hostname.as_ref()) {
        if let Some(row) = row.observe_local(
            hostname,
            &self_beam,
            seat_stats.clone(),
            seat_stats_signal.clone(),
        ) {
            observed.insert(row.mac.clone(), row);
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
    for candidate in candidates.into_values() {
        let dns = Arc::clone(&dns);
        probes.spawn(async move {
            (
                None,
                probe_candidate(candidate, &dns, peer_port, include_stats).await,
            )
        });
    }
    let mut discovered = Vec::new();
    while let Some(result) = probes.join_next().await {
        if let Ok((stored_result, discovered_result)) = result {
            if let Some((row, peer)) = stored_result {
                observed.insert(row.mac.clone(), row.observe_peer(peer, include_stats));
            }
            if let Some(row) = discovered_result {
                discovered.push(row);
            }
        }
    }
    let staves: Vec<_> = announced
        .iter()
        .filter_map(|row| observed.remove(&row.mac).map(RuyiStaff::Announced))
        .chain(discovered.into_iter().map(RuyiStaff::Discovered))
        .collect();
    let answered: BTreeSet<_> = staves.iter().map(RuyiStaff::mac).collect();
    perspectives.retain(|mac, _| answered.contains(mac.as_str()));
    received.retain(|mac, _| answered.contains(mac.as_str()));
    let trust = derive(&staves, &announced, &perspectives, &received);
    let dns_unresolved = if !dns.is_empty() {
        staves.iter().filter_map(|staff| {
        let value = match staff { RuyiStaff::Announced(row) => (row.mac.as_str(), row.hostname.as_str(), row.canonical_name.as_str(), row.ipv4.as_str(), row.ipv4_source.as_deref()), RuyiStaff::Discovered(row) => (row.mac.as_str(), row.hostname.as_str(), row.canonical_name.as_str(), row.ipv4.as_str(), Some(row.ipv4_source.as_str())) };
        (value.4 == Some("declared")).then(|| json!({"mac":value.0,"hostname":value.1,"canonical_name":value.2,"ipv4":value.3}))
    }).collect()
    } else {
        Vec::new()
    };
    Ok(RuyiListBody {
        schema: row_schema(),
        ok: true,
        service: "caduceus",
        seat: RuyiSeat {
            mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()),
            hostname: local_seat_hostname.unwrap_or_else(|| "unknown".to_owned()),
            ipv4: identity
                .ipv4
                .map(|ipv4| ipv4.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            ipv4_source: identity.ipv4_source.map(str::to_owned),
            stats: seat_stats,
            stats_signal: seat_stats_signal,
        },
        staves,
        perspectives,
        trust,
        dns_unresolved,
    })
}

pub(crate) fn local_syzygy() -> Result<Option<String>, String> {
    let Some(mac) = current_identity().mac else {
        return Ok(None);
    };
    let Some(row) = crate::stats::ruyi_row(&mac)? else {
        return Ok(None);
    };
    Ok(serde_json::from_str::<RuyiRow>(&row)
        .ok()
        .and_then(|row| row.syzygy_sha))
}

pub(crate) fn local_stamp_sha() -> Result<Option<String>, String> {
    let Some(mac) = current_identity().mac else {
        return Ok(None);
    };
    let Some(row) = crate::stats::ruyi_row(&mac)? else {
        return Ok(None);
    };
    Ok(serde_json::from_str::<RuyiRow>(&row)
        .ok()
        .and_then(|row| row.stamp_sha))
}

pub(crate) async fn remove_row(mac: String) -> Result<Value, Failure> {
    let started = Instant::now();
    if !valid_mac(&mac) {
        return Err(error(StatusCode::BAD_REQUEST, "caduceus-ruyi-row-invalid"));
    }
    crate::gate::blocking_task("ruyi", move || {
        let removed = crate::stats::ruyi_delete(&mac)
            .map_err(|_| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "caduceus-ruyi-store-failed",
                )
            })?;
        if !removed {
            return Err(error(StatusCode::NOT_FOUND, "caduceus-ruyi-row-absent"));
        }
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
            let signal = error
                .split(':')
                .next()
                .unwrap_or("hyalos-reflection-failed");
            let _ = writeln!(
                std::io::stderr().lock(),
                "hyalos-deed-failed ruyi/remove: {signal}"
            );
        }
        Ok::<_, Failure>(json!({
            "schema":row_schema(),"ok":true,"removed":mac
        }))
    })
    .await?
}
