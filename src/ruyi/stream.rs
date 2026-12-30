use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, ErrorKind},
    sync::{Arc, Mutex},
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{timeout_at, Duration, Instant},
};

use super::peers::{
    discovery_sources, local_stats_on_worker, peer_probe_port, probe_candidate, probe_peer,
};
use super::perspectives::load_snapshot;
use super::roster::{server_now, RuyiListBody, RuyiSeat, RuyiStaff};
use super::trust::derive;
use super::Failure;
use crate::protocol::schema::row_schema;

pub(crate) const RUYI_STREAM_SWEEP_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const RUYI_STREAM_SEND_TIMEOUT: Duration = Duration::from_millis(500);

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

pub(crate) async fn stream_roster(
    include_stats: bool,
    deadline: Instant,
) -> Result<impl futures_util::Stream<Item = std::io::Result<Vec<u8>>>, Failure> {
    let (announced, mut perspectives, mut received, identity) = load_snapshot().await?;
    let self_mac = identity.mac.clone();
    let (self_beam_hostname, self_beam) = super::beam::beam_body().await?.into_roster_parts();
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
    let local_seat_hostname = self_beam_hostname
        .filter(|hostname| !hostname.trim().is_empty())
        .or_else(|| local_row.map(|row| row.hostname.clone()));
    let (seat_stats, seat_stats_signal) = if include_stats {
        local_stats_on_worker().await
    } else {
        (None, None)
    };
    let seat = RuyiSeat {
        mac: identity.mac.unwrap_or_else(|| "unknown".to_owned()),
        hostname: local_seat_hostname.unwrap_or_else(|| "unknown".to_owned()),
        ipv4: identity
            .ipv4
            .map(|ipv4| ipv4.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        ipv4_source: identity.ipv4_source.map(str::to_owned),
        stats: include_stats.then_some(seat_stats),
        stats_signal: seat_stats_signal,
    };
    let local_row = local_row.and_then(|row| {
        row.observe_local(
            &seat.hostname,
            &self_beam,
            seat.stats.clone(),
            seat.stats_signal.clone(),
        )
    });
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

        let mut observed = BTreeMap::new();
        if let Some(row) = local_row {
            let payload = stream_member_payload(
                RuyiStaff::Announced(row.clone()),
                perspectives.get(&row.mac),
            );
            emit_event!("member", payload, sequence);
            observed.insert(row.mac.clone(), row);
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
        let mut discovered = Vec::new();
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
            if let Some((row, peer)) = stored_result {
                let row = row.observe_peer(peer, include_stats);
                let payload = stream_member_payload(
                    RuyiStaff::Announced(row.clone()),
                    perspectives.get(&row.mac),
                );
                emit_event!("member", payload, sequence);
                observed.insert(row.mac.clone(), row);
            }
            if let Some(row) = discovered_result {
                let payload = stream_member_payload(
                    RuyiStaff::Discovered(row.clone()),
                    perspectives.get(&row.mac),
                );
                emit_event!("member", payload, sequence);
                discovered.push(row);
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
        let roster = match serde_json::to_value(RuyiListBody {
            schema: row_schema(),
            ok: true,
            service: "caduceus",
            seat,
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
            yield Ok::<Vec<u8>, Error>(frame);
        }
        if let Some(frame) = terminal.lock().ok().and_then(|mut slot| slot.take()) {
            yield Ok::<Vec<u8>, Error>(frame);
        }
    };
    Ok(stream)
}
