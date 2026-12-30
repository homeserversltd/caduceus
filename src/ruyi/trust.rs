use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use super::roster::{RuyiRow, RuyiStaff};

pub(super) fn derive(
    staves: &[RuyiStaff],
    announced: &[RuyiRow],
    perspectives: &BTreeMap<String, Value>,
    received: &BTreeMap<String, u64>,
) -> Vec<Value> {
    // Keep the persisted announcement separate from the live response row.
    let announced: BTreeMap<_, _> = announced
        .iter()
        .map(|row| (row.mac.as_str(), row))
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
                beam_self_agrees: announced.get(row.mac.as_str()).is_some_and(|stored| {
                    stored.syzygy_sha == row.syzygy_sha
                        && stored.caduceus_sha == row.caduceus_sha
                        && stored.env_sha == row.env_sha
                }),
                stamp_self_agrees: announced
                    .get(row.mac.as_str())
                    .is_some_and(|stored| stored.stamp_sha == row.stamp_sha),
            },
            RuyiStaff::Discovered(row) => TrustRow {
                mac: row.mac.clone(),
                caduceus_sha: row.caduceus_sha.clone(),
                env_sha: row.env_sha.clone(),
                syzygy_sha: row.syzygy_sha.clone(),
                stamp_sha: row.stamp_sha.clone(),
                last_seen: row.last_seen,
                beam_self_agrees: false,
                stamp_self_agrees: false,
            },
        })
        .collect();
    let mut trust = derive_trust(&trust_rows, perspectives, received);
    trust.extend(derive_stamp_trust(&trust_rows, perspectives, received));
    trust
}

struct TrustRow {
    mac: String,
    caduceus_sha: String,
    env_sha: String,
    syzygy_sha: Option<String>,
    stamp_sha: Option<String>,
    last_seen: u64,
    beam_self_agrees: bool,
    stamp_self_agrees: bool,
}

fn beam_pair_agrees(target: &TrustRow, evidence: &Value) -> bool {
    evidence.get("beam_pair").is_some_and(|pair| {
        pair.get("caduceus_sha").and_then(Value::as_str) == Some(target.caduceus_sha.as_str())
            && pair.get("env_sha").and_then(Value::as_str) == Some(target.env_sha.as_str())
    })
}

fn agrees(target: &TrustRow, evidence: &Value) -> bool {
    match target.syzygy_sha.as_deref() {
        Some(sha) => {
            evidence.get("syzygy_sha").and_then(Value::as_str) == Some(sha)
                && (evidence.get("beam_pair").is_none() || beam_pair_agrees(target, evidence))
        }
        None => beam_pair_agrees(target, evidence),
    }
}

fn stamp_agrees(stamp_sha: &str, evidence: &Value) -> bool {
    evidence.get("stamp_sha").and_then(Value::as_str) == Some(stamp_sha)
}

/// Trust is a projection of the registered roster, never a second stored roster.
/// Self-attestation requires a perspective and an announcement matching the live row.
fn derive_trust(
    staves: &[TrustRow],
    perspectives: &BTreeMap<String, Value>,
    received: &BTreeMap<String, u64>,
) -> Vec<Value> {
    staves
        .iter()
        .map(|target| {
            let mut witnesses = BTreeSet::new();
            if target.beam_self_agrees && perspectives.contains_key(&target.mac) {
                witnesses.insert(target.mac.clone());
            }
            let mut first_seen = target.last_seen;
            let mut last_seen = target.last_seen;
            let mut last_event = target.last_seen;
            for witness in staves {
                if witness.mac == target.mac {
                    continue;
                }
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
) -> Vec<Value> {
    staves
        .iter()
        .filter_map(|target| {
            let stamp_sha = target.stamp_sha.as_deref()?;
            let mut witnesses = BTreeSet::new();
            if target.stamp_self_agrees && perspectives.contains_key(&target.mac) {
                witnesses.insert(target.mac.clone());
            }
            let mut first_seen = target.last_seen;
            let mut last_seen = target.last_seen;
            let mut last_event = target.last_seen;
            for witness in staves {
                if witness.mac == target.mac {
                    continue;
                }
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
            Some(
                json!({"mac":target.mac,"kind":"stamp","stamp_sha":stamp_sha,
            "agree":witnesses.len(),"of":staves.len(),"witnesses":witnesses,
            "first_seen":first_seen,"last_seen":last_seen,"last_event":last_event}),
            )
        })
        .collect()
}
