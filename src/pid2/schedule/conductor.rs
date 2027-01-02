//! The HomeServer's bounded, sequential backup night.
use crate::protocol::receipt_fields::ReceiptFields;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
mod composition {
    use super::*;
    use std::{future::Future, pin::Pin, sync::OnceLock};
    use axum::{http::StatusCode, Json};

    pub(crate) struct ConductorPair {
        pub mac: String,
        pub hostname: String,
        pub inlet_name: Option<String>,
        pub has_backup_drive: bool,
    }

    type RoadResult = Result<(StatusCode, Json<Value>), (StatusCode, Json<crate::gate::ApiErrorBody>)>;
    type PullResult = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
    pub(crate) struct ConductorPorts {
        pub(crate) pairs: fn() -> Result<Vec<ConductorPair>, String>,
        pub(crate) pull: fn(String, Option<String>, Instant) -> PullResult,
        pub(crate) road_post: fn(Value) -> Pin<Box<dyn Future<Output = RoadResult> + Send>>,
    }

    pub(super) static PORTS: OnceLock<ConductorPorts> = OnceLock::new();

    pub(crate) fn install_conductor(ports: ConductorPorts) {
        let _ = PORTS.set(ports);
    }
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(crate) use composition::{install_conductor, ConductorPair, ConductorPorts};
#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
use composition::PORTS;

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
fn ports() -> Result<&'static ConductorPorts, String> {
    PORTS.get().ok_or_else(|| "backup-pair-unavailable".to_owned())
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(super) use crate::protocol::backup_road::BOX_SYNC_PUSH_LIMIT as COLLECT_LIMIT;
#[cfg(not(all(leaf_storage_backup_pair, leaf_ruyi)))]
pub(super) const COLLECT_LIMIT: Duration = Duration::ZERO;

// External diagnostics are projected to a bounded signal, never an error body.
fn signal(value: Option<&str>, fallback: &'static str, secret: Option<&str>) -> String {
    value
        .filter(|s| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && *s != "none"
                && !secret.is_some_and(|pin| !pin.is_empty() && s.contains(pin))
        })
        .unwrap_or(fallback)
        .to_owned()
}

pub(super) fn export(deadline: Instant) -> Option<String> {
    let left = remaining(deadline);
    if left.is_zero() {
        return Some("no-time-remaining".into());
    }
    match crate::gate::snake::schedule_crossing(
        "storage/backup/forgejo/nas-export",
        &json!({"wait":true}),
        left,
    ) {
        Ok(answer) => {
            let payload = answer.get("receiptPayload").unwrap_or(&Value::Null);
            if answer["ok"] == true && payload["ok"] == true && payload["status"] == "done" {
                None
            } else {
                Some(signal(
                    payload.receipt_signal(),
                    "forgejo-nas-export-run-failed",
                    None,
                ))
            }
        }
        Err(_) => Some("forgejo-nas-export-run-failed".into()),
    }
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
mod collection {
    use super::*;
    use crate::protocol::schema;
    use crate::protocol::backup_road::{BOX_SYNC_PUSH_ACT, BOX_SYNC_PUSH_STOP};
    use std::{future::Future, sync::mpsc};
    use tokio::runtime::Handle;

    type Outcome = (&'static str, &'static str);

    // execute runs on the schedule's blocking worker. Wait once for the
    // result against the supplied pre-stage deadline, not a sequencer clock.
    pub(super) fn wait<T: Send + 'static>(
        runtime: &Handle,
        deadline: Instant,
        future: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        if remaining(deadline).is_zero() {
            return None;
        }
        let (send, receive) = mpsc::sync_channel(1);
        let task = runtime.spawn(async move {
            let _ = send.send(future.await);
        });
        match receive.recv_timeout(remaining(deadline)) {
            Ok(result) => Some(result),
            Err(_) => {
                task.abort();
                None
            }
        }
    }

    struct InletPin(Vec<u8>);
    impl Drop for InletPin {
        fn drop(&mut self) {
            crate::shared::secret_fields::wipe_bytes(&mut self.0);
        }
    }

    fn inlet_pin(mac: &str, inlet: &str, deadline: Instant) -> Result<InletPin, Outcome> {
        const INLET_FAILED: Outcome = ("failed", "pin-inlet-export-failed");
        let left = remaining(deadline).min(Duration::from_secs(30));
        if left.is_zero() {
            return Err(TIMEOUT);
        }
        let mut crossing = crate::gate::snake::crossing_path_with_timeout(
            "storage/backup/pin-inlet/export",
            &json!({"name":inlet}),
            left,
        )
        .map_err(|error| match error.signal() {
            "caduceus-agathodaimon-timeout" | "caduceus-crossing-timeout" => TIMEOUT,
            _ => INLET_FAILED,
        })?;
        let accepted = crossing["ok"] == true;
        let mut result = crossing.as_object_mut()
            .and_then(|object| object.remove("receiptPayload"))
            .ok_or(INLET_FAILED)?;
        if result["ok"] == false && result.receipt_signal() == Some("pin-inlet-missing") {
            return Err(("skipped", "pin-inlet-missing"));
        }
        if !accepted || result["ok"] != true || result["username"].as_str() != Some(mac) {
            return Err(INLET_FAILED);
        }
        match result.as_object_mut().and_then(|object| object.remove("password")) {
            Some(Value::String(pin)) if !pin.is_empty() => Ok(InletPin(pin.into_bytes())),
            _ => Err(INLET_FAILED),
        }
    }

    const FAILED: Outcome = ("failed", "box-sync-collect-failed");
    const TIMEOUT: Outcome = ("failed", "timeout");

    fn collection_fault(signal: &'static str) {
        let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "organ":"backup-conduct", "kind":"deed", "ok":false,
            "message":"backup box collect", "attributes_redacted":{
                "who":"caduceus", "verb":"collect-box", "target":"pairs",
                "outcome":"failed", "signal":signal
            }
        }));
    }

    // Never put peer diagnostics or a reply body on the ledger. Project only
    // named road and push signals, even if a peer sends a plausible new word.
    fn outcome(signal: &str) -> Outcome {
        match signal {
            "unreachable" => ("failed", "unreachable"),
            "timeout" => TIMEOUT,
            "target-unknown" => ("skipped", "target-unknown"),
            "seat-mac-unknown" => ("skipped", "seat-mac-unknown"),
            "seat-mac-mismatch" => ("skipped", "seat-mac-mismatch"),
            "act-door-absent" => ("skipped", "act-door-absent"),
            "thing-undeclared" => ("skipped", "thing-undeclared"),
            "box-sync-no-folders" => ("skipped", "box-sync-no-folders"),
            "box-sync-home-unproven" => ("skipped", "box-sync-home-unproven"),
            "box-sync-credential-unavailable" => ("failed", "box-sync-credential-unavailable"),
            "box-sync-rsync-failed" => ("failed", "box-sync-rsync-failed"),
            "box-sync-unavailable" => ("failed", "box-sync-unavailable"),
            "box-sync-receipt-invalid" => ("failed", "box-sync-receipt-invalid"),
            _ => FAILED,
        }
    }

    async fn push(mac: String, inlet: String, deadline: Instant) -> Outcome {
        let identity = mac.clone();
        let pin = match tokio::task::spawn_blocking(move || inlet_pin(&identity, &inlet, deadline)).await {
            Ok(Ok(pin)) => pin,
            Ok(Err(outcome)) => return outcome,
            Err(_) => return FAILED,
        };
        let timeout_ms = remaining(deadline).as_millis() as u64;
        if timeout_ms == 0 {
            return TIMEOUT;
        }
        let Ok(text) = std::str::from_utf8(&pin.0) else {
            return FAILED;
        };
        let request = json!({"schema":schema::row_schema(),"target":mac,"thing":BOX_SYNC_PUSH_ACT,
            "flags":{"exousia":{"pin":text}},"payload":{"timeout_ms":timeout_ms}});
        let Some(ports) = PORTS.get() else { return FAILED; };
        let response = (ports.road_post)(request).await;
        drop(pin);
        let (status, axum::Json(reply)) = match response {
            Ok(reply) => reply,
            Err((_, axum::Json(error))) => return outcome(&error.first_missing_signal),
        };
        let entry = &reply["answers"][0];
        if !status.is_success() || reply["thing"] != BOX_SYNC_PUSH_ACT || entry["mac"] != mac
        {
            return FAILED;
        }
        if let Some(signal) = entry["signal"].as_str().filter(|s| *s != "none") {
            return outcome(signal);
        }
        let Some(receipt) = entry
            .pointer("/answer/answers/0/answer")
            .filter(|value| schema::bound(value, BOX_SYNC_PUSH_STOP))
        else {
            return FAILED;
        };
        if let Some(signal) = receipt.receipt_signal()
            .filter(|s| *s != "none")
        {
            return outcome(signal);
        }
        if entry["proven"] == true
            && entry["peerStatus"]
                .as_u64()
                .is_some_and(|status| (200..300).contains(&status))
            && receipt["ok"] == true
            && receipt["outcome"] == "ok"
            && receipt["converged"] != false
        {
            ("ok", "none")
        } else {
            FAILED
        }
    }

    pub(super) fn run(until: Instant) {
        let (Ok(runtime), Some(ports)) = (Handle::try_current(), PORTS.get()) else {
            collection_fault("pairs-unavailable");
            return;
        };
        let pairs = match wait(&runtime, until, async {
            tokio::task::spawn_blocking(ports.pairs).await
        }) {
            Some(Ok(Ok(pairs))) => pairs,
            Some(_) => return collection_fault("pairs-unavailable"),
            None => return collection_fault("timeout"),
        };
        // Do not export an inlet if a mixed-version seat lacks this ACT.
        let declared = schema::declaration(schema::row_schema())
            .and_then(|seat| seat.pointer("/fields/thing/declared_names"))
            .and_then(Value::as_array)
            .is_some_and(|names| names.iter().any(|name| name == BOX_SYNC_PUSH_ACT));
        for pair in pairs {
            if remaining(until).is_zero() {
                collection_fault("timeout");
                break;
            }
            let started = Instant::now();
            let (outcome, signal) =
                match (declared, pair.inlet_name.filter(|name| !name.is_empty())) {
                    (false, _) => ("skipped", "thing-undeclared"),
                    (true, None) => ("skipped", "pin-inlet-missing"),
                    (true, Some(inlet)) => {
                        wait(&runtime, until, push(pair.mac.clone(), inlet, until))
                            .unwrap_or(TIMEOUT)
                    }
                };
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let deed = runtime.spawn_blocking(move || {
                let hostname = pair.hostname;
                let hostname = if (1..=63).contains(&hostname.len()) && hostname.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b == b'-'
                }) { hostname.as_str() } else { "unknown" };
                let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
                    "organ":"backup-conduct", "kind":"deed", "ok":outcome != "failed",
                    "message":"backup box collect", "attributes_redacted":{
                        "who":"caduceus", "verb":"collect-box", "target":pair.mac, "mac":pair.mac,
                        "hostname":hostname, "outcome":outcome, "signal":signal, "duration_ms":duration_ms
                    }
                }));
            });
            // Even when an attempt used up the budget, submit its deed once;
            // no logger or remote failure may hold the rest of the fire.
            let _ = wait(&runtime, until, deed);
            if (outcome, signal) == TIMEOUT && remaining(until).is_zero() {
                break;
            }
        }
    }
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(super) fn collect(deadline: Instant) {
    collection::run(deadline);
}

#[cfg(not(all(leaf_storage_backup_pair, leaf_ruyi)))]
pub(super) fn collect(_deadline: Instant) {}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(super) fn has_backup_drive_pairs() -> Result<bool, String> {
    Ok((ports()?.pairs)()?
        .into_iter()
        .any(|pair| pair.has_backup_drive))
}

#[cfg(not(all(leaf_storage_backup_pair, leaf_ruyi)))]
pub(super) fn has_backup_drive_pairs() -> Result<bool, String> {
    Err("backup-pair-unavailable".into())
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(super) fn boxes(deadline: Instant) -> Result<Option<String>, String> {
    let ports = ports()?;
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|_| "backup-pair-unavailable".to_owned())?;
    let pairs = (ports.pairs)()
        .map_err(|_| "backup-pair-unavailable".to_owned())?;
    let mut rows = Vec::with_capacity(pairs.len());
    for pair in pairs.into_iter().filter(|pair| pair.has_backup_drive) {
        let started = Instant::now();
        let result = collection::wait(&runtime, deadline, (ports.pull)(
            pair.mac.clone(), pair.inlet_name.clone(), deadline,
        )).unwrap_or_else(|| Err("no-report".to_owned()));
        rows.push((pair, result, started.elapsed()));
    }
    let mut first_missed = None;
    for (pair, result, duration) in rows {
        let miss = result.as_ref().err().map(String::as_str);
        if miss.is_some() && first_missed.is_none() {
            first_missed = Some(pair.mac.clone());
        }
        let notified = tell(&pair.mac, &pair.hostname, miss);
        let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "organ":"backup-conduct", "kind":"deed", "ok":miss.is_none(), "message":"backup box conduct",
            "attributes_redacted":{"who":"caduceus","verb":"conduct-box","target":pair.mac,"mac":pair.mac,"hostname":pair.hostname,
                "outcome":if miss.is_none(){"ok"}else{"failed"},"signal":miss.unwrap_or("none"),"notification":if notified {"ok"} else {"failed"},"duration_ms":duration.as_millis().min(u64::MAX as u128) as u64}
        }));
    }
    Ok(first_missed)
}

#[cfg(not(all(leaf_storage_backup_pair, leaf_ruyi)))]
pub(super) fn boxes(_deadline: Instant) -> Result<Option<String>, String> {
    Err("backup-pair-unavailable".into())
}

#[cfg(all(leaf_storage_backup_pair, leaf_ruyi, leaf_notifications))]
fn tell(mac: &str, hostname: &str, miss: Option<&str>) -> bool {
    let id = format!("backup-box-missed:{mac}");
    if let Some(reason) = miss {
        // Bound the encoded row even for a pathological externally supplied hostname.
        let name: String = hostname
            .chars()
            .take(80)
            .filter(|c| !c.is_control())
            .collect();
        let envelope = json!({"repost":true,"notification":{"id":id,"kind":"backup-box-missed","color":"amber",
            "title":format!("{name}'s backup drive missed last night's copy"),"body":format!("Backup signal: {reason}"),
            "actions":[{"label":"Dismiss","verb":"dismiss"}],
            "act":{"verb":"copy-now","label":"Copy now","target":{"mac":mac,"hostname":name}}}});
        crate::gate::notifications::post_update_check(envelope)
    } else {
        crate::gate::notifications::clear_update_check(
            json!({"clear":true,"notification":{"id":id,"kind":"backup-box-missed"}}),
        )
    }
}
#[cfg(all(leaf_storage_backup_pair, leaf_ruyi, not(leaf_notifications)))]
fn tell(_mac: &str, _hostname: &str, _miss: Option<&str>) -> bool {
    false
}
