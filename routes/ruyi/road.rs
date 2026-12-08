use super::*;
use axum::extract::Query;

pub(crate) const BOX_SYNC_PUSH_ACT: &str = "box-sync-push";
pub(crate) const BOX_SYNC_PUSH_STOP: &str = "storage/backup/box-sync/push";
pub(crate) const BOX_SYNC_PUSH_LIMIT: Duration = Duration::from_secs(240);

const BACKUP_DRIVE_VERIFY_STOP: &str = "storage/backup/drive/verify-legitimacy";
const BACKUP_DRIVE_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

// Only this map selects a peer door; query parameters never supply a path.
const GET_THINGS: &[(&str, Option<&str>, Duration)] = &[
    ("stats", None, Duration::from_millis(500)),
    ("backup-drive", Some("/api/v1/storage/backup/drive/card"), Duration::from_secs(70)),
    ("backup-drive-verify", Some("/api/v1/storage/backup/drive/verify-legitimacy"), BACKUP_DRIVE_VERIFY_TIMEOUT),
];

// The returned address is the one that answered both identity requests. It is
// deliberately not replaced with a DNS name between proof and the thing read.
pub(super) async fn prove_stave(row: &RuyiRow, deadline: Instant) -> Result<(String, u16), &'static str> {
    prove_address(&row.ipv4, row.caduceus_port, &row.mac, deadline)
        .await.map(|(host, port, _)| (host, port))
}

async fn prove_address(host: &str, port: Option<u16>, target: &str, deadline: Instant) -> Result<(String, u16, Option<String>), &'static str> {
    if host.parse::<Ipv4Addr>().is_err() {
        return Err("unreachable");
    }
    let port = port.unwrap_or_else(peer_probe_port);
    let beam = timeout_at(deadline, fetch_peer(host, port, PEER_BEAM_PATH))
        .await.map_err(|_| "timeout")?.map_err(|_| "unreachable")?;
    if !valid_peer_beam(&beam) {
        return Err("unreachable");
    }
    let path = "/api/v1/ruyi?seat=1";
    let response = timeout_at(deadline, fetch_peer(host, port, path))
        .await.map_err(|_| "timeout")?.map_err(|_| "unreachable")?;
    let roster = response_json_200(&response).ok_or("unreachable")?;
    if (roster.get("schema").and_then(Value::as_str) != Some(row_schema())
        && !leaf_schema::bound_http_reply(&roster, path))
        || roster.get("ok").and_then(Value::as_bool) != Some(true)
        || roster.get("service").and_then(Value::as_str) != Some("caduceus")
    {
        return Err("unreachable");
    }
    let mac = roster.pointer("/seat/mac").and_then(Value::as_str)
        .filter(|mac| !mac.trim().eq_ignore_ascii_case("unknown"))
        .ok_or("seat-mac-unknown")?;
    if normalized_mac(mac).as_deref() != Some(target) {
        return Err("seat-mac-mismatch");
    }
    let hostname = roster.pointer("/seat/hostname").and_then(Value::as_str).map(str::to_owned);
    Ok((host.to_owned(), port, hostname))
}

fn answer(mac: &str, hostname: &str, proven: bool, signal: Option<String>, value: Option<Value>) -> Value {
    json!({"mac": mac, "hostname": hostname, "proven": proven, "signal": signal, "answer": value})
}

type Failure = (StatusCode, Json<crate::gate::ApiErrorBody>);

fn box_sync_budget(payload: Option<&Value>) -> Result<Duration, Failure> {
    let Some(payload) = payload else { return Ok(BOX_SYNC_PUSH_LIMIT); };
    if !serde_json::to_vec(payload).is_ok_and(|bytes| bytes.len() <= 1024) {
        return Err(error(StatusCode::BAD_REQUEST, "payload-invalid"));
    }
    payload.get("timeout_ms").and_then(Value::as_u64).map(Duration::from_millis)
        .filter(|budget| !budget.is_zero() && *budget <= BOX_SYNC_PUSH_LIMIT)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "payload-invalid"))
}

#[cfg(all(carapace_feature_backups, leaf_pid2))]
async fn box_sync_push(deadline: Instant) -> Result<(StatusCode, Value), Failure> {
    let mut crossing = crate::gate::blocking_task("ruyi", move || {
        // The schedule crossing reserves up to one second to reap its group.
        let timeout = deadline.saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_secs(1));
        if timeout.is_zero() { return Err("caduceus-agathodaimon-timeout".into()); }
        crate::gate::snake::schedule_crossing(BOX_SYNC_PUSH_STOP, &json!({}), timeout)
    }).await?.map_err(|signal| {
        if signal == "caduceus-agathodaimon-timeout" {
            error(StatusCode::GATEWAY_TIMEOUT, "timeout")
        } else {
            error(StatusCode::SERVICE_UNAVAILABLE, "box-sync-unavailable")
        }
    })?;
    let value = crossing.as_object_mut().and_then(|result| result.remove("receiptPayload"))
        .filter(|value| leaf_schema::bound(value, BOX_SYNC_PUSH_STOP))
        .ok_or_else(|| error(StatusCode::BAD_GATEWAY, "box-sync-receipt-invalid"))?;
    let status = if crossing["ok"] == true {
        StatusCode::OK
    } else if value["ok"] == false {
        StatusCode::BAD_GATEWAY
    } else {
        return Err(error(StatusCode::BAD_GATEWAY, "box-sync-receipt-invalid"));
    };
    Ok((status, value))
}

#[cfg(not(all(carapace_feature_backups, leaf_pid2)))]
async fn box_sync_push(_deadline: Instant) -> Result<(StatusCode, Value), Failure> {
    Err(error(StatusCode::SERVICE_UNAVAILABLE, "box-sync-unavailable"))
}

fn enroll_mac(payload: Option<&Value>) -> Option<&str> {
    let payload = payload?;
    if serde_json::to_vec(payload).ok()?.len() > 1024 { return None; }
    let outer = payload.as_object()?;
    if outer.len() != 1 { return None; }
    let home = outer.get("home")?.as_object()?;
    if home.len() != 1 { return None; }
    let mac = home.get("mac")?.as_str()?;
    if mac.len() != 17 || !mac.bytes().enumerate().all(|(i, b)| if i % 3 == 2 { b == b':' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) }) { return None; }
    Some(mac)
}

fn road_body(mac: &str, hostname: &str, thing: &str, entry: Value) -> Value {
    json!({"schema": row_schema(), "ok": true, "service": "caduceus", "seat": {"mac": mac, "hostname": hostname}, "thing": thing, "answers": [entry]})
}

pub(crate) async fn update_self(mac: &str) -> Result<(StatusCode, Json<Value>), Failure> {
    let hostname = crate::shared::seat_identity::local_hostname();
    let (status, Json(value)) = crate::routes::update_support::update_now_route(axum::http::HeaderMap::new()).await?;
    let signal = value.get("firstMissingSignal").and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "none").map(str::to_owned);
    let entry = answer(mac, &hostname, true, signal, Some(value));
    Ok((status, Json(road_body(mac, &hostname, "update-now", entry))))
}

pub(crate) fn project_update(value: &mut Value, target: &str) {
    let signal = value.pointer("/answers/0/signal").and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "none")
        .or_else(|| value.get("firstMissingSignal").and_then(Value::as_str).filter(|s| !s.is_empty()))
        .unwrap_or("none").to_owned();
    let tag = value.pointer("/answers/0/hostname").and_then(Value::as_str)
        .filter(|name| !name.is_empty() && *name != "unknown")
        .unwrap_or(target).to_owned();
    let update = value.pointer("/answers/0/answer/answers/0/answer")
        .or_else(|| value.pointer("/answers/0/answer").filter(|v| v.get("answers").is_none()))
        .cloned().unwrap_or(Value::Null);
    let (success, line) = match signal.as_str() {
        "exousia-pin-wrong" => (false, format!("That is not {tag}'s PIN")),
        "exousia-pin-required" => (false, format!("Type {tag}'s PIN")),
        "exousia-pin-not-yet-provisioned" => (false, format!("{tag} has no PIN set yet")),
        "target-unknown" | "seat-mac-unknown" | "seat-mac-mismatch" => (false, format!("This house cannot confirm {tag} right now")),
        "unreachable" | "timeout" => (false, format!("{tag} did not answer")),
        "act-door-absent" => (false, format!("{tag} runs an older build that cannot take this")),
        "harmonia-update-start-unconfirmed" => (true, format!("Handed to {tag}, not yet confirmed")),
        "harmonia-update-busy" => (true, format!("{tag} is already updating")),
        _ if update["state"] == "started" => (true, format!("Update started on {tag}")),
        _ if update["state"] == "failed" || (update["state"] == "unknown" && update["ok"] != true) => (false, format!("{tag} could not start the update")),
        _ => (false, "Update now was refused".to_owned()),
    };
    let pin_required = matches!(signal.as_str(), "exousia-pin-wrong" | "exousia-pin-required" | "exousia-pin-not-yet-provisioned");
    value["update"] = update;
    value["signal"] = json!(signal);
    value["success"] = json!(success);
    value["line"] = json!(line);
    value["pinRequired"] = json!(pin_required);
}

pub(crate) async fn post(body: Bytes) -> Result<(StatusCode, Json<Value>), Failure> {
    if body.len() > 4096 {
        return Err(error(StatusCode::BAD_REQUEST, "road-act-body-invalid"));
    }
    if body.windows(6).filter(|part| *part == b"\"pin\":").count() > 1 {
        return Err(error(StatusCode::BAD_REQUEST, "road-act-pin-carrier-duplicated"));
    }
    let request: Value = serde_json::from_slice(&body)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "road-act-body-invalid"))?;
    post_value(request).await
}

pub(crate) async fn post_value(mut request: Value) -> Result<(StatusCode, Json<Value>), Failure> {
    let started = Instant::now();
    if !request.is_object() || request.get("schema").and_then(Value::as_str) != Some(row_schema()) {
        return Err(error(StatusCode::BAD_REQUEST, "road-act-body-invalid"));
    }
    let target = request.get("target").and_then(Value::as_str).and_then(normalized_mac)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "road-act-body-invalid"))?;
    let thing = request.get("thing").and_then(Value::as_str)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "road-act-body-invalid"))?.to_owned();
    let box_sync_deadline = if thing == BOX_SYNC_PUSH_ACT {
        Some(started + box_sync_budget(request.get("payload"))?)
    } else { None };
    let identity = current_identity();
    let self_mac = identity.mac.as_deref().unwrap_or("unknown");

    if identity.mac.as_deref() == Some(target.as_str()) {
        let pin = request.pointer_mut("/flags/exousia").and_then(Value::as_object_mut)
            .and_then(|flags| flags.remove("pin")).unwrap_or(Value::Null);
        crate::shared::attendance::verify_administrative_pin(pin.as_str().unwrap_or(""))
            .map_err(|signal| crate::gate::api_error_signal("ruyi", &signal))?;
        drop(pin);
        let home = if thing == "backup-enroll" {
            Some(enroll_mac(request.get("payload")).ok_or_else(|| error(StatusCode::BAD_REQUEST, "payload-invalid"))?.to_owned())
        } else {
            if box_sync_deadline.is_none() && request.get("payload").is_some() {
                return Err(error(StatusCode::BAD_REQUEST, "payload-invalid"));
            }
            None
        };
        drop(request);
        if thing == "update-now" { return update_self(self_mac).await; }
        let hostname = crate::shared::seat_identity::local_hostname();
        let (status, value) = match thing.as_str() {
            "pin-check" => (StatusCode::OK, json!({"ok":true,"verified":true})),
            #[cfg(leaf_pid2)]
            "backup-enroll" => {
                let registration = json!({"schema":"caduceus.pid2.schedule.v1", "intent_id":"backup-pull-enroll", "transition":"register", "version":"1.0.0", "timestamp":"1970-01-01T00:00:00Z", "schedule":{"schedule_id":"backup-pull","enabled":true,"calendar":null,"job":{"band":"storage/backup/mirror/pull","action":"pull","max_seconds":86400,"payload":{"home":{"mac":home}}}}});
                crate::gate::blocking_task("ruyi", move || crate::pid2::schedule::register(registration.to_string().as_bytes())).await?
                    .map_err(|signal| crate::gate::api_error_signal("ruyi", &signal))?;
                (StatusCode::OK, json!({"ok":true,"enrolled":true}))
            },
            #[cfg(leaf_pid2)]
            "backup-pull" => {
                let queued = crate::gate::blocking_task("ruyi", || crate::pid2::schedule::queue("backup-pull", "road", None)).await?
                    .map_err(|signal| crate::gate::api_error_signal("ruyi", if signal == "pid2-schedule-not-found" {"backup-pull-not-enrolled"} else {&signal}))?;
                (StatusCode::OK, queued)
            },
            #[cfg(not(leaf_pid2))]
            "backup-enroll" | "backup-pull" => return Err(error(StatusCode::SERVICE_UNAVAILABLE, "pid2-unavailable")),
            BOX_SYNC_PUSH_ACT => box_sync_push(box_sync_deadline
                .ok_or_else(|| error(StatusCode::BAD_REQUEST, "payload-invalid"))?).await?,
            _ => return Err(error(StatusCode::BAD_REQUEST, "thing-undeclared")),
        };
        let signal = value.get("firstMissingSignal").and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "none").map(str::to_owned);
        let entry = answer(self_mac, &hostname, true, signal, Some(value));
        return Ok((status, Json(road_body(self_mac, &hostname, &thing, entry))));
    }

    let beam = crate::routes::leaf_beam::beam_body().await?;
    let hostname = beam.hostname.filter(|name| !name.trim().is_empty()).unwrap_or_else(|| "unknown".to_owned());
    let row_target = target.clone();
    let row = crate::gate::blocking_task("ruyi", move || {
        let bytes = crate::stats::ruyi_row(&row_target)
            .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-store-failed"))?;
        bytes.map(|bytes| serde_json::from_str::<RuyiRow>(&bytes)
            .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))).transpose()
    }).await??;
    let candidate = if let Some(row) = row {
        Some((row.ipv4, row.caduceus_port, row.hostname, false, false))
    } else if cfg!(all(carapace_feature_kea, carapace_feature_unbound)) {
        None
    } else if let Some(seat) = crate::gate::blocking_task("ruyi", gateway::resolve).await.ok().flatten() {
        let mut candidates = gateway_kea_candidates(seat, Duration::from_millis(1500)).await;
        if let Some(candidate) = candidates.remove(&target) {
            let name = [Some(candidate.hostname), candidate.fallback_hostname].into_iter().flatten()
                .find(|name| valid_hostname(name) && !name.eq_ignore_ascii_case("unknown"))
                .unwrap_or_else(|| "unknown".to_owned());
            Some((candidate.address.to_string(), None, name, true, false))
        } else {
            Some((seat.0.to_string(), Some(seat.1), "unknown".to_owned(), true, true))
        }
    } else {
        None
    };
    let proof_deadline = Instant::now() + RUYI_PEER_TIMEOUT;
    let proof_deadline = box_sync_deadline.map_or(proof_deadline, |deadline| deadline.min(proof_deadline));
    let (entry, signal) = match candidate {
        None => (answer(&target, "unknown", false, Some("target-unknown".into()), None), Some("target-unknown".to_owned())),
        Some((address, port, name, discovered, gateway_guess)) => match prove_address(&address, port, &target, proof_deadline).await {
            Err(signal) => {
                let signal = if gateway_guess { "target-unknown" } else { signal };
                (answer(&target, &name, false, Some(signal.into()), None), Some(signal.to_owned()))
            },
            Ok((host, port, seat_name)) => {
                let name = if discovered {
                    seat_name.filter(|name| valid_hostname(name) && !name.eq_ignore_ascii_case("unknown")).unwrap_or(name)
                } else { name };
                let pin = request.pointer("/flags/exousia/pin").cloned().unwrap_or(Value::Null);
                let mut outgoing = json!({"schema": row_schema(), "target": target, "thing": thing, "flags": {"exousia": {"pin": pin}}});
                let act_deadline = if let Some(deadline) = box_sync_deadline {
                    // Hand off a duration, not this body's clock. Leave reply transit room.
                    let millis = deadline.saturating_duration_since(Instant::now())
                        .saturating_sub(Duration::from_millis(100)).as_millis() as u64;
                    if millis == 0 { return Err(error(StatusCode::GATEWAY_TIMEOUT, "timeout")); }
                    outgoing["payload"] = json!({"timeout_ms": millis});
                    deadline
                } else {
                    if let Some(payload) = request.get("payload") { outgoing["payload"] = payload.clone(); }
                    Instant::now() + Duration::from_secs(5)
                };
                let bytes = serde_json::to_vec(&outgoing).map_err(|_| error(StatusCode::BAD_REQUEST, "road-act-body-invalid"))?;
                let response = timeout_at(act_deadline, post_peer(&host, port, &bytes)).await;
                let (signal, value, peer_status) = match response {
                    Err(_) => (Some("timeout".to_owned()), None, None),
                    Ok(Err(_)) => (Some("unreachable".to_owned()), None, None),
                    Ok(Ok(response)) => {
                        let end = response.windows(4).position(|w| w == b"\r\n\r\n");
                        let status = end.and_then(|n| std::str::from_utf8(&response[..n]).ok())
                            .and_then(|headers| headers.lines().next()).and_then(|line| line.split_whitespace().nth(1));
                        let peer_status = status.and_then(|s| s.parse::<u16>().ok());
                        if status == Some("405") {
                            (Some("act-door-absent".to_owned()), None, peer_status)
                        } else if let Some(value) = end.and_then(|n| serde_json::from_slice::<Value>(&response[n+4..]).ok()) {
                            let signal = value.get("firstMissingSignal").and_then(Value::as_str)
                                .or_else(|| value.pointer("/answers/0/signal").and_then(Value::as_str))
                                .filter(|s| !s.is_empty() && *s != "none").map(str::to_owned);
                            (signal, Some(value), peer_status)
                        } else { (Some("unreachable".to_owned()), None, peer_status) }
                    }
                };
                let mut entry = answer(&target, &name, true, signal.clone(), value);
                entry["peerStatus"] = json!(peer_status);
                (entry, signal)
            }
        }
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let deed_signal = signal.as_deref().map(|s| {
        let valid = (1..=64).contains(&s.len())
            && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let pin = request.pointer("/flags/exousia/pin").and_then(Value::as_str).unwrap_or("");
        if valid && (pin.is_empty() || !s.contains(pin)) { s } else { "peer-signal-withheld" }
    }).unwrap_or("none");
    let deed_thing = match thing.as_str() {
        "stats" | "update-now" | "backup-drive" | "backup-drive-verify" | "backup-pull" | "pin-check" | "backup-enroll" | BOX_SYNC_PUSH_ACT => thing.as_str(),
        _ => "undeclared",
    };
    let deed = json!({
        "organ": "ruyi", "kind": "deed", "ok": signal.is_none(), "message": "ruyi act",
        "attributes_redacted": {"who": "caduceus", "verb": "ruyi-act", "target": target,
            "thing": deed_thing, "outcome": if signal.is_none() {"success"} else {"refused"},
            "signal": deed_signal, "duration_ms": duration_ms}
    });
    if box_sync_deadline.is_some() {
        let _ = crate::gate::blocking_task("ruyi", move || crate::shared::hyalos::reflect_json_with_stderr_fallback(deed)).await;
    } else {
        let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(deed);
    }
    Ok((StatusCode::OK, Json(road_body(self_mac, &hostname, &thing, entry))))
}

pub(super) async fn get(
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    road_get(query.get("target").map(String::as_str), query.get("thing").map(String::as_str)).await
}

pub(crate) async fn road_get(raw_target: Option<&str>, raw_thing: Option<&str>) -> Result<Json<Value>, (StatusCode, Json<crate::gate::ApiErrorBody>)> {
    let raw_target = raw_target.ok_or_else(|| error(StatusCode::BAD_REQUEST, "target-invalid"))?;
    let target = if raw_target == "every" {
        "every".to_owned()
    } else {
        normalized_mac(raw_target).ok_or_else(|| error(StatusCode::BAD_REQUEST, "target-invalid"))?
    };
    let thing = raw_thing.unwrap_or_default().to_owned();
    let declared = GET_THINGS.iter().find(|(name, _, _)| *name == thing).copied();
    let (rows, identity) = crate::gate::blocking_task("ruyi", || {
        let stored = crate::stats::ruyi_snapshot().map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-store-failed"))?;
        let mut rows = Vec::with_capacity(stored.rows.len());
        for (_, bytes, last_seen) in stored.rows {
            let value: Value = serde_json::from_str(&bytes).map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            if !leaf_schema::accepts_form(row_schema(), "row", &value) {
                return Err(error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"));
            }
            let mut row: RuyiRow = serde_json::from_value(value).map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            row.last_seen = u64::try_from(last_seen).map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "caduceus-ruyi-row-invalid"))?;
            rows.push(row);
        }
        Ok::<_, (StatusCode, Json<crate::gate::ApiErrorBody>)>((rows, current_identity()))
    }).await??;
    let known_self_mac = identity.mac;
    let self_mac = known_self_mac.as_deref().unwrap_or("unknown");
    let beam = crate::routes::leaf_beam::beam_body().await?;
    let hostname = beam.hostname.filter(|name| !name.trim().is_empty()).unwrap_or_else(|| "unknown".to_owned());
    let mut answers = Vec::new();
    let mut tasks = JoinSet::new();
    let mut task_peers = std::collections::HashMap::new();
    if target == "every" || target == self_mac {
        if known_self_mac.is_none() {
            answers.push(answer(self_mac, &hostname, false, Some("seat-mac-unknown".to_owned()), None));
        } else if thing == "stats" {
            let (value, signal) = local_stats();
            answers.push(answer(self_mac, &hostname, true, signal, value));
        } else if thing == "backup-drive" {
            let mac = self_mac.to_owned();
            let name = hostname.clone();
            let peer = (mac.clone(), name.clone());
            let handle = tasks.spawn(async move {
                match crate::gate::blocking_task("storage backup drive card", crate::routes::leaf_storage_backup_drive_card::read_card).await {
                    Ok(card) => answer(&mac, &name, true, None, Some(card)),
                    Err(_) => answer(&mac, &name, true, Some("road-task-failed".to_owned()), None),
                }
            });
            task_peers.insert(handle.id(), peer);
        } else if thing == "backup-drive-verify" {
            let mac = self_mac.to_owned();
            let name = hostname.clone();
            let peer = (mac.clone(), name.clone());
            let handle = tasks.spawn(async move {
                let receipt = crate::gate::blocking_task("storage backup drive verify-legitimacy", || {
                    let mut crossing = crate::gate::snake::crossing_path_with_timeout(
                        BACKUP_DRIVE_VERIFY_STOP, &json!({}), BACKUP_DRIVE_VERIFY_TIMEOUT,
                    ).ok()?;
                    if crossing["ok"] != true {
                        return None;
                    }
                    crossing.as_object_mut()?.remove("receiptPayload").filter(|receipt| {
                        receipt["ok"] == true && leaf_schema::bound(receipt, BACKUP_DRIVE_VERIFY_STOP)
                    })
                }).await.ok().flatten();
                let signal = receipt.is_none().then(|| "backup-drive-verify-unavailable".to_owned());
                answer(&mac, &name, true, signal, receipt)
            });
            task_peers.insert(handle.id(), peer);
        } else {
            answers.push(answer(self_mac, &hostname, false, Some("thing-undeclared".to_owned()), None));
        }
    }
    for row in rows.into_iter().filter(|row| known_self_mac.as_deref() != Some(row.mac.as_str()) && (target == "every" || row.mac == target)) {
        let Some((_, path, deadline)) = declared else {
            answers.push(answer(&row.mac, &row.hostname, false, Some("thing-undeclared".to_owned()), None));
            continue;
        };
        let peer = (row.mac.clone(), row.hostname.clone());
        let handle = tasks.spawn(async move {
            match prove_stave(&row, Instant::now() + RUYI_PEER_TIMEOUT).await {
                Ok((host, port)) => {
                    let (value, signal) = if let Some(path) = path {
                        match timeout(deadline, fetch_peer(&host, port, path)).await {
                            Err(_) => (None, Some("timeout".to_owned())),
                            Ok(Err(err)) if err.kind() == ErrorKind::InvalidData => (None, Some("too-large".to_owned())),
                            Ok(Err(_)) => (None, Some("unreachable".to_owned())),
                            Ok(Ok(bytes)) => match response_json_200(&bytes) {
                                Some(card) => (Some(card), None),
                                None => (None, Some("malformed".to_owned())),
                            },
                        }
                    } else {
                        // The shared stats reader owns the unchanged 500 ms timeout.
                        debug_assert_eq!(deadline, RUYI_PEER_TIMEOUT);
                        fetch_peer_stats(&host, port).await
                    };
                    answer(&row.mac, &row.hostname, true, signal, value)
                }
                Err(signal) => answer(&row.mac, &row.hostname, false, Some(signal.to_owned()), None),
            }
        });
        task_peers.insert(handle.id(), peer);
    }
    while let Some(result) = tasks.join_next_with_id().await {
        match result {
            Ok((id, value)) => {
                task_peers.remove(&id);
                answers.push(value);
            }
            Err(err) => {
                if let Some((mac, hostname)) = task_peers.remove(&err.id()) {
                    answers.push(answer(&mac, &hostname, false, Some("road-task-failed".to_owned()), None));
                }
            }
        }
    }
    if answers.is_empty() {
        let signal = if declared.is_some() { "target-unknown" } else { "thing-undeclared" };
        answers.push(answer(&target, "unknown", false, Some(signal.to_owned()), None));
    }
    Ok(Json(json!({"schema": row_schema(), "ok": true, "service": "caduceus", "seat": {"mac": self_mac, "hostname": hostname}, "thing": thing, "answers": answers})))
}
