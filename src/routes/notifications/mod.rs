// Household notifications; declarations are facts, never admission authority.
use axum::http::StatusCode;
use crate::gate::notifications::{
    bind_child_portals, clear_failed_binds_for_mac, gateway_on_worker, gateway_profile, house,
    ledger, record, roster, Failure, SatelliteMutation, MUTATIONS, READS, SCHEMA,
    unavailable,
};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, time::Instant};


fn refusal_value(signal: &str) -> Value {
    json!({"schema": SCHEMA, "ok": false, "firstMissingSignal": signal})
}

fn refusal((status, signal): Failure) -> (StatusCode, Value) {
    (status, refusal_value(signal))
}

async fn project_update_pin_requirements(value: &mut Value) {
    let mac = crate::gate::blocking_task("notification identity", || crate::ruyi::current_identity().mac)
        .await.ok().flatten();
    let Some(rows) = value.get_mut("notifications").and_then(Value::as_array_mut) else { return; };
    for row in rows {
        if row.get("state").and_then(Value::as_str) != Some("pending") { continue; }
        let Some(act) = row.get_mut("act").and_then(Value::as_object_mut) else { continue; };
        if act.get("verb").and_then(Value::as_str) != Some("update-now") { continue; }
        if let Some(mac) = mac.as_deref() {
            let required = act.get("target").and_then(|target| target.get("mac")).and_then(Value::as_str)
                .is_none_or(|target| !target.eq_ignore_ascii_case(mac));
            act.insert("pin_required".into(), json!(required));
        } else {
            act.remove("pin_required");
        }
    }
}

async fn list(headers: HeaderMap, uri: axum::http::Uri) -> (StatusCode, Json<Value>) {
    let all = uri.query().is_some_and(|q| q.split('&').any(|part| part == "all=1"));
    let (status, value) = list_named(headers, all).await;
    (status, Json(value))
}

pub(crate) async fn list_named(headers: HeaderMap, all: bool) -> (StatusCode, Value) {
    let Ok(_permit) = READS.try_acquire() else { return refusal(unavailable("link-up-busy")); };
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err(error) => return refusal(error),
    };
    if !gateway {
        if all { return (StatusCode::OK, json!({"schema":SCHEMA,"notifications":[],"gateway":"history-on-homeserver"})); }
        return match house::gateway_notifications().await {
            Some(mut value) => {
                project_update_pin_requirements(&mut value).await;
                (StatusCode::OK, json!({"schema":SCHEMA,"notifications":value["notifications"]}))
            },
            None => (StatusCode::OK, json!({"schema":SCHEMA,"notifications":[],"gateway":"unreachable"})),
        };
    }
    if all { if let Err(error) = admin(&headers) { return refusal(error); } }
    match tokio::task::spawn_blocking(move || ledger::list(all)).await {
        Ok(Ok(notifications)) => {
            let mut value = json!({"schema":SCHEMA,"notifications":notifications});
            project_update_pin_requirements(&mut value).await;
            (StatusCode::OK, value)
        },
        Ok(Err(error)) => refusal(error),
        Err(_) => refusal(unavailable("notification-state-unavailable")),
    }
}

// Admin Mode is the existing document-attendance admission, not a new key or
// an owner claim in the request. Check it in every mutation handler, even with
// the PIN switch off, and never trust the middleware's internal marker header.
// The generic administrative gate has a different refusal vocabulary; this
// leaf owns its named link-up refusal while using the same attendance verifier.
fn admin(headers: &HeaderMap) -> Result<(), Failure> {
    crate::gate::document_attendance_admits(headers)
        .map_err(|_| (StatusCode::FORBIDDEN, "link-up-admin-required"))
}

fn names(body: &Value, candidate: &Value) -> Result<Vec<String>, Failure> {
    let values = match body.get("names") {
        None | Some(Value::Null) => &candidate["names"],
        Some(value) => value,
    };
    let invalid = (StatusCode::BAD_REQUEST, "link-up-name-invalid");
    let values = values
        .as_array()
        .filter(|names| !names.is_empty() && names.len() <= 32)
        .ok_or(invalid)?;
    let mut unique = BTreeSet::new();
    values
        .iter()
        .map(|name| {
            let name = name
                .as_str()
                .filter(|name| house::valid_name(name))
                .ok_or(invalid)?;
            if !unique.insert(name) {
                return Err(invalid);
            }
            Ok(name.to_owned())
        })
        .collect()
}

async fn mutate(
    id: String,
    headers: HeaderMap,
    body: Value,
    dismiss: bool,
) -> (StatusCode, Value) {
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err(error) => return refusal(error),
    };
    let _cache_invalidation = SatelliteMutation::begin(gateway);
    let started = Instant::now();
    let verb = if dismiss { "dismiss" } else { "accept" };
    let deed_id = id.clone();
    let result: Result<(StatusCode, Value), Failure> = async {
        if !gateway {
            return Err((StatusCode::FORBIDDEN, "link-up-accept-on-homeserver"));
        }
        admin(&headers)?;
        let _permit = MUTATIONS
            .try_acquire()
            .map_err(|_| unavailable("link-up-busy"))?;
        let mut body = body;
        if body
            .get("schema")
            .is_some_and(|schema| !schema.is_null() && schema.as_str() != Some(SCHEMA))
        {
            return Err((StatusCode::BAD_REQUEST, "link-up-schema-desync"));
        }
        let candidate_id = id.clone();
        let candidate = tokio::task::spawn_blocking(move || ledger::get(&candidate_id)).await
            .map_err(|_| unavailable("notification-state-unavailable"))??;
        if candidate["state"] != "pending" { return Err((StatusCode::CONFLICT, "notification-not-pending")); }
        if candidate["kind"] != "house-link-up" { return Err((StatusCode::BAD_REQUEST, "notification-verb-unknown")); }
        let roster = roster().await?;
        if dismiss {
            let stored_id = id.clone();
            tokio::task::spawn_blocking(move || ledger::change(&stored_id, "dismissed"))
                .await.map_err(|_| unavailable("notification-state-unavailable"))??;
            return Ok((StatusCode::OK, json!({"schema": SCHEMA, "ok": true, "id": id, "state": "dismissed"})));
        }
        let dry_run = body["dry_run"] == true;
        let child_pin = match body.as_object_mut().and_then(|object| object.remove("child_pin")) {
            _ if dry_run => None,
            None | Some(Value::Null) => None,
            Some(Value::String(pin)) if pin.is_empty() => None,
            Some(Value::String(pin)) => Some(pin),
            _ => return Err((StatusCode::BAD_REQUEST, "link-up-child-pin-required")),
        };
        let names = names(&body, &candidate)?;
        let portals = house::portals(None).await?;
        let owned_names = names.clone();
        let owned_candidate = candidate.clone();
        let validation_roster = roster.clone();
        tokio::task::spawn_blocking(move || {
            house::validate_names(&owned_names, &owned_candidate, &validation_roster, &portals, true)
        })
        .await
        .map_err(|_| unavailable("link-up-name-observation-failed"))??;
        let portal = names[0].clone();
        let lan_ip = candidate["from"]["ipv4"]
            .as_str()
            .ok_or_else(|| unavailable("link-up-child-address-unavailable"))?
            .to_owned();
        let mac = candidate["from"]["mac"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| unavailable("link-up-child-mac-unavailable"))?.to_ascii_lowercase();
        let aliases = names[1..].to_vec();
        let child = roster["staves"].as_array().into_iter().flatten()
            .find(|row| row["mac"] == candidate["from"]["mac"] && row["ipv4"] == candidate["from"]["ipv4"]);
        let child_port = |row: &Value| row["caduceus_port"].as_u64()
            .and_then(|port| u16::try_from(port).ok()).filter(|port| *port != 0).unwrap_or(8787);
        if let Some(pin) = child_pin {
            // Only a matching live stave may receive the child's PIN.
            let child = child.ok_or_else(|| unavailable("link-up-child-address-unavailable"))?;
            let ip = lan_ip.parse::<std::net::Ipv4Addr>()
                .map_err(|_| unavailable("link-up-child-address-unavailable"))?;
            let (sub_ca_fingerprint, leaf_fingerprint) = match house::enroll_sub_ca(
                std::net::SocketAddrV4::new(ip, child_port(child)), &portal, &aliases, &mac, pin,
            ).await {
                Ok(fingerprints) => fingerprints,
                Err(error) => {
                    let (status, signal) = error.failure;
                    let mut value = refusal_value(signal);
                    if let Some(proof) = error.proof { value["proof"] = json!(proof); }
                    return Ok((status, value));
                }
            };
            let accepted_id = id.clone();
            tokio::task::spawn_blocking(move || ledger::change(&id, "accepted"))
                .await.map_err(|_| unavailable("notification-state-unavailable"))??;
            return Ok((StatusCode::OK, json!({
                "schema": SCHEMA, "ok": true, "id": accepted_id, "state": "accepted",
                "enrollment": "sub-ca", "portal": portal, "names": names,
                "sub_ca_fingerprint": sub_ca_fingerprint, "leaf_fingerprint": leaf_fingerprint,
            })));
        }
        let upstream = candidate["upstream"]
            .as_str()
            .ok_or_else(|| unavailable("link-up-child-address-unavailable"))?
            .to_owned();
        let claim_tiles: Vec<String> = if let Some(child) = child {
            let ip = lan_ip.parse::<std::net::Ipv4Addr>().map_err(|_| unavailable("link-up-child-address-unavailable"))?;
            house::child_portals(ip, child_port(child)).await.unwrap_or_default().iter().filter_map(|entry| entry.local_url.as_str())
                .filter_map(|url| url.strip_prefix("https://"))
                .map(|url| url.strip_suffix('/').unwrap_or(url))
                .filter(|name| house::valid_name(name)).map(str::to_owned).collect()
        } else { Vec::new() };
        if dry_run {
            let mut argv = vec!["caduceus".to_owned(), "cert".to_owned()];
            argv.extend(["portal-admit".to_owned(), portal.clone(), lan_ip.clone(), upstream.clone()]);
            if !aliases.is_empty() { argv.extend(["--aliases".to_owned(), aliases.join(",")]); }
            argv.extend(["--owner-mac".to_owned(), mac.clone(), "--origin".to_owned(), "face".to_owned(), "--dry-run".to_owned()]);
            if !claim_tiles.is_empty() { argv.extend(["--claim-tiles".to_owned(), claim_tiles.join(",")]); }
            let child_portals = match child {
                Some(child) => match bind_child_portals(child, &roster, true, None).await {
                    Ok(results) => json!(results),
                    Err((_, signal)) => json!([{"ok":false,"firstMissingSignal":signal}]),
                },
                None => json!([]),
            };
            return Ok((StatusCode::OK,
                json!({"schema": SCHEMA, "ok": true, "dry_run": true, "attempted": false,
                "enrollment": "gateway-proxy", "portal": names[0], "names": names, "argv": argv,
                "child_portals": child_portals}),
            ));
        }
        clear_failed_binds_for_mac(&mac)?;
        let mut receipt = house::admit(portal, lan_ip, upstream, aliases, mac, "face", claim_tiles, None).await?;
        // Preserve every staff receipt field. A failed composite is never called
        // accepted, and a pending dismissal is cleared only after full success.
        if receipt.get("converged").is_some_and(|v| v == false) && receipt["ok"] == true {
            return Ok((StatusCode::SERVICE_UNAVAILABLE, json!({"schema": SCHEMA, "ok": false,
                "firstMissingSignal": "link-up-portal-admit-incomplete", "staff": receipt})));
        }
        if receipt["ok"] != true {
            return Ok((StatusCode::SERVICE_UNAVAILABLE, receipt));
        }
        receipt["child_portals"] = match child {
            Some(child) => match bind_child_portals(child, &roster, false, None).await {
                Ok(results) => json!(results),
                Err((_, signal)) => json!([{"ok":false,"firstMissingSignal":signal}]),
            },
            None => json!([]),
        };
        let accepted_id = id.clone();
        tokio::task::spawn_blocking(move || ledger::change(&id, "accepted"))
            .await
            .map_err(|_| unavailable("notification-state-unavailable"))??;
        Ok((StatusCode::OK, json!({"schema":SCHEMA,"ok":true,"id":accepted_id,"state":"accepted",
            "enrollment":"gateway-proxy","staff":receipt,"portal":names[0],"names":names})))
    }
    .await;
    match result {
        Ok((status, value)) => {
            record(&deed_id, verb, &value, started);
            (status, value)
        }
        Err(failure) => {
            record(
                &deed_id,
                verb,
                &json!({"ok": false, "firstMissingSignal": failure.1}),
                started,
            );
            refusal(failure)
        }
    }
}

pub(crate) async fn accept_named(id: String, headers: HeaderMap, body: Value) -> (StatusCode, Value) {
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err(error) => return refusal(error),
    };
    let _cache_invalidation = SatelliteMutation::begin(gateway);
    if !gateway { return refusal((StatusCode::FORBIDDEN, if id.starts_with("link-up:") { "link-up-accept-on-homeserver" } else { "notification-act-on-homeserver" })); }
    if let Err(error) = admin(&headers) { return refusal(error); }
    let key = id.clone();
    match tokio::task::spawn_blocking(move || ledger::get(&key)).await {
        Ok(Ok(row)) if row["kind"] == "house-link-up" => mutate(id, headers, body, false).await,
        Ok(Ok(_)) => {
            // The generic notify act stop must never receive a child credential.
            let mut fields = body;
            if let Some(object) = fields.as_object_mut() { object.remove("child_pin"); }
            action(id, "accept".to_owned(), headers, Some(fields)).await
        }
        Ok(Err(error)) => refusal(error),
        Err(_) => refusal(unavailable("notification-state-unavailable")),
    }
}

pub(crate) async fn dismiss_named(id: String, headers: HeaderMap) -> (StatusCode, Value) {
    action(id, "dismiss".to_owned(), headers, None).await
}

pub(crate) async fn act_named(id: String, verb: String, headers: HeaderMap, fields: Value) -> (StatusCode, Value) {
    action(id, verb, headers, Some(fields)).await
}

async fn set_hidden(id: String, hidden: bool, path: &str) -> (StatusCode, Value) {
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err(error) => return refusal(error),
    };
    let _cache_invalidation = SatelliteMutation::begin(gateway);
    if !gateway {
        return match house::gateway_set_hidden(path, hidden).await {
            Some((status, value)) => (StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), value),
            None => refusal(unavailable("notification-gateway-unreachable")),
        };
    }
    let key = id.clone();
    match tokio::task::spawn_blocking(move || ledger::set_hidden(&key, hidden)).await {
        Ok(Ok(())) => (StatusCode::OK, json!({"schema":SCHEMA,"ok":true,"id":id,"hidden":hidden})),
        Ok(Err(error)) => refusal(error),
        Err(_) => refusal(unavailable("notification-state-unavailable")),
    }
}

pub(crate) async fn set_hidden_named(id: String, hidden: bool) -> (StatusCode, Value) {
    // The ID is one path segment even when it contains reserved characters.
    // Percent-encode bytes rather than interpolating an ID into an HTTP request.
    let mut segment = String::new();
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~') {
            segment.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            segment.push('%');
            segment.push(char::from(HEX[usize::from(byte >> 4)]));
            segment.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    let (status, mut receipt) = set_hidden(
        id,
        hidden,
        &format!(
            "/api/v1/notifications/{segment}/{}",
            if hidden { "hide" } else { "unhide" }
        ),
    )
    .await;
    if let Some(object) = receipt.as_object_mut() {
        object.insert("stop".into(), json!({
            "noun": "appliance/household-notification-ledger",
            "verb": if hidden { "set-one-household-notification-hidden-on-by-its-id" }
                else { "set-one-household-notification-hidden-off-by-its-id" },
        }));
    }
    (status, receipt)
}

async fn hide(axum::extract::Path(id): axum::extract::Path<String>, uri: axum::http::Uri) -> (StatusCode, Json<Value>) {
    let (status, value) = set_hidden(id, true, uri.path()).await;
    (status, Json(value))
}
async fn unhide(axum::extract::Path(id): axum::extract::Path<String>, uri: axum::http::Uri) -> (StatusCode, Json<Value>) {
    let (status, value) = set_hidden(id, false, uri.path()).await;
    (status, Json(value))
}

async fn receive_post(
    forward: bool,
    peer: Option<axum::extract::ConnectInfo<crate::gate::ConnectionInfo>>,
    bytes: axum::body::Bytes,
) -> Response {
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err((status, signal)) => return (status, Json(refusal_value(signal))).into_response(),
    };
    let _cache_invalidation = SatelliteMutation::begin(gateway);
    let started = Instant::now();
    let clearing = serde_json::from_slice::<Value>(&bytes).ok().is_some_and(|value| value["clear"] == true);
    let verb = if clearing { if forward { "forward-clear" } else { "clear" } } else if forward { "forward" } else { "post" };
        let ip = peer.and_then(|p| match p.0 { crate::gate::ConnectionInfo::Tcp(addr) => match addr.ip() { std::net::IpAddr::V4(ip) => Some(ip.to_string()), _ => None }, _ => None });
    let result = crate::gate::notifications::apply_post(&bytes, forward, gateway, clearing, ip).await;
    match result {
        Ok(value) => { record(value["id"].as_str().unwrap_or("unknown"), verb, &value, started); Json(value).into_response() }
        Err(error) => {
            record("unknown", verb, &json!({"ok":false,"firstMissingSignal":error.1}), started);
            let (status, value) = refusal(error);
            (status, Json(value)).into_response()
        }
    }
}

async fn post(peer: Option<axum::extract::ConnectInfo<crate::gate::ConnectionInfo>>, bytes: axum::body::Bytes) -> Response { receive_post(false, peer, bytes).await }
async fn forward(peer: Option<axum::extract::ConnectInfo<crate::gate::ConnectionInfo>>, bytes: axum::body::Bytes) -> Response { receive_post(true, peer, bytes).await }

async fn action(id: String, verb: String, headers: HeaderMap, body: Option<Value>) -> (StatusCode, Value) {
    let gateway = match gateway_on_worker().await {
        Ok(gateway) => gateway,
        Err(error) => return refusal(error),
    };
    let _cache_invalidation = SatelliteMutation::begin(gateway);
    if !gateway { return refusal((StatusCode::FORBIDDEN, if verb == "accept" && id.starts_with("link-up:") {"link-up-accept-on-homeserver"} else {"notification-act-on-homeserver"})); }
    if let Err(error) = admin(&headers) { return refusal(error); }
    let Ok(_permit) = MUTATIONS.try_acquire() else { return refusal(unavailable("link-up-busy")); };
    let started = Instant::now();
    let result: Result<Value,Failure> = async {
        let row_id = id.clone();
        let row = tokio::task::spawn_blocking(move || ledger::get(&row_id)).await.map_err(|_| unavailable("notification-state-unavailable"))??;
        if row["state"] != "pending" { return Err((StatusCode::CONFLICT, "notification-not-pending")); }
        if verb != "dismiss" && !row["actions"].as_array().is_some_and(|actions| actions.iter().any(|a| a["verb"] == verb)) { return Err((StatusCode::BAD_REQUEST,"notification-verb-unknown")); }
        if verb == "accept" && row["kind"] == "house-link-up" { return Err((StatusCode::BAD_REQUEST,"notification-verb-unknown")); }
        let state = if verb == "dismiss" { "dismissed".to_owned() } else {
            if crate::gate::blocking_task("notify act policy", || crate::shared::policy::allows_command("notify act"))
                .await.ok().and_then(Result::ok) != Some(true) { return Err((StatusCode::FORBIDDEN,"notification-staff-forbidden")); }
            let input = json!({"id":id,"verb":verb,"fields":body.unwrap_or_else(||json!({})),"row":row});
            let staff = crate::gate::blocking_task("notify act", move || crate::gate::snake::crossing_receipt_preserving("notify/act", &input, false)).await.map_err(|_| unavailable("notification-staff-unavailable"))?;
            if staff["ok"] != true { return Ok(json!({"schema":SCHEMA,"ok":false,"id":id,"state":row["state"],"staff":staff})); }
            let state = staff["state_after"].as_str().unwrap_or("pending").to_owned();
            let key = id.clone(); let next = state.clone();
            tokio::task::spawn_blocking(move || ledger::change(&key,&next)).await.map_err(|_| unavailable("notification-state-unavailable"))??;
            return Ok(json!({"schema":SCHEMA,"ok":true,"id":id,"state":state,"staff":staff}));
        };
        let key = id.clone(); let next = state.clone();
        tokio::task::spawn_blocking(move || ledger::change(&key,&next)).await.map_err(|_| unavailable("notification-state-unavailable"))??;
        Ok(json!({"schema":SCHEMA,"ok":true,"id":id,"state":state}))
    }.await;
    match result {
        Ok(value) => {
            record(&id, &verb, &value, started);
            (StatusCode::OK, value)
        }
        Err(error) => {
            record(&id, &verb, &json!({"ok":false,"firstMissingSignal":error.1}), started);
            refusal(error)
        }
    }
}

pub fn register(router: Router) -> Router {
    if crate::protocol::schema::declaration(SCHEMA).is_none() {
        eprintln!("link-up-schema-desync");
        return router;
    }
    if gateway_profile() {
        if let Err((_, signal)) = ledger::initialize() {
            let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
                "organ":"notifications", "kind":"deed", "message":"notification deed", "ok":false,
                "attributes_redacted":{"who":"caduceus", "verb":"initialize", "target":"notification", "outcome":"failed", "signal":signal}
            }));
        }
    }
    router
        .route("/api/v1/notifications", axum::routing::get(list).post(post))
        .route("/api/v1/notifications/forward", axum::routing::post(forward))
        .route("/api/v1/notifications/:id/hide", axum::routing::post(hide))
        .route("/api/v1/notifications/:id/unhide", axum::routing::post(unhide))
}
