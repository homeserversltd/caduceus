//! Notification state and producers, below HTTP, Ruyi, and stats adapters.
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(crate) mod house;
pub(crate) mod ledger;

pub(crate) const SCHEMA: &str = "caduceus.notifications.v1";
pub(crate) const MAX_BODY: usize = 1024 * 1024;
const UPDATE_BODY_LIMIT: usize = 1024;
const UPDATE_REPLY_LIMIT: usize = 65_536;
pub(crate) const GATEWAY_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) static READS: Semaphore = Semaphore::const_new(8);
pub(crate) static MUTATIONS: Semaphore = Semaphore::const_new(1);

pub(crate) type Failure = (StatusCode, &'static str);

pub(crate) fn unavailable(signal: &'static str) -> Failure {
    (StatusCode::SERVICE_UNAVAILABLE, signal)
}

pub(crate) fn gateway_profile() -> bool {
    crate::protocol::profile_routes::ACTIVE_PROFILE == "homeserver"
        && crate::shared::config::resolved_profile().ok().as_deref() == Some("homeserver")
}

pub(crate) async fn gateway_on_worker() -> Result<bool, Failure> {
    crate::gate::blocking_task("notification profile", gateway_profile)
        .await.map_err(|_| unavailable("notification-state-unavailable"))
}

pub(crate) type GatewayJsonFuture = Pin<Box<dyn Future<Output = Option<Value>> + Send + 'static>>;
pub(crate) type RosterFuture = Pin<Box<dyn Future<Output = Result<Value, ()>> + Send + 'static>>;

pub(crate) struct NotificationHooks {
    pub(crate) gateway_resolve: fn() -> Option<(Ipv4Addr, u16)>,
    pub(crate) gateway_get_json: fn((Ipv4Addr, u16), &'static str, Duration) -> GatewayJsonFuture,
    pub(crate) roster_projection: fn() -> RosterFuture,
    pub(crate) status_json_with_timeout: fn(Duration) -> Result<Value, String>,
    pub(crate) portal_owned_admit_receipt: fn(
        &str, &str, &str, &[String], &str, &str, &[String], bool, Option<Duration>,
    ) -> Result<Value, Value>,
    pub(crate) portal_retire_receipt: fn(&str, &str, bool, Option<Duration>) -> Result<Value, Value>,
}

static HOOKS: std::sync::OnceLock<NotificationHooks> = std::sync::OnceLock::new();

/// Install upper-owner observations before serving or dispatching notifications.
pub(crate) fn install_hooks(hooks: NotificationHooks) {
    let _ = HOOKS.set(hooks);
}

pub(super) fn hooks() -> Option<&'static NotificationHooks> {
    HOOKS.get()
}

pub(crate) fn resolve_gateway() -> Option<(Ipv4Addr, u16)> {
    (hooks()?.gateway_resolve)()
}

pub(crate) async fn gateway_get_json(
    target: (Ipv4Addr, u16), path: &'static str, budget: Duration,
) -> Option<Value> {
    let get_json = hooks()?.gateway_get_json;
    get_json(target, path, budget).await
}

pub(crate) fn certificate_status(timeout: Duration) -> Result<Value, String> {
    let hooks = hooks().ok_or_else(|| "link-up-portal-status-unavailable".to_owned())?;
    (hooks.status_json_with_timeout)(timeout)
}

pub(crate) fn certificate_portal_admit(
    portal: &str, ip: &str, upstream: &str, aliases: &[String], mac: &str,
    origin: &str, claim_tiles: &[String], dry_run: bool, timeout: Option<Duration>,
) -> Result<Value, Value> {
    let hooks = hooks().ok_or_else(|| json!({"ok":false,"firstMissingSignal":"link-up-portal-admit-unavailable"}))?;
    (hooks.portal_owned_admit_receipt)(portal, ip, upstream, aliases, mac, origin, claim_tiles, dry_run, timeout)
}

pub(crate) fn certificate_portal_retire(
    portal: &str, mac: &str, dry_run: bool, timeout: Option<Duration>,
) -> Result<Value, Value> {
    let hooks = hooks().ok_or_else(|| json!({"ok":false,"firstMissingSignal":"link-up-portal-retire-unavailable"}))?;
    (hooks.portal_retire_receipt)(portal, mac, dry_run, timeout)
}

// Invalidate on entry and exit: a list fetched while a forwarded mutation is
// in flight must not remain cached after the mutation returns or is cancelled.
pub(crate) struct SatelliteMutation(bool);

impl SatelliteMutation {
    pub(crate) fn begin(gateway: bool) -> Self {
        let satellite = !gateway;
        if satellite { house::invalidate_gateway_notifications_cache(); }
        Self(satellite)
    }
}

impl Drop for SatelliteMutation {
    fn drop(&mut self) {
        if self.0 { house::invalidate_gateway_notifications_cache(); }
    }
}

struct RosterStream {
    receiver: tokio::sync::mpsc::Receiver<axum::body::Bytes>,
    current: axum::body::Bytes,
}

impl std::io::Read for RosterStream {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.receiver.blocking_recv() {
                Some(bytes) => self.current = bytes,
                None => return Ok(0),
            }
        }
        let count = output.len().min(self.current.len());
        output[..count].copy_from_slice(&self.current[..count]);
        self.current = self.current.slice(count..);
        Ok(count)
    }
}
pub(crate) async fn roster() -> Result<Value, Failure> {
    let project = hooks().ok_or_else(|| unavailable("link-up-roster-unavailable"))?.roster_projection;
    let projection = project()
        .await
        .map_err(|_| unavailable("link-up-roster-unavailable"))?;
    if projection["ok"] != true {
        return Err(unavailable("link-up-roster-unavailable"));
    }
    Ok(projection)
}
fn candidates(roster: &Value) -> Vec<Value> {
    let mut found = std::collections::BTreeMap::new();
    for row in roster["staves"].as_array().into_iter().flatten() {
        let Some(mac) = row["mac"].as_str() else {
            continue;
        };
        let Some(ip) = row["ipv4"]
            .as_str()
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
        else {
            continue;
        };
        for service in row["services"].as_array().into_iter().flatten() {
            if service["kind"] != "face" || service["protocol"] != "http" {
                continue;
            }
            let Some(port) = service["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port > 0)
            else {
                continue;
            };
            let Some(names) = service["names"]
                .as_array()
                .filter(|names| !names.is_empty() && names.iter().all(Value::is_string))
            else {
                continue;
            };
            // The listener identifies the face even if a producer reorders services.
            let id = format!("link-up:{}:{port}", mac.to_ascii_lowercase());
            found.entry(id.clone()).or_insert_with(|| json!({
                "id": id, "kind": "house-link-up", "state": "pending",
                "title": format!("Connect {} to your house", row["hostname"].as_str().unwrap_or("this device")),
                "from": {"hostname": row["hostname"], "canonical_name": row["canonical_name"],
                    "ipv4": ip.to_string(), "mac": mac},
                "upstream": format!("http://{ip}:{port}"), "names": names
            }));
        }
    }
    found.into_values().collect()
}
pub(crate) fn record_stave_failure(stave: Option<&Value>, signal: &'static str) {
    let started = Instant::now();
    let rows = stave.map(|row| candidates(&json!({"staves":[row]}))).unwrap_or_default();
    let id = rows.first().and_then(|row| row["id"].as_str()).unwrap_or("unknown");
    record(id, "post", &json!({"ok":false,"firstMissingSignal":signal}), started);
}

pub(crate) async fn post_stave(stave: Value) -> Result<(), Failure> {
    if !gateway_on_worker().await? { return Ok(()); }
    let Some(mac) = stave["mac"].as_str().filter(|mac| !mac.is_empty()).map(str::to_ascii_lowercase) else {
        return Ok(());
    };
    let rows = candidates(&json!({"staves":[stave]}));
    let active_ids = rows.iter().filter_map(|row| row["id"].as_str().map(str::to_owned)).collect();
    let stale_mac = mac.clone();
    tokio::task::spawn_blocking(move || ledger::clear_stale_link_ups(&stale_mac, &active_ids))
        .await.map_err(|_| unavailable("notification-state-unavailable"))??;
    if rows.is_empty() { return Ok(()); }

    let portals = house::portals(None).await?;
    let admitted = portals["portals"].as_array().into_iter().flatten().any(|portal| {
        portal["origin"] == "face"
            && portal["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(&mac))
    });
    tokio::task::spawn_blocking(move || {
        for mut row in rows {
            if admitted {
                let id = row["id"].as_str().unwrap_or("");
                ledger::change(id, "accepted")?;
                continue;
            }
            if let Some(declared) = row["names"][0].as_str() {
                row["names"][0] = json!(house::suggest_available_name(declared, &portals));
            }
            row["color"] = json!("blue");
            row["ttl"] = json!("until-acted");
            row["actions"] = json!([{"verb":"accept","label":"Accept","fields":{"names":"list"}},{"verb":"dismiss","label":"Dismiss"}]);
            ledger::post(row, false)?;
        }
        Ok(())
    }).await.map_err(|_| unavailable("notification-state-unavailable"))?
}
pub(crate) fn record(id: &str, verb: &str, outcome: &Value, started: Instant) {
    let id = if id.len() <= 64 { id } else { "oversized-id" };
    crate::gate::reflect_deed(json!({
        "organ": "notifications", "kind": "deed", "correlation_id": id, "ok": outcome["ok"] == true,
        "message": "notification deed",
        "attributes_redacted": {"who": if verb == "post" || verb == "forward" {"lan"} else {"owner"}, "verb": verb, "target": "notification",
            "outcome": if outcome["ok"] == true {"complete"} else {"refused"},
            "duration_ms": started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            "signal": outcome["firstMissingSignal"].as_str().unwrap_or("none")}
    }));
}
// The single worker owns a bounded one-slot coalescing trigger. A trigger
// represents a fresh whole-roster observation, not a child-supplied authority.
static CHILD_BIND_SIGNAL: std::sync::OnceLock<tokio::sync::mpsc::Sender<()>> = std::sync::OnceLock::new();
static FAILED_BINDS: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<String, (String, String)>>> = std::sync::OnceLock::new();

fn failed_binds() -> &'static std::sync::Mutex<std::collections::BTreeMap<String, (String, String)>> {
    FAILED_BINDS.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

pub(crate) async fn signal_child_portals() {
    if gateway_on_worker().await != Ok(true) { return; }
    let sender = CHILD_BIND_SIGNAL.get_or_init(|| {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            while receiver.recv().await.is_some() {
                let Ok(_permit) = MUTATIONS.acquire().await else { break; };
                let deadline = Instant::now() + Duration::from_secs(150);
                let roster = match tokio::time::timeout_at(deadline.into(), roster()).await {
                    Ok(Ok(roster)) => roster,
                    Ok(Err(_)) => continue,
                    Err(_) => {
                        record("sweep", "auto-bind", &json!({"ok":false,"firstMissingSignal":"link-up-sweep-budget-exhausted"}), deadline - Duration::from_secs(150));
                        continue;
                    }
                };
                let live: BTreeSet<String> = roster["staves"].as_array().into_iter().flatten()
                    .filter_map(|child| child["mac"].as_str()).map(str::to_ascii_lowercase).collect();
                if let Ok(mut failed) = failed_binds().lock() { failed.retain(|_, (_, mac)| live.contains(mac)); }
                let mut status = PortalStatus::Pending;
                for child in roster["staves"].as_array().into_iter().flatten() {
                    let started = Instant::now();
                    let result = if Instant::now() >= deadline {
                        Err(unavailable("link-up-sweep-budget-exhausted"))
                    } else {
                        bind_child_portals_with_status(child, &roster, false, Some(deadline), &mut status).await.map(|_| ())
                    };
                    if let Err((_, signal)) = result {
                        let id = child["mac"].as_str().unwrap_or("unknown-child");
                        record(id, "auto-bind", &json!({"ok":false,"firstMissingSignal":signal}), started);
                        if signal == "link-up-sweep-budget-exhausted" { break; }
                    }
                    if matches!(status, PortalStatus::Invalidated) { break; }
                }
            }
        });
        sender
    });
    // Full means an already-queued whole-roster sweep will include this PUT.
    let _ = sender.try_send(());
}

// Caller holds MUTATIONS: accept already owns it, and the signal worker takes
// it once before its sweep. Authority is the gateway's current status, never
// the announcement, the child's registry, or Hestia membership.
pub(crate) async fn bind_child_portals(child: &Value, roster: &Value, dry_run: bool, deadline: Option<Instant>) -> Result<Vec<Value>, Failure> {
    bind_child_portals_inner(child, roster, dry_run, deadline, None).await
}

async fn bind_child_portals_with_status(child: &Value, roster: &Value, dry_run: bool, deadline: Option<Instant>, status: &mut PortalStatus) -> Result<Vec<Value>, Failure> {
    bind_child_portals_inner(child, roster, dry_run, deadline, Some(status)).await
}

enum PortalStatus {
    Pending,
    Read(Result<Value, Failure>),
    Invalidated,
}

impl PortalStatus {
    fn as_ref(&self) -> Option<&Value> {
        match self { Self::Read(Ok(value)) => Some(value), _ => None }
    }
}

async fn bind_child_portals_inner(child: &Value, roster: &Value, dry_run: bool, deadline: Option<Instant>, shared_status: Option<&mut PortalStatus>) -> Result<Vec<Value>, Failure> {
    if deadline.is_some_and(|end| Instant::now() >= end) { return Err(unavailable("link-up-sweep-budget-exhausted")); }
    if !gateway_on_worker().await? { return Ok(Vec::new()); }
    let ip = child["ipv4"].as_str().and_then(|v| v.parse::<std::net::Ipv4Addr>().ok())
        .ok_or_else(|| unavailable("link-up-child-address-unavailable"))?;
    let mac = child["mac"].as_str().filter(|s| !s.is_empty())
        .ok_or_else(|| unavailable("link-up-child-mac-unavailable"))?.to_ascii_lowercase();
    if roster["seat"]["ipv4"].as_str() == Some(ip.to_string().as_str()) { return Ok(Vec::new()); }
    let from_sweep = shared_status.is_some();
    let mut owned_status = PortalStatus::Pending;
    let status = shared_status.unwrap_or(&mut owned_status);
    if matches!(status, PortalStatus::Pending) {
        *status = PortalStatus::Read(house::portals(deadline).await);
    }
    let current_status = match &*status {
        PortalStatus::Read(Ok(value)) => value,
        PortalStatus::Read(Err(error)) => return Err(*error),
        _ => return Err(unavailable("link-up-portal-status-unavailable")),
    };
    if deadline.is_some_and(|end| Instant::now() >= end) { return Err(unavailable("link-up-sweep-budget-exhausted")); }
    let accepted = current_status["portals"].as_array().into_iter().flatten().any(|portal| {
        portal["origin"] == "face" && portal["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(&mac))
    });
    if !accepted { return Ok(Vec::new()); }
    let listener = child["caduceus_port"].as_u64().and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0).unwrap_or(8787);
    let entries = if let Some(end) = deadline {
        tokio::time::timeout_at(end.into(), house::child_portals(ip, listener)).await
            .map_err(|_| unavailable("link-up-sweep-budget-exhausted"))??
    } else {
        house::child_portals(ip, listener).await?
    };
    let mut results = Vec::new();
    // Snapshot names before rejecting invalid ports or other malformed entries.
    let declared: BTreeSet<String> = entries.iter().filter_map(|entry| entry.local_url.as_str())
        .filter_map(|url| url.split_once("://").map(|(_, host)| host))
        .filter_map(|host| host.split(['/', '?', '#', ':']).next())
        .map(str::to_ascii_lowercase).collect();
    let safe_to_retire = !entries.is_empty() && entries.iter().all(|entry| {
        entry.local_url.as_str().is_some_and(|url| {
            url.starts_with('/') || url.split_once("://")
                .and_then(|(_, host)| host.split(['/', '?', '#', ':']).next())
                .is_some_and(|host| house::valid_name(&host.to_ascii_lowercase()))
        })
    });
    if !dry_run && safe_to_retire {
        let mut failed = failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?;
        failed.retain(|name, (_, owner)| owner != &mac || declared.contains(name));
    }
    for entry in entries {
        if deadline.is_some_and(|end| Instant::now() >= end) { return Err(unavailable("link-up-sweep-budget-exhausted")); }
        let Some(url) = entry.local_url.as_str().and_then(|s| s.strip_prefix("https://")) else { continue; };
        let name = url.strip_suffix('/').unwrap_or(url);
        if !name.ends_with(".home.arpa") || name.contains('/') { continue; }
        let Some(port) = entry.port.as_u64().and_then(|port| u16::try_from(port).ok()).filter(|port| *port != 0) else { continue; };
        let started = Instant::now();
        let upstream = format!("http://{ip}:{port}");
        let existing = status.as_ref().and_then(|status| status["portals"].as_array().into_iter().flatten()
            .find(|portal| portal["fqdn"] == name)).cloned();
        if existing.as_ref().is_some_and(|portal| portal["origin"] == "face") { continue; }
        if existing.as_ref().is_some_and(|portal| portal["upstream"] == upstream && portal["lan_ip"] == ip.to_string() && portal["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(&mac))) {
            continue;
        }
        let aliases: Vec<String> = existing.as_ref().and_then(|portal| portal["aliases"].as_array()).into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
        let candidate = json!({"from":{"ipv4":ip.to_string(),"mac":mac}, "upstream":upstream});
        let names = vec![name.to_owned()];
        let validation = if house::valid_name(name) {
            let names = names.clone();
            let roster = roster.clone();
            let status_snapshot = status.as_ref().ok_or_else(|| unavailable("link-up-portal-status-unavailable"))?.clone();
            let task = tokio::task::spawn_blocking(move || house::validate_names(&names, &candidate, &roster, &status_snapshot, false));
            if let Some(end) = deadline {
                tokio::time::timeout_at(end.into(), task).await
                    .map_err(|_| unavailable("link-up-sweep-budget-exhausted"))?
                    .map_err(|_| unavailable("link-up-name-observation-failed"))?
            } else {
                task.await.map_err(|_| unavailable("link-up-name-observation-failed"))?
            }
        } else { Err((StatusCode::BAD_REQUEST, "link-up-name-invalid")) };
        if let Err((_, signal)) = validation {
            let result = json!({"portal":name,"ok":false,"firstMissingSignal":signal});
            record(name, "auto-bind", &result, started);
            results.push(result);
            continue;
        }
        let portal = name.to_owned();
        let lan_ip = ip.to_string();
        if dry_run {
            let mut argv = vec!["caduceus".to_owned(), "cert".to_owned()];
            argv.extend(["portal-admit".to_owned(), portal.clone(), lan_ip.clone(), upstream.clone()]);
            if !aliases.is_empty() { argv.extend(["--aliases".to_owned(), aliases.join(",")]); }
            argv.extend(["--owner-mac".to_owned(), mac.clone(), "--origin".to_owned(), "tile".to_owned(), "--dry-run".to_owned()]);
            results.push(json!({"portal":name,"ok":true,"attempted":false,"argv":argv}));
            continue;
        }
        let pair = (upstream.clone(), mac.clone());
        if failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?.get(name) == Some(&pair) { continue; }
        let result = match house::admit(portal, lan_ip, upstream, aliases, mac.clone(), "tile", Vec::new(), deadline).await {
            Ok(value) if deadline.is_some() && matches!(value["firstMissingSignal"].as_str(), Some("caduceus-agathodaimon-timeout" | "link-up-sweep-budget-exhausted")) => {
                if value["firstMissingSignal"] == "caduceus-agathodaimon-timeout" {
                    failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?.insert(name.to_owned(), pair.clone());
                }
                return Err(unavailable("link-up-sweep-budget-exhausted"));
            }
            Err((_, signal @ ("caduceus-agathodaimon-timeout" | "link-up-sweep-budget-exhausted"))) if deadline.is_some() => {
                if signal == "caduceus-agathodaimon-timeout" {
                    failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?.insert(name.to_owned(), pair.clone());
                }
                return Err(unavailable("link-up-sweep-budget-exhausted"));
            }
            Ok(value) if value["ok"] == true && value["converged"] != false => json!({"portal":name,"ok":true}),
            Ok(value) => json!({"portal":name,"ok":false,"firstMissingSignal":value["firstMissingSignal"].as_str().unwrap_or("link-up-portal-admit-incomplete")}),
            Err((_, signal)) => json!({"portal":name,"ok":false,"firstMissingSignal":signal}),
        };
        record(name, "auto-bind", &result, started);
        let succeeded = result["ok"] == true;
        {
            let mut failed = failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?;
            if succeeded { failed.remove(name); } else { failed.insert(name.to_owned(), pair); }
        }
        results.push(result);
        // A failed crossing may have changed the gateway before losing its
        // receipt. Never authorize another background deed from that snapshot.
        if from_sweep && !succeeded {
            *status = PortalStatus::Invalidated;
            break;
        }
        if succeeded {
            match house::portals(deadline).await {
                Ok(current) => *status = PortalStatus::Read(Ok(current)),
                Err((_, "link-up-sweep-budget-exhausted")) if deadline.is_some() => {
                    *status = PortalStatus::Invalidated;
                    return Err(unavailable("link-up-sweep-budget-exhausted"));
                }
                Err((_, signal)) => {
                    *status = PortalStatus::Invalidated;
                    let failure = json!({"portal":name,"ok":false,"firstMissingSignal":signal});
                    record(name, "auto-bind-refresh", &failure, started);
                    results.push(failure);
                    break;
                }
            }
        }
    }
    if deadline.is_some_and(|end| Instant::now() >= end) { return Err(unavailable("link-up-sweep-budget-exhausted")); }
    if safe_to_retire {
        let retire_candidates: Vec<String> = status.as_ref().into_iter().flat_map(|status| status["portals"].as_array().into_iter().flatten())
            .filter(|portal| portal["origin"] == "tile"
                && portal["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(&mac))
                && portal["fqdn"].as_str().is_some_and(|name| !declared.contains(name))
                && !portal["lan_ip"].as_str().is_some_and(|address| roster["seat"]["ipv4"].as_str() == Some(address)))
            .filter_map(|portal| portal["fqdn"].as_str().map(str::to_owned)).collect();
        for name in retire_candidates {
            if deadline.is_some_and(|end| Instant::now() >= end) { return Err(unavailable("link-up-sweep-budget-exhausted")); }
            let Some(portal) = status.as_ref().and_then(|status| status["portals"].as_array().into_iter().flatten()
                .find(|portal| portal["fqdn"] == name)).cloned() else { continue; };
            if portal["origin"] != "tile" || !portal["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(&mac)) || declared.contains(&name)
                || portal["lan_ip"].as_str().is_some_and(|address| roster["seat"]["ipv4"].as_str() == Some(address)) { continue; }
            if dry_run { results.push(json!({"portal":name,"ok":true,"attempted":false,"argv":["caduceus","cert","portal-retire","--dry-run",name,&mac]})); continue; }
            let started = Instant::now();
            let result = match house::retire(name.clone(), mac.clone(), deadline).await {
                Ok(value) if deadline.is_some() && matches!(value["firstMissingSignal"].as_str(), Some("caduceus-agathodaimon-timeout" | "link-up-sweep-budget-exhausted")) => {
                    return Err(unavailable("link-up-sweep-budget-exhausted"));
                }
                Err((_, "caduceus-agathodaimon-timeout" | "link-up-sweep-budget-exhausted")) if deadline.is_some() => {
                    return Err(unavailable("link-up-sweep-budget-exhausted"));
                }
                Ok(value) => value,
                Err((_, signal)) => json!({"ok":false,"firstMissingSignal":signal}),
            };
            let succeeded = result["ok"] == true && result["converged"] != false;
            record(&name, "auto-retire", &result, started);
            results.push(result);
            if from_sweep && !succeeded {
                *status = PortalStatus::Invalidated;
                break;
            }
            if from_sweep {
                match house::portals(deadline).await {
                    Ok(current) => *status = PortalStatus::Read(Ok(current)),
                    Err((_, "link-up-sweep-budget-exhausted")) if deadline.is_some() => {
                        *status = PortalStatus::Invalidated;
                        return Err(unavailable("link-up-sweep-budget-exhausted"));
                    }
                    Err((_, signal)) => {
                        *status = PortalStatus::Invalidated;
                        let failure = json!({"portal":name,"ok":false,"firstMissingSignal":signal});
                        record(&name, "auto-retire-refresh", &failure, started);
                        results.push(failure);
                        break;
                    }
                }
            }
        }
    }
    Ok(results)
}

/// Forget failed automatic bindings owned by one stave, preserving all others.
pub(crate) fn clear_failed_binds_for_mac(mac: &str) -> Result<(), Failure> {
    let mut failed = failed_binds().lock().map_err(|_| unavailable("link-up-bind-memory-unavailable"))?;
    failed.retain(|_, (_, owner)| owner != mac);
    Ok(())
}

// Non-HTTP update producers enter the same notification core without building
// or inspecting an Axum Response. Keep both byte bounds from the former path.
pub(crate) fn post_update_check(envelope: Value) -> bool {
    update_check_envelope(envelope, "post")
}

pub(crate) fn clear_update_check(envelope: Value) -> bool {
    update_check_envelope(envelope, "clear")
}

fn update_check_envelope(envelope: Value, verb: &str) -> bool {
    if tokio::runtime::Handle::try_current().is_ok() {
        let thread_verb = verb.to_owned();
        match std::thread::Builder::new()
            .name("caduceus-update-check-notify".into())
            .spawn(move || update_check_envelope_off_runtime(envelope, &thread_verb))
        {
            Ok(thread) => thread.join().unwrap_or(false),
            Err(_) => {
                record("update-available", verb, &json!({"ok":false,"firstMissingSignal":"notification-runtime-unavailable"}), Instant::now());
                false
            }
        }
    } else {
        update_check_envelope_off_runtime(envelope, verb)
    }
}

fn update_check_envelope_off_runtime(envelope: Value, verb: &str) -> bool {
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime.block_on(async {
            let gateway = match gateway_on_worker().await {
                Ok(gateway) => gateway,
                Err(_) => return false,
            };
            let _cache_invalidation = SatelliteMutation::begin(gateway);
            let started = Instant::now();
            let clearing = envelope["clear"] == true;
            let actual_verb = if clearing { "clear" } else { "post" };
            let bytes = envelope.to_string();
            let result = apply_post(bytes.as_bytes(), false, gateway, clearing, None).await;
            match result {
                Ok(value) => {
                    record(value["id"].as_str().unwrap_or("unknown"), actual_verb, &value, started);
                    serde_json::to_vec(&value).ok().is_some_and(|bytes| {
                        bytes.len() <= UPDATE_REPLY_LIMIT && value["ok"] == true
                    })
                }
                Err(error) => {
                    record("unknown", actual_verb, &json!({"ok":false,"firstMissingSignal":error.1}), started);
                    let _ = verb;
                    false
                }
            }
        }),
        Err(_) => {
            record("update-available", verb, &json!({"ok":false,"firstMissingSignal":"notification-runtime-unavailable"}), Instant::now());
            false
        }
    }
}

pub(crate) async fn apply_post(
    bytes: &[u8], forward: bool, gateway: bool, clearing: bool, ip: Option<String>,
) -> Result<Value, Failure> {
    if forward && !gateway { return Err((StatusCode::FORBIDDEN,"notification-forward-on-homeserver")); }
    if bytes.len() >= UPDATE_BODY_LIMIT { return Err((StatusCode::BAD_REQUEST,"notification-row-invalid")); }
    let mut envelope: Value = serde_json::from_slice(bytes).map_err(|_| (StatusCode::BAD_REQUEST,"notification-row-invalid"))?;
    if clearing {
        let row = envelope.get("notification").and_then(Value::as_object).ok_or((StatusCode::BAD_REQUEST,"notification-row-invalid"))?;
        let id = row.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or((StatusCode::BAD_REQUEST,"notification-row-invalid"))?.to_owned();
        let kind = row.get("kind").and_then(Value::as_str)
            .filter(|kind| matches!(*kind, "update-available" | "backup-box-missed" | "backup-pair-ask"))
            .ok_or((StatusCode::BAD_REQUEST,"notification-clear-kind-unsupported"))?
            .to_owned();
        if !gateway {
            let mut receipt = house::gateway_post(&envelope).await.ok_or(unavailable("notification-gateway-unreachable"))?;
            receipt["forwarded"] = json!(true);
            return Ok(receipt);
        }
        return tokio::task::spawn_blocking(move || ledger::clear(&id,&kind)).await.map_err(|_| unavailable("notification-state-unavailable"))?;
    }
    let row = envelope.get_mut("notification").and_then(Value::as_object_mut).ok_or((StatusCode::BAD_REQUEST,"notification-row-invalid"))?;
    for key in ["id","kind","title"] { if !row.get(key).and_then(Value::as_str).is_some_and(|s| !s.is_empty()) { return Err((StatusCode::BAD_REQUEST,"notification-row-invalid")); } }
    if gateway && row.get("kind").and_then(Value::as_str) == Some("update") { return Err((StatusCode::GONE,"notification-kind-retired")); }
    if row.get("color").is_some_and(|v| !v.is_null() && !v.as_str().is_some_and(|s| ["red","amber","blue","none"].contains(&s))) { return Err((StatusCode::BAD_REQUEST,"notification-row-invalid")); }
    if let Some(ip) = ip {
        row.insert("received_from".into(), json!(ip));
        if !ip.parse::<std::net::Ipv4Addr>().is_ok_and(|address| address.is_loopback()) {
            let from = row.entry("from").or_insert_with(|| json!({}));
            if !from.is_object() { *from = json!({}); }
            if let Some(object) = from.as_object_mut() { if !object.get("ipv4").and_then(Value::as_str).is_some() { object.insert("ipv4".into(),json!(ip)); } }
        }
    }
    if !gateway {
        let mut receipt = house::gateway_post(&envelope).await.ok_or(unavailable("notification-gateway-unreachable"))?;
        receipt["forwarded"] = json!(true);
        return Ok(receipt);
    }
    let repost = envelope["repost"] == true;
    let mut row = envelope["notification"].clone();
    tokio::task::spawn_blocking(move || {
        if let Some(ip) = row["received_from"].as_str().filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok_and(|address| !address.is_loopback())) {
            let db = crate::shared::stats_db::open_db().map_err(|_| unavailable("notification-state-unavailable"))?.lock().map_err(|_| unavailable("notification-state-unavailable"))?;
            use rusqlite::OptionalExtension;
            let roster: Option<(String, Option<String>)> = db.query_row("SELECT mac, CASE WHEN json_type(row,'$.hostname')='text' THEN json_extract(row,'$.hostname') END FROM ruyi WHERE json_extract(row,'$.ipv4')=?1 LIMIT 1",[ip],|r|Ok((r.get(0)?, r.get(1)?))).optional().map_err(|_| unavailable("notification-state-unavailable"))?;
            if let Some((mac, hostname)) = roster { if let Some(from) = row["from"].as_object_mut() {
                from.insert("mac".into(),json!(mac));
                if let Some(hostname) = hostname { if !hostname.is_empty() && hostname.len() <= 63 { from.insert("hostname".into(),json!(hostname)); } }
            } }
        }
        ledger::post(row, repost)
    }).await.map_err(|_| unavailable("notification-state-unavailable"))?
}
