use super::{unavailable, Failure, MAX_BODY, SCHEMA};
use crate::routes::leaf_schema;
use crate::routes::leaf_ruyi::gateway;
use axum::http::StatusCode;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fmt::Write as _, fs, io::Read, net::{Ipv4Addr, SocketAddrV4}};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, Duration},
};

fn read(relative: &str) -> Result<String, Failure> {
    let mut bytes = Vec::new();
    fs::File::open(crate::shared::config::path(relative))
        .and_then(|file| file.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| unavailable("link-up-name-observation-failed"))?;
    if bytes.len() > MAX_BODY {
        return Err(unavailable("link-up-name-observation-failed"));
    }
    String::from_utf8(bytes).map_err(|_| unavailable("link-up-name-observation-failed"))
}

pub(super) async fn gateway_post(body: &Value) -> Option<Value> {
    let (ip, port) = crate::gate::blocking_task("notification gateway", gateway::resolve).await.ok().flatten()?;
    let data = serde_json::to_vec(body).ok()?;
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect((ip, port)).await.ok()?;
        let request = format!("POST /api/v1/notifications/forward HTTP/1.0\r\nHost: {ip}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len());
        stream.write_all(request.as_bytes()).await.ok()?;
        stream.write_all(&data).await.ok()?;
        let mut bytes = Vec::new();
        stream.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > MAX_BODY { return None; }
        let split = bytes.windows(4).position(|v| v == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&bytes[..split]).ok()?;
        if head.lines().next()?.split_whitespace().nth(1) != Some("200") { return None; }
        serde_json::from_slice(&bytes[split + 4..]).ok()
    }).await.ok().flatten()
}

pub(super) async fn gateway_set_hidden(path: &str, hidden: bool) -> Option<(u16, Value)> {
    let suffix = if hidden { "/hide" } else { "/unhide" };
    let id = path.strip_prefix("/api/v1/notifications/")?.strip_suffix(suffix)?;
    if id.is_empty() || id.contains('/') || id.bytes().any(|b| b <= b' ' || b == 127) {
        return None;
    }
    let (ip, port) = crate::gate::blocking_task("notification gateway", gateway::resolve).await.ok().flatten()?;
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect((ip, port)).await.ok()?;
        let request = format!("POST {path} HTTP/1.0\r\nHost: {ip}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut bytes = Vec::new();
        stream.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > MAX_BODY { return None; }
        let split = bytes.windows(4).position(|v| v == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&bytes[..split]).ok()?;
        let status: u16 = head.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
        if !(200..=599).contains(&status) { return None; }
        for line in head.lines().skip(1) {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("transfer-encoding") { return None; }
            if name.eq_ignore_ascii_case("content-length")
                && value.trim().parse::<usize>().ok()? != bytes.len() - split - 4
            { return None; }
        }
        let value = serde_json::from_slice(&bytes[split + 4..]).ok()?;
        if !crate::routes::leaf_schema::bound_http_reply(&value, path) { return None; }
        Some((status, value))
    }).await.ok().flatten()
}

struct NotificationCache {
    generation: u64,
    entry: Option<((Ipv4Addr, u16), std::time::Instant, Value)>,
}

static NOTIFICATION_CACHE: std::sync::Mutex<NotificationCache> = std::sync::Mutex::new(NotificationCache {
    generation: 0,
    entry: None,
});
static NOTIFICATION_FLIGHT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(super) fn invalidate_gateway_notifications_cache() {
    let mut cache = NOTIFICATION_CACHE.lock().unwrap_or_else(|error| error.into_inner());
    cache.generation = cache.generation.wrapping_add(1);
    cache.entry = None;
}

pub(super) async fn gateway_notifications() -> Option<Value> {
    // Serialize misses, but never hold the synchronous cache lock over I/O.
    let _flight = NOTIFICATION_FLIGHT.lock().await;
    let target = crate::gate::blocking_task("notification gateway", gateway::resolve).await.ok().flatten()?;
    let generation = {
        let cache = NOTIFICATION_CACHE.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((cached_target, fetched_at, value)) = &cache.entry {
            if *cached_target == target && fetched_at.elapsed() < Duration::from_secs(15) {
                return Some(value.clone());
            }
        }
        cache.generation
    };
    let path = "/api/v1/notifications";
    let value = gateway::get_json(target, path, gateway::TIMEOUT).await?;
    if (value["schema"] != SCHEMA && !crate::routes::leaf_schema::bound_http_reply(&value, path))
        || !value["notifications"].is_array()
    {
        return None;
    }
    let mut cache = NOTIFICATION_CACHE.lock().unwrap_or_else(|error| error.into_inner());
    // A mutation during the fetch must not resurrect the old snapshot.
    if cache.generation == generation {
        cache.entry = Some((target, std::time::Instant::now(), value.clone()));
    }
    Some(value)
}

#[derive(serde::Deserialize)]
pub(super) struct ChildPortal {
    #[serde(rename = "localURL", default)]
    pub local_url: Value,
    #[serde(default)]
    pub port: Value,
}

struct ChildPortals {
    identity: Value,
    entries: Vec<ChildPortal>,
}

impl<'de> Deserialize<'de> for ChildPortals {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Projection;
        impl<'de> Visitor<'de> for Projection {
            type Value = ChildPortals;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a child portals projection")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ChildPortals, A::Error> {
                // Preserve the former derived struct's positional decoding.
                let schema: String = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let entries = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
                Ok(ChildPortals { identity: json!({"schema": schema}), entries })
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ChildPortals, A::Error> {
                let mut identity = serde_json::Map::new();
                let mut entries = None;
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "schema" if identity.contains_key("schema") => {
                            return Err(de::Error::duplicate_field("schema"));
                        }
                        "schema" => {
                            identity.insert(field, Value::String(map.next_value()?));
                        }
                        "entries" if entries.is_some() => {
                            return Err(de::Error::duplicate_field("entries"));
                        }
                        "entries" => entries = Some(map.next_value()?),
                        // Only the shared leg needs these values. Repeated extension keys
                        // must not invalidate a former reply, which ignored them entirely.
                        "ok" | "stop" => {
                            identity.insert(field, map.next_value()?);
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if !identity.contains_key("schema") {
                    return Err(de::Error::missing_field("schema"));
                }
                let entries = entries.ok_or_else(|| de::Error::missing_field("entries"))?;
                Ok(ChildPortals { identity: Value::Object(identity), entries })
            }
        }
        deserializer.deserialize_struct("ChildPortals", &["schema", "entries"], Projection)
    }
}

// The response crosses a bounded streaming channel. Unrelated entry fields
// are skipped by the semantic reader rather than kept in a response buffer.
pub(super) async fn child_portals(ip: Ipv4Addr, port: u16) -> Result<Vec<ChildPortal>, Failure> {
    let path = "/api/v1/portals";
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    tokio::time::timeout_at(deadline, async move {
        let mut stream = TcpStream::connect((ip, port)).await
            .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        let request = format!("GET {path} HTTP/1.0\r\nHost: {ip}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await
            .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        let mut head = Vec::new();
        let mut incoming = [0u8; 8192];
        let remainder = loop {
            if head.len() >= 8192 { return Err(unavailable("link-up-child-portals-unavailable")); }
            let count = stream.read(&mut incoming).await
                .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
            if count == 0 { return Err(unavailable("link-up-child-portals-unavailable")); }
            head.extend_from_slice(&incoming[..count]);
            if let Some(end) = head.windows(4).position(|value| value == b"\r\n\r\n").map(|offset| offset + 4) {
                if end > 8192 { return Err(unavailable("link-up-child-portals-unavailable")); }
                break head.split_off(end);
            }
            if head.len() >= 8192 { return Err(unavailable("link-up-child-portals-unavailable")); }
        };
        let headers = std::str::from_utf8(&head).map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        if headers.lines().next().and_then(|line| line.split_whitespace().nth(1)) != Some("200") {
            return Err(unavailable("link-up-child-portals-unavailable"));
        }
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let parser = tokio::task::spawn_blocking(move || serde_json::from_reader::<_, ChildPortals>(super::RosterStream {
            receiver, current: axum::body::Bytes::new(),
        }));
        let mut total = remainder.len();
        if total > MAX_BODY { return Err(unavailable("link-up-child-portals-unavailable")); }
        if !remainder.is_empty() {
            sender.send(axum::body::Bytes::from(remainder)).await
                .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        }
        let mut bytes = [0u8; 8192];
        loop {
            let count = stream.read(&mut bytes).await.map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
            if count == 0 { break; }
            total += count;
            if total > MAX_BODY { return Err(unavailable("link-up-child-portals-unavailable")); }
            sender.send(axum::body::Bytes::copy_from_slice(&bytes[..count])).await
                .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        }
        drop(sender);
        let value = parser.await.map_err(|_| unavailable("link-up-child-portals-unavailable"))?
            .map_err(|_| unavailable("link-up-child-portals-unavailable"))?;
        if value.identity["schema"] != "caduceus.portals.v2"
            && !leaf_schema::bound_http_reply(&value.identity, path)
        {
            return Err(unavailable("link-up-child-portals-desync"));
        }
        Ok(value.entries)
    }).await.map_err(|_| unavailable("link-up-child-portals-unavailable"))?
}

pub(super) async fn portals(deadline: Option<std::time::Instant>) -> Result<Value, Failure> {
    match crate::shared::policy::allows_command("cert status") {
        Ok(true) => {}
        _ => return Err(unavailable("link-up-portal-status-unavailable")),
    }
    crate::gate::blocking_task("cert status", move || {
        let bound = match deadline {
            Some(end) => {
                let remaining = end.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() { return Err(unavailable("link-up-sweep-budget-exhausted")); }
                remaining.min(Duration::from_secs(60))
            }
            None => Duration::from_secs(60),
        };
        let value = crate::routes::issue_certificate::status_json_with_timeout(bound)
            .map_err(|signal| if deadline.is_some() && signal.wire_message() == "caduceus-agathodaimon-timeout" {
                unavailable("link-up-sweep-budget-exhausted")
            } else { unavailable("link-up-portal-status-unavailable") })?;
        if value["ok"] != true || !value["portals"].is_array() {
            return Err(unavailable("link-up-portal-status-unavailable"));
        }
        Ok(value)
    })
    .await
    .map_err(|_| unavailable("link-up-portal-status-unavailable"))?
}

pub(super) fn valid_name(name: &str) -> bool {
    let Some(label) = name.strip_suffix(".home.arpa") else {
        return false;
    };
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

struct DnsRecord {
    name: String,
    address: String,
    alias_of: Option<String>,
}

fn dns_records() -> Result<Vec<DnsRecord>, Failure> {
    let root = crate::shared::config::path("etc/unbound");
    let mut paths = vec![root.join("unbound.conf")];
    let mut includes = fs::read_dir(root.join("unbound.conf.d"))
        .map_err(|_| unavailable("link-up-name-observation-failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unavailable("link-up-name-observation-failed"))?;
    includes.sort_by_key(|entry| entry.file_name());
    paths.extend(
        includes
            .into_iter()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "conf")),
    );
    let mut records = Vec::new();
    for path in paths {
        let relative = path
            .strip_prefix(crate::shared::config::root())
            .map_err(|_| unavailable("link-up-name-observation-failed"))?;
        let text = read(
            relative
                .to_str()
                .ok_or_else(|| unavailable("link-up-name-observation-failed"))?,
        )?;
        for line in text.lines() {
            let Some((directive, tail)) = line.trim().split_once(':') else {
                continue;
            };
            if !directive.eq_ignore_ascii_case("local-data") {
                continue;
            }
            let tail = tail.trim();
            let record = if let Some(quoted) = tail.strip_prefix('"') {
                quoted
                    .split_once('"')
                    .map(|v| v.0)
                    .ok_or_else(|| unavailable("link-up-name-observation-failed"))?
            } else {
                tail.split('#').next().unwrap_or("").trim()
            };
            let parts: Vec<_> = record.split_whitespace().collect();
            if parts.len() < 3 {
                return Err(unavailable("link-up-name-observation-failed"));
            }
            let name = parts[0].trim_end_matches('.').to_ascii_lowercase();
            let address = parts
                .last()
                .ok_or_else(|| unavailable("link-up-name-observation-failed"))?
                .to_string();
            let alias_of = line
                .split_once("# agathodaimon-alias ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .map(|v| v.trim_end_matches('.').to_ascii_lowercase());
            records.push(DnsRecord {
                name,
                address,
                alias_of,
            });
        }
    }
    Ok(records)
}

pub(super) fn suggest_available_name(declared: &str, portals: &Value) -> String {
    let mut taken: BTreeSet<_> = dns_records()
        .unwrap_or_default()
        .into_iter()
        .map(|record| record.name)
        .collect();
    for portal in portals["portals"].as_array().into_iter().flatten() {
        let names = std::iter::once(&portal["fqdn"])
            .chain(portal["aliases"].as_array().into_iter().flatten());
        taken.extend(names.filter_map(Value::as_str).map(|name| {
            name.trim_end_matches('.').to_ascii_lowercase()
        }));
    }

    if !taken.contains(&declared.trim_end_matches('.').to_ascii_lowercase()) {
        return declared.to_owned();
    }
    let Some(stem) = declared.strip_suffix(".home.arpa") else {
        return declared.to_owned();
    };
    for suffix in 2..=u64::MAX {
        let candidate = format!("{stem}-{suffix}.home.arpa");
        if !valid_name(&candidate) {
            // A later suffix cannot make this label shorter or fix its stem.
            break;
        }
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    declared.to_owned()
}

pub(super) fn validate_names(
    names: &[String],
    candidate: &Value,
    roster: &Value,
    portals: &Value,
    claim: bool,
) -> Result<(), Failure> {
    let taken = (StatusCode::CONFLICT, "link-up-name-taken");
    let rows = roster["staves"]
        .as_array()
        .ok_or_else(|| unavailable("link-up-roster-unavailable"))?;
    let portal_rows = portals["portals"]
        .as_array()
        .ok_or_else(|| unavailable("link-up-portal-status-unavailable"))?;
    let existing = portal_rows.iter().find(|p| p["fqdn"] == names[0]);
    let mac = candidate["from"]["mac"].as_str().filter(|s| !s.is_empty())
        .ok_or((StatusCode::BAD_REQUEST, "link-up-child-mac-unavailable"))?;
    let same_portal = existing.is_some_and(|p| {
        p["owner_mac"].as_str().is_some_and(|owner| owner.eq_ignore_ascii_case(mac))
            || (claim && p["owner_mac"].as_str().map_or(true, str::is_empty)
                && p["lan_ip"] == candidate["from"]["ipv4"])
    });
    let gateway_ip = roster["seat"]["ipv4"]
        .as_str()
        .ok_or_else(|| unavailable("link-up-name-observation-failed"))?;
    let gateway_host = roster["seat"]["hostname"]
        .as_str()
        .ok_or_else(|| unavailable("link-up-name-observation-failed"))?;
    let gateway_canonical = if gateway_host == "home" {
        "home.arpa".to_owned()
    } else {
        format!("{gateway_host}.home.arpa")
    };
    let dns = dns_records()?;
    for name in names {
        if rows.iter().any(|row| {
            row["hostname"]
                .as_str()
                .is_some_and(|host| name == &format!("{}.home.arpa", host.to_ascii_lowercase()))
                || row["canonical_name"]
                    .as_str()
                    .is_some_and(|canonical| name.eq_ignore_ascii_case(canonical))
        }) {
            return Err(taken);
        }
        if portal_rows.iter().any(|portal| {
            let holds = portal["fqdn"] == *name
                || portal["aliases"]
                    .as_array()
                    .is_some_and(|aliases| aliases.iter().any(|v| v == name));
            holds && !(portal["fqdn"] == names[0] && same_portal)
        }) {
            return Err(taken);
        }
        for record in dns.iter().filter(|record| record.name == *name) {
            let known_name = name == &names[0]
                || existing.is_some_and(|p| {
                    p["aliases"]
                        .as_array()
                        .is_some_and(|aliases| aliases.iter().any(|v| v == name))
                });
            let gateway_alias = record.alias_of.as_deref().is_some_and(|target| {
                target == gateway_canonical
                    || dns.iter().any(|owner| {
                        owner.name == target
                            && owner.address == gateway_ip
                            && owner.alias_of.is_none()
                    })
            });
            if !(same_portal && known_name && record.address == gateway_ip && gateway_alias) {
                return Err(taken);
            }
        }
    }
    Ok(())
}

const PREPARE_PATH: &str = "/api/v1/network/house-ca/prepare-this-child-sub-ca-csr-by-its-fqdn-and-lan-ip";
const SIGN_STOP: &str = "network/house-ca/sign-one-child-sub-ca-csr-by-its-pem-and-bounds";
const INSTALL_PATH: &str = "/api/v1/network/house-ca/install-this-child-sub-ca-and-issue-local-https-leaf";
const PREPARE_FAILED: Failure = (StatusCode::BAD_GATEWAY, "link-up-child-sub-ca-prepare-failed");
const SIGN_FAILED: Failure = (StatusCode::BAD_GATEWAY, "link-up-child-sub-ca-sign-failed");
const INSTALL_FAILED: Failure = (StatusCode::BAD_GATEWAY, "link-up-child-sub-ca-install-failed");

pub(super) struct EnrollmentRefusal {
    pub failure: Failure,
    pub proof: Option<String>,
}

impl From<Failure> for EnrollmentRefusal {
    fn from(failure: Failure) -> Self {
        Self { failure, proof: None }
    }
}

// Private peer calls use the pinned address directly; do not follow redirects,
// route through a proxy, or retain raw request/reply bytes in a receipt.
async fn child_post(
    child: SocketAddrV4,
    path: &'static str,
    headers: &[(&'static str, &str)],
    payload: Value,
    seconds: u64,
) -> Option<(StatusCode, Value)> {
    let data = serde_json::to_vec(&payload).ok()?;
    drop(payload);
    let mut request = format!(
        "POST {path} HTTP/1.0\r\nHost: {child}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        data.len()
    );
    for (name, value) in headers {
        axum::http::HeaderValue::from_str(value).ok()?;
        write!(request, "{name}: {value}\r\n").ok()?;
    }
    request.push_str("\r\n");
    timeout(Duration::from_secs(seconds), async {
        let mut stream = TcpStream::connect(child).await.ok()?;
        stream.write_all(request.as_bytes()).await.ok()?;
        stream.write_all(&data).await.ok()?;
        let mut bytes = Vec::new();
        stream.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > MAX_BODY { return None; }
        let split = bytes.windows(4).position(|v| v == b"\r\n\r\n")?;
        let body = &bytes[split + 4..];
        let mut lines = std::str::from_utf8(&bytes[..split]).ok()?.split("\r\n");
        let mut status_line = lines.next()?.split_whitespace();
        if !matches!(status_line.next()?, "HTTP/1.0" | "HTTP/1.1") { return None; }
        let status = StatusCode::from_u16(status_line.next()?.parse().ok()?).ok()?;
        // Exousia may refuse at the gate without returning a JSON body.
        if status == StatusCode::FORBIDDEN { return Some((status, Value::Null)); }
        for line in lines {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("transfer-encoding")
                || (name.eq_ignore_ascii_case("content-length") && value.trim().parse::<usize>().ok()? != body.len())
            { return None; }
        }
        Some((status, serde_json::from_slice(body).ok()?))
    }).await.ok().flatten()
}

fn nonempty(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.trim().is_empty())
}

fn public_label<'a>(value: &'a Value, excluded: &[&str]) -> Option<&'a str> {
    // Project only a bounded proof/fingerprint label, never a free-form
    // diagnostic or an opaque extension from an upstream response.
    nonempty(value).filter(|label| {
        label.len() <= 128 && !excluded.contains(label)
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    })
}

fn public_pem(value: &Value) -> Option<&str> {
    nonempty(value).filter(|text| !text.contains("PRIVATE KEY"))
}

async fn enrollment_crossing(path: &'static str, payload: Value) -> Option<(bool, Value)> {
    crate::gate::blocking_task(path, move || {
        let mut crossing = crate::gate::snake::crossing_path_with_timeout(
            path, &payload, Duration::from_secs(120),
        ).ok()?;
        let exited = crossing["ok"] == true;
        let receipt = crossing.as_object_mut()?.remove("receiptPayload")?;
        Some((exited && receipt["ok"] == true && receipt["converged"] != false, receipt))
    }).await.ok().flatten()
}

async fn enrollment_write(path: &'static str, payload: Value) -> Result<(), Failure> {
    if enrollment_crossing(path, payload).await.is_some_and(|(ok, _)| ok) {
        Ok(())
    } else {
        Err(INSTALL_FAILED)
    }
}

pub(super) async fn enroll_sub_ca(
    child: SocketAddrV4,
    portal: &str,
    aliases: &[String],
    mac: &str,
    pin: String,
) -> Result<(String, String), EnrollmentRefusal> {
    let lan_ip = child.ip().to_string();
    let (status, prepared) = child_post(child, PREPARE_PATH, &[], json!({
        "fqdn": portal, "lan_ip": lan_ip, "aliases": aliases,
    }), 120).await.ok_or(PREPARE_FAILED)?;
    let csr = public_pem(&prepared["csr_pem"])
        .filter(|_| status.is_success() && prepared["ok"] == true)
        .ok_or(PREPARE_FAILED)?;

    let (signed_ok, signed) = enrollment_crossing(SIGN_STOP, json!({
        "csrPem": csr, "fqdn": portal, "lan_ip": lan_ip, "aliases": aliases, "owner_mac": mac,
    })).await.ok_or(SIGN_FAILED)?;
    let sub_ca = public_pem(&signed["sub_ca_pem"]);
    let ca = public_pem(&signed["ca_pem"]);
    let excluded = [pin.as_str(), csr, sub_ca.unwrap_or_default(), ca.unwrap_or_default()];
    let fingerprint = public_label(&signed["sub_ca_fingerprint"], &excluded);
    let (true, Some(sub_ca), Some(ca), Some(sub_ca_fingerprint)) = (signed_ok, sub_ca, ca, fingerprint) else {
        return Err(EnrollmentRefusal {
            failure: SIGN_FAILED,
            proof: public_label(&signed["proof"], &excluded).map(str::to_owned),
        });
    };

    let document = uuid::Uuid::new_v4().to_string();
    let (status, opened) = child_post(child, "/api/v1/appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id", &[("x-caduceus-document", &document)], json!({
        "pin": pin, "documentId": document, "documentIncarnation": document,
    }), 10).await.ok_or(INSTALL_FAILED)?;
    if status == StatusCode::FORBIDDEN || ["code", "firstMissingSignal"].iter()
        .any(|key| opened[*key] == "exousia-pin-wrong")
    {
        return Err((StatusCode::FORBIDDEN, "link-up-child-pin-wrong").into());
    }
    let attendance = nonempty(&opened["attendance"])
        .filter(|token| status.is_success() && opened["ok"] == true
            && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(INSTALL_FAILED)?;
    let (status, installed) = child_post(child, INSTALL_PATH, &[
        ("x-caduceus-document", &document), ("x-caduceus-attendance", attendance),
    ], json!({
        "fqdn": portal, "lan_ip": lan_ip, "subCaPem": sub_ca, "caPem": ca, "aliases": aliases,
    }), 180).await.ok_or(INSTALL_FAILED)?;
    let leaf_fingerprint = public_label(&installed["leaf_fingerprint"], &[pin.as_str(), csr, sub_ca, ca, attendance])
        .filter(|_| status.is_success() && installed["ok"] == true)
        .ok_or(INSTALL_FAILED)?.to_owned();
    let sub_ca_fingerprint = sub_ca_fingerprint.to_owned();
    drop((pin, prepared, signed, opened, installed));

    // This leg binds the child IP, not a port-80 gateway proxy. Install must
    // have returned a leaf fingerprint before any DNS or face-state writes.
    let primary = portal.strip_suffix(".home.arpa").ok_or(INSTALL_FAILED)?;
    enrollment_write("network/unbound-dns-alias/remove-one-alias-by-its-label-and-hostname", json!({"label": primary, "hostname": "home"})).await?;
    enrollment_write("network/unbound-dns-device-name/add-one-device-name-by-its-hostname-and-ip", json!({
        "hostname": primary, "ip": lan_ip, "move": true, "adopt": false,
    })).await?;
    for alias in aliases {
        let label = alias.strip_suffix(".home.arpa").ok_or(INSTALL_FAILED)?;
        enrollment_write("network/unbound-dns-alias/add-one-alias-by-its-label-and-hostname", json!({"label": label, "hostname": primary})).await?;
    }
    enrollment_write("network/house-ca/converge-the-house-ca-state-to-one-named-transition", json!({
        "transition": {"portals": [{"fqdn": portal, "lan_ip": lan_ip, "aliases": aliases,
            "origin": "face", "owner_mac": mac, "upstream": format!("https://{lan_ip}:443")}]},
    })).await?;
    Ok((sub_ca_fingerprint, leaf_fingerprint))
}

pub(super) async fn admit(portal: String, lan_ip: String, upstream: String, aliases: Vec<String>, mac: String, origin: &'static str, claim_tiles: Vec<String>, deadline: Option<std::time::Instant>) -> Result<Value, Failure> {
    if crate::shared::policy::allows_command("cert portal-admit").ok() != Some(true) {
        return Err((StatusCode::FORBIDDEN, "link-up-accept-on-homeserver"));
    }
    crate::gate::blocking_task("cert portal-admit", move || {
        let timeout = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return json!({"ok":false,"firstMissingSignal":"link-up-sweep-budget-exhausted"});
                }
                Some(remaining.min(Duration::from_secs(600)))
            }
            None => None,
        };
        crate::routes::issue_certificate::portal_owned_admit_receipt(&portal, &lan_ip, &upstream, &aliases, &mac, origin, &claim_tiles, false, timeout)
        // Structured staff refusals cross intact, including unknown fields.
        .unwrap_or_else(|value| value)
    })
    .await
    .map_err(|_| unavailable("link-up-portal-admit-unavailable"))
}

pub(super) async fn retire(portal: String, mac: String, deadline: Option<std::time::Instant>) -> Result<Value, Failure> {
    if crate::shared::policy::allows_command("cert portal-retire").ok() != Some(true) {
        return Err((StatusCode::FORBIDDEN, "link-up-accept-on-homeserver"));
    }
    crate::gate::blocking_task("cert portal-retire", move || {
        let timeout = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return json!({"ok":false,"firstMissingSignal":"link-up-sweep-budget-exhausted"});
                }
                Some(remaining.min(Duration::from_secs(600)))
            }
            None => None,
        };
        crate::routes::issue_certificate::portal_retire_receipt(&portal, &mac, false, timeout)
            .unwrap_or_else(|value| value)
    }).await.map_err(|_| unavailable("link-up-portal-retire-unavailable"))
}
