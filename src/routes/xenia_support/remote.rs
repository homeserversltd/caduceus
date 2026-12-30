use crate::shared::paths;
use super::{observation, seat, Refusal, Result};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 1024 * 1024;

fn forgejo_credentials() -> Result<(String, String)> {
    let missing = || observation("F", "forge.credential", "forge-credential-unavailable");
    let mut command = crate::gate::snake::staff_command();
    let mut child = command
        .arg("storage/backup/forgejo/credential")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| missing())?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(missing());
    };
    let written = stdin.write_all(b"{}");
    drop(stdin);
    if written.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(missing());
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(missing());
    };
    use std::os::fd::AsRawFd;
    let fd = stdout.as_raw_fd();
    // Nonblocking reads let the deadline also bound a pipe held by a descendant.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(missing());
    }
    let reader = std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::with_capacity(64 * 1024 + 1);
        let mut bounded = stdout.take(64 * 1024 + 1);
        let complete = loop {
            match bounded.read_to_end(&mut bytes) {
                Ok(_) => break true,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() { break false; }
                    let millis = remaining.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
                    let mut pollfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                    let ready = unsafe { libc::poll(&mut pollfd, 1, millis) };
                    if ready == 0 { break false; }
                    if ready < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                        break false;
                    }
                }
                Err(_) => break false,
            }
        };
        (bytes, complete)
    });
    let reader = match reader {
        Ok(reader) => reader,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(missing());
        }
    };
    let status = match crate::shared::child_wait::until(&mut child, deadline) {
        Ok(Some(status)) => Some(status),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    };
    let (mut bytes, complete) = reader.join().map_err(|_| missing())?;
    let result = (|| {
        if !complete || bytes.len() > 64 * 1024 || !status.is_some_and(|status| status.success()) {
            return Err(missing());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| missing())?;
        let mut username = None;
        let mut password = None;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                return Err(missing());
            };
            match key {
                "username" if username.is_none() && !value.is_empty() => username = Some(value),
                "password" if password.is_none() && !value.is_empty() => password = Some(value),
                _ => return Err(missing()),
            }
        }
        match (username, password) {
            (Some(username), Some(password)) => Ok((username.to_owned(), password.to_owned())),
            _ => Err(missing()),
        }
    })();
    for byte in &mut bytes {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    result
}

/// Only release metadata and the two evidence assets enter this HTTPS reader.
/// curl's own total deadline covers DNS, connect and response transfer. Reading
/// at most LIMIT+3 bounds the body plus its three-byte HTTP status trailer.
struct HttpsResponse {
    status: u16,
    body: Vec<u8>,
}

/// Only a raw full commit reference selects the direct-tag road. A `sha-...`
/// string is a branch name, as it is for the installer.
fn commit_reference(reference: &str) -> Option<(String, String)> {
    if reference.len() == 40
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Some((reference.to_owned(), reference.to_owned()))
    } else {
        None
    }
}

fn https(url: &str, token: &str) -> Result<HttpsResponse> {
    if !std::path::Path::new("/usr/bin/curl").is_file() {
        return Err(observation("F", "source", "curl-absent"));
    }
    let parsed = url::Url::parse(url).map_err(|e| observation("F", "source", e.to_string()))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("git.home.arpa")
        || parsed.port().is_some_and(|port| port != 443)
        || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(observation("F", "source", "release-https-required"));
    }
    // A JSON string can contain bytes that cannot ride in one Authorization header.
    if token.contains(['\r', '\n', '\0']) {
        return Err(observation("F", "forge.credential", "forge-credential-unavailable"));
    }
    let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
    let system_ca = Path::new("/etc/ssl/certs/ca-certificates.crt");
    let house_ca = std::env::var_os("CADUCEUS_CERT_DIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| crate::shared::config::path(paths::CADUCEUS_CERTS))
        .join("ca.pem");
    // Only the gateway seats Forgejo on its own loopback.
    let mut loopback = crate::routes::profile_routes::ACTIVE_PROFILE == "homeserver";
    loop {
        let mut command = Command::new("/usr/bin/curl");
        command.arg("--disable");
        if loopback {
            // Force a direct connection while preserving the URL and TLS name.
            command.args(["--noproxy", "git.home.arpa", "--resolve", "git.home.arpa:443:127.0.0.1"]);
        }
        let ca = if loopback && house_ca.is_file() && std::fs::File::open(&house_ca).is_ok() {
            house_ca.as_path()
        } else {
            system_ca
        };
        let mut child = command
            .args([
                "--silent",
                "--fail",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                "15",
                "--connect-timeout",
                "5",
                "--max-filesize",
                "1048576",
                "--write-out",
                "%{http_code}",
                "--cacert",
            ])
            .arg(ca)
            .args([
                "--config",
                "-",
                "--url",
                url,
            ])
            .env_remove("CURL_CA_BUNDLE")
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| observation("F", "source", format!("curl-launch: {e}")))?;
        child
            .stdin
            .take()
            .ok_or_else(|| observation("F", "forge.credential", "curl-auth-config-absent"))?
            .write_all(format!("header = \"Authorization: token {escaped}\"\n").as_bytes())
            .map_err(|_| observation("F", "forge.credential", "curl-auth-config-failed"))?;
        let mut bytes = Vec::new();
        let read = child
            .stdout
            .take()
            .ok_or_else(|| observation("F", "source", "curl-pipe-absent"))?
            .take((LIMIT + 4) as u64)
            .read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > LIMIT + 3 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(observation(
                "F",
                "source",
                "release-response-size-or-read-failed",
            ));
        }
        // Drain the bounded output and reap curl before interpreting its trailer;
        // malformed or missing status text must not leave the child unreaped.
        let exit = child
            .wait()
            .map_err(|e| observation("F", "source", e.to_string()))?;
        // curl 7: connect failure; 35: TLS handshake; 60: peer verification.
        // Never retry once an HTTP status was received, even on a later failure.
        if loopback && matches!(exit.code(), Some(7 | 35 | 60)) && bytes.ends_with(b"000") {
            loopback = false;
            continue;
        }
        if bytes.len() < 3 {
            return Err(observation("F", "source", "release-http-status-absent"));
        }
        let status_start = bytes.len() - 3;
        let status = std::str::from_utf8(&bytes[status_start..])
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| observation("F", "source", "release-http-status-absent"))?;
        bytes.truncate(status_start);
        if bytes.len() > LIMIT {
            return Err(observation(
                "F",
                "source",
                "release-response-size-or-read-failed",
            ));
        }
        if !exit.success() && !(exit.code() == Some(22) && status == 404) {
            return Err(observation("F", "source", format!("curl-failed: {exit}")));
        }
        return Ok(HttpsResponse {
            status,
            body: bytes,
        });
    }
}

/// Read public GitHub evidence without credentials. Redirects are inspected
/// before each request rather than delegated to curl's unrestricted -L.
fn github_read(initial: &str) -> Result<HttpsResponse> {
    let mut current = initial.to_owned();
    for _ in 0..=5 {
        let url = url::Url::parse(&current)
            .map_err(|_| observation("F", "source", "candidate-url-invalid"))?;
        if url.scheme() != "https" || url.port().is_some_and(|port| port != 443)
            || !url.username().is_empty() || url.password().is_some()
            || !matches!(url.host_str(), Some("api.github.com" | "github.com" | "release-assets.githubusercontent.com"))
        {
            return Err(observation("F", "source", "candidate-redirect-host-forbidden"));
        }
        let mut child = Command::new("/usr/bin/curl")
            .args(["--disable", "--silent", "--fail", "--proto", "=https",
                "--max-time", "15", "--connect-timeout", "5", "--max-filesize", "1048576",
                "--user-agent", "caduceus", "--write-out", "\n%{http_code} %{redirect_url}",
                "--cacert", "/etc/ssl/certs/ca-certificates.crt", "--url", url.as_str()])
            .env_remove("CURL_CA_BUNDLE").env_remove("SSL_CERT_FILE").env_remove("SSL_CERT_DIR")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
            .map_err(|e| observation("F", "source", format!("curl-launch: {e}")))?;
        let mut bytes = Vec::new();
        let read = child.stdout.take().ok_or_else(|| observation("F", "source", "curl-pipe-absent"))?
            .take((LIMIT + 8193) as u64).read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > LIMIT + 8192 {
            let _ = child.kill(); let _ = child.wait();
            return Err(observation("F", "source", "release-response-size-or-read-failed"));
        }
        let exit = child.wait().map_err(|e| observation("F", "source", e.to_string()))?;
        let split = bytes.iter().rposition(|b| *b == b'\n')
            .ok_or_else(|| observation("F", "source", "release-http-status-absent"))?;
        let trailer = std::str::from_utf8(&bytes[split + 1..])
            .map_err(|_| observation("F", "source", "release-http-status-absent"))?;
        let (status, redirect) = trailer.split_once(' ')
            .ok_or_else(|| observation("F", "source", "release-http-status-absent"))?;
        let status: u16 = status.parse().map_err(|_| observation("F", "source", "release-http-status-absent"))?;
        if !exit.success() && !(exit.code() == Some(22) && status == 404) {
            return Err(observation("F", "source", format!("curl-failed: {exit}")));
        }
        if (300..400).contains(&status) {
            if redirect.is_empty() { return Err(observation("F", "source", "candidate-redirect-absent")); }
            current = url.join(redirect).map_err(|_| observation("F", "source", "candidate-url-invalid"))?.to_string();
            continue;
        }
        bytes.truncate(split);
        if bytes.len() > LIMIT { return Err(observation("F", "source", "release-response-size-or-read-failed")); }
        return Ok(HttpsResponse { status, body: bytes });
    }
    Err(observation("F", "source", "candidate-redirect-limit"))
}

/// Local HTTP observations never use the release transport or carry credentials.
pub fn local(port: u16, path: &str, check: &str) -> Result<Vec<u8>> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let (status, body) = local_response(address, path, check, None, None)?;
    if status != 200 {
        return Err(observation(check, path, format!("http-observation-status: {status}")));
    }
    Ok(body)
}

/// A status-only guest read shares one deadline across connect, write and body.
/// Callers supply a literal loopback address; no DNS, proxy or redirect is used.
pub fn local_health(
    address: SocketAddr,
    path: &str,
    deadline: Instant,
    request_started: &mut bool,
) -> Result<(u16, Vec<u8>)> {
    if !address.ip().is_loopback() {
        return Err(observation("status", "health", "health-endpoint-not-loopback"));
    }
    local_response(address, path, "status", Some(deadline), Some(request_started))
}

/// Whole-register health owns this future; timeout drops its socket, not a task.
pub async fn local_health_async(
    address: SocketAddr,
    path: &str,
    deadline: Instant,
    request_started: &mut bool,
) -> Result<(u16, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if !address.ip().is_loopback() {
        return Err(observation("status", "health", "health-endpoint-not-loopback"));
    }
    if !path.starts_with('/') || path.contains(['\r', '\n']) {
        return Err(observation("status", path, "local-observation-path-invalid"));
    }
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let mut stream = tokio::net::TcpStream::connect(address).await
            .map_err(|error| observation("status", path, format!("observation-failed: {error}")))?;
        *request_started = true;
        stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nAccept: application/json\r\n\r\n").as_bytes()).await
            .map_err(|error| observation("status", path, error.to_string()))?;
        let mut bytes = Vec::new();
        loop {
            let mut block = [0u8; 4096];
            let count = stream.read(&mut block).await
                .map_err(|error| observation("status", path, error.to_string()))?;
            if count == 0 { break; }
            bytes.extend_from_slice(&block[..count]);
            if bytes.len() > LIMIT {
                return Err(observation("status", path, "observation-size-exceeded"));
            }
        }
        local_response_bytes(&bytes, "status", path, false)
    }).await.map_err(|_| observation("status", path, "observation-timeout"))?
}

fn local_response(
    address: SocketAddr,
    path: &str,
    check: &str,
    deadline: Option<Instant>,
    request_started: Option<&mut bool>,
) -> Result<(u16, Vec<u8>)> {
    let require_ok_status = deadline.is_none();
    if !path.starts_with('/') || path.contains(['\r', '\n']) {
        return Err(observation(check, path, "local-observation-path-invalid"));
    }
    let remaining = || -> Result<Duration> {
        match deadline {
            Some(end) => end.checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| observation(check, path, "observation-timeout")),
            None => Ok(Duration::from_secs(3)),
        }
    };
    let mut stream = TcpStream::connect_timeout(&address, remaining()?)
        .map_err(|e| observation(check, path, format!("observation-failed: {e}")))?;
    stream
        .set_write_timeout(Some(remaining()?))
        .map_err(|e| observation(check, path, e.to_string()))?;
    // Mark before writing: even a partial or failed write cannot be retried as
    // another health GET by the status caller.
    if let Some(started) = request_started {
        *started = true;
    }
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nAccept: application/json\r\n\r\n").as_bytes())
        .map_err(|e| observation(check, path, e.to_string()))?;
    let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(5));
    stream.set_nonblocking(true).map_err(|e| observation(check, path, e.to_string()))?;
    let mut interest = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let mut bytes = Vec::new();
    let mut block = [0u8; 4096];
    loop {
        let left = deadline.checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| observation(check, path, "observation-timeout"))?;
        let count = match stream.read(&mut block) {
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Only wait when the socket has no buffered data. A fresh budget
                // prevents a slow stream or an interrupted poll extending the deadline.
                let millis = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
                if unsafe { libc::poll(&mut interest, 1, millis) } < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(observation(check, path, error.to_string()));
                    }
                }
                continue;
            }
            Err(e) => return Err(observation(check, path, e.to_string())),
        };
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&block[..count]);
        if bytes.len() > LIMIT {
            return Err(observation(check, path, "observation-size-exceeded"));
        }
    }
    local_response_bytes(&bytes, check, path, require_ok_status)
}

fn local_response_bytes(bytes: &[u8], check: &str, path: &str, require_ok_status: bool) -> Result<(u16, Vec<u8>)> {
    let split = bytes
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .ok_or_else(|| observation(check, path, "http-header-absent"))?;
    let head = std::str::from_utf8(&bytes[..split])
        .map_err(|e| observation(check, path, e.to_string()))?;
    let status_text = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1));
    if require_ok_status && status_text != Some("200") {
        return Err(observation(
            check,
            path,
            format!("http-observation-status: {status_text:?}"),
        ));
    }
    let status = status_text
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or_else(|| observation(check, path, "http-status-invalid"))?;
    let body = &bytes[split + 4..];
    if head.lines().any(|line| {
        line.to_ascii_lowercase()
            .starts_with("transfer-encoding: chunked")
    }) {
        let mut remaining = body;
        let mut out = Vec::new();
        loop {
            let end = remaining
                .windows(2)
                .position(|b| b == b"\r\n")
                .ok_or_else(|| observation(check, path, "chunk-size-absent"))?;
            let size = std::str::from_utf8(&remaining[..end])
                .ok()
                .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or(""), 16).ok())
                .ok_or_else(|| observation(check, path, "chunk-size-invalid"))?;
            remaining = &remaining[end + 2..];
            if size == 0 {
                return Ok((status, out));
            }
            if size > remaining.len().saturating_sub(2) || &remaining[size..size + 2] != b"\r\n" {
                return Err(observation(check, path, "chunk-body-truncated"));
            }
            out.extend_from_slice(&remaining[..size]);
            remaining = &remaining[size + 2..];
        }
    }
    if let Some(length) = head.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::trim)
            .and_then(|s| s.parse::<usize>().ok())
    }) {
        if length != body.len() {
            return Err(observation(check, path, "http-body-truncated"));
        }
    }
    Ok((status, body.to_vec()))
}

pub fn crown_port() -> Result<u16> {
    crate::shared::config::get_json("coronatio.bind")
        .ok()
        .and_then(|value| {
            value
                .get("value")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .and_then(|bind| bind.parse::<SocketAddr>().ok())
        .map(|bind| bind.port())
        .ok_or_else(|| observation("A", "coronatio.bind", "crown-bind-undeclared"))
}

pub fn crown(path: &str, check: &str) -> Result<Value> {
    let bytes = local(crown_port()?, path, check)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| observation(check, path, format!("observation-json-invalid: {e}")))
}

pub fn health() -> Result<Value> {
    // Fetch both answers before judging either; a failed read is not absent data.
    let crown = crown("/health", "A");
    let staff = crate::shared::config::declared_bind()
        .map_err(|e| observation("A", "staff.health", e))
        .and_then(|bind| local(bind.port(), "/health", "A"))
        .and_then(|bytes| {
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|e| observation("A", "staff.health", e.to_string()))
        });
    let crown = crown?;
    let staff = staff?;
    for (name, answer) in [("crown.health", &crown), ("staff.health", &staff)] {
        match answer.get("ok").and_then(Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(observation("A", name, "house-unhealthy")),
            None => return Err(observation("A", name, "health-answer-absent")),
        }
    }
    Ok(json!({"crown": crown, "staff": staff}))
}

fn candidate_selection(source: &Value, api: &url::Url, repo: &str, reference: &str, token: &str) -> Result<(Value, Option<String>)> {
    let candidates = source["candidates"].as_array()
        .ok_or_else(|| observation("F", "source.candidates", "candidate-list-invalid"))?;
    let mut repo_url = api.clone();
    {
        let mut segments = repo_url.path_segments_mut().map_err(|_| observation("F", "source", "forge-path-invalid"))?;
        segments.pop_if_empty();
        for part in repo.split('/') { segments.push(part); }
    }
    let read = |url: &url::Url| -> Result<HttpsResponse> { https(url.as_str(), token) };
    let mut releases = Vec::new();
    let commit = commit_reference(reference);
    if let Some((_, sha)) = &commit {
        for tag in [sha.clone(), format!("sha-{sha}")] {
            let mut url = repo_url.clone();
            url.path_segments_mut().map_err(|_| observation("F", "source", "forge-path-invalid"))?
                .extend(["releases", "tags", &tag]);
            let response = read(&url)?;
            if response.status == 404 { continue; }
            if response.status != 200 { return Err(observation("F", "release", format!("release-http-status: {}", response.status))); }
            let value: Value = serde_json::from_slice(&response.body).map_err(|_| observation("F", "release", "release-json-invalid"))?;
            releases.push(value);
        }
    } else {
        if reference.is_empty() || reference.starts_with('/') || reference.contains("..")
            || !reference.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b)) {
            return Err(observation("F", "source.ref", "release-ref-invalid"));
        }
        let mut complete = false;
        for page in 1..=100 {
            let mut url = repo_url.clone();
            url.path_segments_mut().map_err(|_| observation("F", "source", "forge-path-invalid"))?.push("releases");
            url.query_pairs_mut().append_pair("limit", "50").append_pair("page", &page.to_string());
            let response = read(&url)?;
            if response.status != 200 { return Err(observation("F", "release", format!("release-http-status: {}", response.status))); }
            let value: Value = serde_json::from_slice(&response.body).map_err(|_| observation("F", "release", "release-json-invalid"))?;
            let rows = value.as_array().filter(|rows| rows.iter().all(Value::is_object))
                .ok_or_else(|| observation("F", "release", "release-list-invalid"))?;
            releases.extend(rows.iter().cloned());
            if rows.len() < 50 { complete = true; break; }
        }
        if !complete { return Err(observation("F", "release", "release-list-limit")); }
    }
    releases.sort_by(|a, b| {
        let time_a = a.get("created_at").and_then(Value::as_str).unwrap_or("");
        let time_b = b.get("created_at").and_then(Value::as_str).unwrap_or("");
        let id_a = a.get("id").and_then(Value::as_i64).unwrap_or(0);
        let id_b = b.get("id").and_then(Value::as_i64).unwrap_or(0);
        (time_b, id_b).cmp(&(time_a, id_a))
    });
    let mut cached: Vec<Option<Option<Value>>> = vec![None; candidates.len()];
    let mut page = 1usize;
    loop {
        let history: Vec<String> = if let Some((_, sha)) = &commit { vec![sha.clone()] } else {
            let mut url = repo_url.clone();
            url.path_segments_mut().map_err(|_| observation("F", "source", "forge-path-invalid"))?.push("commits");
            url.query_pairs_mut().append_pair("sha", reference).append_pair("limit", "50").append_pair("page", &page.to_string());
            let response = read(&url)?;
            if response.status != 200 { return Err(observation("F", "release", format!("release-http-status: {}", response.status))); }
            let value: Value = serde_json::from_slice(&response.body).map_err(|_| observation("F", "release", "release-json-invalid"))?;
            value.as_array().filter(|rows| rows.iter().all(Value::is_object))
                .ok_or_else(|| observation("F", "release", "release-branch-history-invalid"))?
                .iter().map(|row| row["sha"].as_str().filter(|sha| commit_reference(sha).is_some()).map(str::to_owned)
                    .ok_or_else(|| observation("F", "release", "release-branch-history-invalid")))
                .collect::<Result<Vec<_>>>()?
        };
        for sha in &history {
            let prefixed = format!("sha-{sha}");
            if let Some(found) = releases.iter().find(|row| {
                row["target_commitish"].as_str() == Some(sha)
                    && matches!(row["tag_name"].as_str(), Some(tag) if tag == sha || tag == prefixed)
                    && row.get("draft") == Some(&Value::Bool(false))
            }) { return Ok((found.clone(), None)); }
            for (index, candidate) in candidates.iter().enumerate() {
                let locator = candidate["url"].as_str().ok_or_else(|| observation("F", "source.candidates", "candidate-url-invalid"))?;
                if cached[index].is_none() {
                    let repo_path = locator.strip_prefix("https://github.com/")
                        .ok_or_else(|| observation("F", "source.candidates", "candidate-url-invalid"))?;
                    let url = format!("https://api.github.com/repos/{repo_path}/releases/tags/latest");
                    let response = github_read(&url)?;
                    cached[index] = Some(if response.status == 404 { None } else {
                        if response.status != 200 { return Err(observation("F", "release", format!("candidate-http-status: {}", response.status))); }
                        let release: Value = serde_json::from_slice(&response.body).map_err(|_| observation("F", "release", "release-json-invalid"))?;
                        if release["tag_name"].as_str() != Some("latest")
                            || release.get("draft") != Some(&Value::Bool(false))
                            || !release["target_commitish"].as_str().is_some_and(|sha| commit_reference(sha).is_some()) {
                            return Err(observation("F", "release", "candidate-release-invalid"));
                        }
                        Some(release)
                    });
                }
                if let Some(Some(release)) = &cached[index] {
                    if release["target_commitish"].as_str() == Some(sha) { return Ok((release.clone(), Some(locator.to_owned()))); }
                }
            }
        }
        if commit.is_some() || history.len() < 50 { return Err(observation("F", "release", "release-branch-not-found")); }
        page += 1;
        if page > 100 { return Err(observation("F", "release", "release-branch-history-limit")); }
    }
}

pub fn release(manifest: &Value, ref_translated: bool, fetch_manifest: bool) -> Result<Value> {
    if !std::path::Path::new("/usr/bin/curl").is_file() {
        return Err(observation("F", "source", "curl-absent"));
    }
    let (_username, token) = forgejo_credentials()?;
    let source = &manifest["source"];
    let repo = source["release_repo"]
        .as_str()
        .ok_or_else(|| observation("F", "source.release_repo", "release-repo-absent"))?;
    let reference = source["ref"]
        .as_str()
        .ok_or_else(|| observation("F", "source.ref", "release-ref-absent"))?;
    let api = url::Url::parse("https://git.home.arpa/api/v1/repos/")
        .map_err(|e| observation("F", "source", e.to_string()))?;
    let release_url = |tag: &str| -> Result<url::Url> {
        let mut url = api.clone();
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| observation("F", "source", "forge-path-invalid"))?;
        segments.pop_if_empty();
        for part in repo.split('/') {
            segments.push(part);
        }
        segments.extend(["releases", "tags", tag]);
        drop(segments);
        Ok(url)
    };
    let commit = commit_reference(reference);
    let candidate_mode = source.get("candidates").is_some_and(|value| !value.is_null());
    let (release, candidate): (Value, Option<String>) = if candidate_mode {
        candidate_selection(source, &api, repo, reference, &token)?
    } else { (if let Some((lookup_tag, _)) = &commit {
        let response = https(release_url(lookup_tag)?.as_str(), &token)?;
        if response.status != 200 {
            return Err(observation("F", "release", format!("release-http-status: {}", response.status)));
        }
        let release: Value = serde_json::from_slice(&response.body)
            .map_err(|e| observation("F", "release", e.to_string()))?;
        if release["tag_name"].as_str() != Some(lookup_tag.as_str()) {
            return Err(observation("F", "release.tag_name", "release-ref-mismatch"));
        }
        release
    } else {
        if reference.is_empty() || reference.starts_with('/') || reference.contains("..")
            || !reference.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        {
            return Err(observation("F", "source.ref", "release-ref-invalid"));
        }
        let mut repo_url = api.clone();
        {
            let mut segments = repo_url.path_segments_mut()
                .map_err(|_| observation("F", "source", "forge-path-invalid"))?;
            segments.pop_if_empty();
            for part in repo.split('/') { segments.push(part); }
        }
        let read_page = |kind: &str, page: usize| -> Result<Vec<Value>> {
            let mut url = repo_url.clone();
            url.path_segments_mut().map_err(|_| observation("F", "source", "forge-path-invalid"))?.push(kind);
            {
                let mut query = url.query_pairs_mut();
                if kind == "commits" { query.append_pair("sha", reference); }
                query.append_pair("limit", "50").append_pair("page", &page.to_string());
            }
            let response = https(url.as_str(), &token)?;
            if response.status != 200 {
                return Err(observation("F", "release", format!("release-http-status: {}", response.status)));
            }
            let value: Value = serde_json::from_slice(&response.body)
                .map_err(|_| observation("F", "release", "release-json-invalid"))?;
            value.as_array().filter(|rows| rows.iter().all(Value::is_object)).cloned()
                .ok_or_else(|| observation("F", "release", if kind == "releases" { "release-list-invalid" } else { "release-branch-history-invalid" }))
        };
        let mut releases = Vec::new();
        let mut complete = false;
        for page in 1..=100 {
            let rows = read_page("releases", page)?;
            let short = rows.len() < 50;
            releases.extend(rows);
            if short { complete = true; break; }
        }
        if !complete { return Err(observation("F", "release", "release-list-limit")); }
        releases.retain(|row| {
            let draft = match row.get("draft") {
                None | Some(Value::Null | Value::Bool(false)) => false,
                Some(Value::Bool(true)) => true,
                Some(Value::Number(n)) => n.as_f64().map_or(true, |v| v != 0.0),
                Some(Value::String(s)) => !s.is_empty(),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(Value::Object(o)) => !o.is_empty(),
            };
            !draft
                && row.get("target_commitish").and_then(Value::as_str)
                    .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        });
        releases.sort_by(|a, b| {
            let time_a = a.get("created_at").and_then(Value::as_str).unwrap_or("");
            let time_b = b.get("created_at").and_then(Value::as_str).unwrap_or("");
            let id_a = a.get("id").and_then(Value::as_i64).unwrap_or(0);
            let id_b = b.get("id").and_then(Value::as_i64).unwrap_or(0);
            (time_b, id_b).cmp(&(time_a, id_a))
        });
        let targets: std::collections::HashSet<String> = releases.iter()
            .filter_map(|row| row["target_commitish"].as_str().map(str::to_owned)).collect();
        let mut history = std::collections::HashSet::new();
        let mut complete = false;
        for page in 1..=100 {
            let rows = read_page("commits", page)?;
            let short = rows.len() < 50;
            history.extend(rows.iter().filter_map(|row| row["sha"].as_str().map(str::to_owned)));
            if targets.is_subset(&history) || short { complete = true; break; }
        }
        if !complete { return Err(observation("F", "release", "release-branch-history-limit")); }
        let release = releases.into_iter().find(|row| row["target_commitish"].as_str().is_some_and(|sha| history.contains(sha)))
            .ok_or_else(|| observation("F", "release", "release-branch-not-found"))?;
        let sha = release["target_commitish"].as_str().unwrap_or("");
        let prefixed = format!("sha-{sha}");
        if !matches!(release["tag_name"].as_str(), Some(tag) if tag == sha || tag == prefixed) {
            return Err(observation("F", "release.tag_name", "release-ref-mismatch"));
        }
        release
    }, None) };
    let assets = release["assets"]
        .as_array()
        .ok_or_else(|| observation("F", "release.assets", "release-assets-absent"))?;
    let component = repo.split('/').nth(1).unwrap_or("");
    let sidecar_name = format!("{component}-{}.sha256", std::env::consts::ARCH);
    let asset_url = |name: &str| -> Result<String> {
        let found: Vec<_> = assets
            .iter()
            .filter(|a| a["name"].as_str() == Some(name))
            .collect();
        if found.len() != 1 {
            return Err(observation(
                "F",
                name,
                "release-evidence-absent-or-ambiguous",
            ));
        }
        let value = found[0]["browser_download_url"]
            .as_str()
            .ok_or_else(|| observation("F", name, "release-evidence-url-absent"))?;
        let url = url::Url::parse(value).map_err(|e| observation("F", name, e.to_string()))?;
        if let Some(locator) = &candidate {
            let prefix = format!("{locator}/releases/download/latest/");
            if !value.starts_with(&prefix) || url.query().is_some() || url.fragment().is_some()
                || url.as_str() != format!("{prefix}{name}") {
                return Err(observation("F", name, "release-evidence-foreign-origin"));
            }
        } else if url.origin() != api.origin() {
            return Err(observation("F", name, "release-evidence-foreign-origin"));
        }
        Ok(value.into())
    };
    let evidence_read = |name: &str| -> Result<HttpsResponse> {
        let url = asset_url(name)?;
        if candidate.is_some() { github_read(&url) } else { https(&url, &token) }
    };
    let release_manifest = if fetch_manifest {
        if !assets.iter().any(|asset| asset["name"].as_str() == Some("cartridge.json")) {
            return Err(Refusal::new("F", "release.assets", "release-manifest-absent",
                "Add the cartridge.json asset to the Release and repeat validation."));
        }
        let response = evidence_read("cartridge.json")?;
        if response.status != 200 {
            return Err(observation("F", "cartridge.json", "release-evidence-http-failed"));
        }
        Some(serde_json::from_slice::<Value>(&response.body)
            .map_err(|_| observation("F", "cartridge.json", "release-manifest-json-invalid"))?)
    } else {
        None
    };
    let sidecar_response = evidence_read(&sidecar_name)?;
    if sidecar_response.status != 200 {
        return Err(observation("F", "sidecar", "release-evidence-http-failed"));
    }
    let sidecar = std::str::from_utf8(&sidecar_response.body)
        .map_err(|e| observation("F", "sidecar", e.to_string()))?;
    let lines: Vec<_> = sidecar
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(observation("F", "sidecar", "sidecar-ambiguous"));
    }
    let parts: Vec<_> = lines[0].split_whitespace().collect();
    let digest = parts
        .first()
        .copied()
        .ok_or_else(|| observation("F", "sidecar", "sidecar-digest-absent"))?;
    seat::field(
        super::XENIA,
        "content_inventory_digest",
        &json!(digest),
        "F",
        "sidecar.digest",
    )?;
    if parts.len() > 2
        || (parts.len() == 2
            && parts[1].trim_start_matches('*') != sidecar_name.trim_end_matches(".sha256"))
    {
        return Err(observation("F", "sidecar", "sidecar-asset-mismatch"));
    }
    let flag_response = evidence_read("release.flag")?;
    if flag_response.status != 200 {
        return Err(observation(
            "F",
            "release.flag",
            "release-evidence-http-failed",
        ));
    }
    let flag: Value = serde_json::from_slice(&flag_response.body)
        .map_err(|e| observation("F", "release.flag", e.to_string()))?;
    seat::form("estate.release-flag.v1", None, &flag, "F", "release.flag")?;
    let revision_matches = match &commit {
        Some((_, sha)) => {
            flag["source_sha"].as_str() == Some(sha.as_str())
                && release.get("target_commitish").and_then(Value::as_str) == Some(sha.as_str())
        }
        None => {
            flag["source_sha"].as_str() == Some(reference)
                || release
                    .get("target_commitish")
                    .is_some_and(|target| target == &flag["source_sha"])
        }
    };
    if flag["component"].as_str() != Some(component) || !revision_matches {
        return Err(observation(
            "F",
            "release.flag",
            "release-flag-source-mismatch",
        ));
    }
    if !fetch_manifest && !ref_translated && digest != manifest["content_inventory_digest"].as_str().unwrap_or("") {
        return Err(observation(
            "F",
            "content_inventory_digest",
            "release-digest-mismatch",
        ));
    }
    if let Some(flag_digest) = flag.get("sha256") {
        if flag_digest.as_str() != Some(digest) {
            return Err(observation(
                "F",
                "release.flag.sha256",
                "release-flag-digest-mismatch",
            ));
        }
    }
    let mut evidence = json!({"release": release, "sidecar": sidecar, "flag": flag, "digest": digest, "binary_fetched": false});
    if let Some(manifest) = release_manifest {
        evidence["manifest"] = manifest;
    }
    if candidate_mode {
        evidence["source"] = json!(if candidate.is_some() { "candidate" } else { "forge" });
        evidence["candidate_url"] = json!(candidate);
    }
    Ok(evidence)
}
