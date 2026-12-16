//! Local HTTP client for the vault levers. Secrets never enter argv or diagnostics.
use serde_json::{json, Value};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::time::Duration;

const GATE: &str = "/api/v1/access/gate";
const UNLOCK: &str = "/api/v1/storage/vault-unlock/open-the-vault-by-its-passphrase-and-mount-it";
const AUTO: &str = "/api/v1/storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off";

struct EchoGuard { tty: std::fs::File, saved: libc::termios }
impl Drop for EchoGuard {
    fn drop(&mut self) { unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, &self.saved); } }
}

fn secret(prompt: &str) -> Result<String, &'static str> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line).map_err(|_| "vault-input-unreadable")? == 0 {
            return Err("vault-input-required");
        }
        while line.ends_with('\n') || line.ends_with('\r') { line.pop(); }
        return Ok(line);
    }
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| "vault-terminal-unavailable")?;
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), saved.as_mut_ptr()) } != 0 { return Err("vault-terminal-unavailable"); }
    let saved = unsafe { saved.assume_init() };
    let mut hidden = saved;
    hidden.c_lflag &= !libc::ECHO;
    let guard = EchoGuard { tty: tty.try_clone().map_err(|_| "vault-terminal-unavailable")?, saved };
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &hidden) } != 0 { return Err("vault-terminal-unavailable"); }
    write!(tty, "{prompt}: ").and_then(|_| tty.flush()).map_err(|_| "vault-terminal-unavailable")?;
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if tty.read(&mut byte).map_err(|_| "vault-terminal-unavailable")? == 0 || byte[0] == b'\n' || byte[0] == b'\r' { break; }
        if bytes.len() >= 4096 { return Err("vault-input-too-long"); }
        bytes.push(byte[0]);
    }
    drop(guard);
    let _ = writeln!(tty);
    String::from_utf8(bytes).map_err(|_| "vault-input-invalid")
}

fn endpoints() -> Result<Vec<SocketAddr>, &'static str> {
    if let Ok(base) = std::env::var("CADUCEUS_URL") {
        let url = url::Url::parse(&base).map_err(|_| "vault-local-url-invalid")?;
        if url.scheme() != "http" || url.username() != "" || url.password().is_some() || url.path() != "/" || url.query().is_some() || url.fragment().is_some() { return Err("vault-local-url-invalid"); }
        let host = url.host_str().ok_or("vault-local-url-invalid")?;
        if host != "localhost" && host != "127.0.0.1" && host != "[::1]" { return Err("vault-local-url-invalid"); }
        let port = url.port_or_known_default().ok_or("vault-local-url-invalid")?;
        return Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
    }
    if let Ok(bind) = crate::shared::config::declared_bind() {
        return Ok(vec![SocketAddr::from(([127, 0, 0, 1], bind.port()))]);
    }
    Ok(vec![SocketAddr::from(([127, 0, 0, 1], 3014)), SocketAddr::from(([127, 0, 0, 1], 8787))])
}

fn exchange(addr: SocketAddr, method: &str, path: &str, body: &Value) -> Result<(u16, Value), &'static str> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|_| "vault-serve-unavailable")?;
    stream.set_read_timeout(Some(Duration::from_secs(330))).map_err(|_| "vault-serve-unavailable")?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).map_err(|_| "vault-serve-unavailable")?;
    let payload = if method == "GET" { Vec::new() } else { serde_json::to_vec(body).map_err(|_| "vault-request-invalid")? };
    let header = format!("{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    stream.write_all(header.as_bytes()).and_then(|_| stream.write_all(&payload)).map_err(|_| "vault-serve-unavailable")?;
    let mut response = Vec::new();
    stream.take(4 * 1024 * 1024 + 1).read_to_end(&mut response).map_err(|_| "vault-serve-unavailable")?;
    if response.len() > 4 * 1024 * 1024 { return Err("vault-response-too-large"); }
    let split = response.windows(4).position(|part| part == b"\r\n\r\n").ok_or("vault-response-invalid")?;
    let header = std::str::from_utf8(&response[..split]).map_err(|_| "vault-response-invalid")?;
    let status = header.lines().next().and_then(|line| line.split_whitespace().nth(1)).and_then(|v| v.parse().ok()).ok_or("vault-response-invalid")?;
    let value = serde_json::from_slice(&response[split + 4..]).map_err(|_| "vault-response-invalid")?;
    Ok((status, value))
}

fn gate() -> Result<(SocketAddr, Value), &'static str> {
    for addr in endpoints()? {
        if let Ok((status, value)) = exchange(addr, "GET", GATE, &Value::Null) {
            if (200..300).contains(&status) && value.get("ok").and_then(Value::as_bool) == Some(true) { return Ok((addr, value)); }
        }
    }
    Err("vault-gate-unavailable")
}

fn run_inner(args: &[String]) -> Result<i32, &'static str> {
    let (addr, status) = gate()?;
    if args == ["status"] {
        println!("{status}");
        return Ok(0);
    }
    let (path, body, secrets) = if args == ["unlock"] {
        let password = secret("Vault password")?;
        (UNLOCK, json!({"password": password}), vec![password])
    } else if args == ["auto-unlock", "on"] || args == ["auto-unlock", "off"] {
        if status.pointer("/pin/readable").and_then(Value::as_bool) != Some(true) { return Err("vault-pin-status-unreadable"); }
        let pin_required = status.pointer("/pin/pin_required").and_then(Value::as_bool).ok_or("vault-pin-status-unreadable")?;
        let enabled = args[1] == "on";
        let mut body = json!({"enabled": enabled});
        let mut secrets = Vec::new();
        if pin_required {
            let pin = secret("Appliance PIN")?;
            body["flags"] = json!({"exousia": {"pin": pin}});
            secrets.push(pin);
        }
        if !enabled {
            let passphrase = secret("Vault password")?;
            body["passphrase"] = json!(passphrase);
            secrets.push(passphrase);
        }
        (AUTO, body, secrets)
    } else { return Err("vault-command-invalid"); };
    let (http, receipt) = exchange(addr, "POST", path, &body)?;
    let success = (200..300).contains(&http)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false)
        && receipt.get("success").and_then(Value::as_bool) != Some(false)
        && (receipt.get("ok").and_then(Value::as_bool) == Some(true)
            || receipt.get("success").and_then(Value::as_bool) == Some(true));
    let signal = receipt.get("firstMissingSignal").and_then(Value::as_str)
        .filter(|s| secrets.iter().all(|secret| secret.is_empty() || !s.contains(secret)))
        .unwrap_or(if success { "vault-operation-complete" } else { "vault-operation-refused" });
    println!("{}", json!({"ok": success, "firstMissingSignal": signal}));
    Ok(if success { 0 } else { 1 })
}

pub(crate) fn run(args: &[String]) -> i32 {
    match run_inner(args) { Ok(code) => code, Err(signal) => { eprintln!("{signal}"); 1 } }
}
