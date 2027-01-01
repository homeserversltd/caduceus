//! Local HTTP client for the vault levers. Secrets never enter argv or diagnostics.
use crate::protocol::receipt_fields::ReceiptFields;
use super::cli_staff::exchange_unix;
use serde_json::{json, Value};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::time::Duration;

const REPLY_LIMIT: usize = 4 * 1024 * 1024;
// The breaker door allows 300 seconds for the full Backblaze and Keyman flow.
const VAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(330);
const GATE: &str = "/api/v1/access/gate";
const UNLOCK: &str = "/api/v1/storage/vault-unlock/open-the-vault-by-its-passphrase-and-mount-it";
const AUTO: &str = "/api/v1/storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off";
const BREAKER: &str = "/api/v1/storage/keyman-vault/evict-the-factory-skeleton-key-and-flip-the-ownership-breaker";
const BREAKER_CONFIRMATION: &str = "FLIP THE BREAKER";

struct EchoGuard {
    tty: std::fs::File,
    saved: libc::termios,
}
impl Drop for EchoGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, &self.saved);
        }
    }
}

fn secret(prompt: &str) -> Result<String, &'static str> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        if io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|_| "vault-input-unreadable")?
            == 0
        {
            return Err("vault-input-required");
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        return Ok(line);
    }
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "vault-terminal-unavailable")?;
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), saved.as_mut_ptr()) } != 0 {
        return Err("vault-terminal-unavailable");
    }
    let saved = unsafe { saved.assume_init() };
    let mut hidden = saved;
    hidden.c_lflag &= !libc::ECHO;
    let guard = EchoGuard {
        tty: tty.try_clone().map_err(|_| "vault-terminal-unavailable")?,
        saved,
    };
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &hidden) } != 0 {
        return Err("vault-terminal-unavailable");
    }
    write!(tty, "{prompt}: ")
        .and_then(|_| tty.flush())
        .map_err(|_| "vault-terminal-unavailable")?;
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if tty
            .read(&mut byte)
            .map_err(|_| "vault-terminal-unavailable")?
            == 0
            || byte[0] == b'\n'
            || byte[0] == b'\r'
        {
            break;
        }
        if bytes.len() >= 4096 {
            return Err("vault-input-too-long");
        }
        bytes.push(byte[0]);
    }
    drop(guard);
    let _ = writeln!(tty);
    String::from_utf8(bytes).map_err(|_| "vault-input-invalid")
}

fn confirm_breaker() -> Result<(), &'static str> {
    eprintln!("WARNING: Flipping the breaker permanently removes factory recovery.");
    eprintln!("The physical Appliance Skeleton Key sticker will no longer work as the root password or vault recovery key.");
    eprintln!("HOMESERVER LLC cannot recover this device if you forget the Owner Password.");
    eprintln!("Configured HomeServer Backblaze B2 Restic backups are automatically rekeyed in place to the Owner Password. Update your offline recovery records.");
    eprintln!("Change any HomeServer web app accounts still using the initial sticker password inside each app.");

    let mut line = String::new();
    if io::stdin().is_terminal() {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| "vault-terminal-unavailable")?;
        write!(tty, "Type {BREAKER_CONFIRMATION} to continue: ")
            .and_then(|_| tty.flush())
            .map_err(|_| "vault-terminal-unavailable")?;
        io::BufReader::new(tty)
            .read_line(&mut line)
            .map_err(|_| "vault-input-unreadable")?;
    } else {
        eprintln!("Type {BREAKER_CONFIRMATION} to continue:");
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|_| "vault-input-unreadable")?;
    }
    if line.trim() != BREAKER_CONFIRMATION {
        return Err("vault-flip-breaker-cancelled");
    }
    Ok(())
}

fn explicit_endpoint() -> Result<Option<SocketAddr>, &'static str> {
    if let Some(base) = std::env::var_os("CADUCEUS_URL") {
        let base = base.to_str().ok_or("vault-local-url-invalid")?;
        let url = url::Url::parse(base).map_err(|_| "vault-local-url-invalid")?;
        if url.scheme() != "http"
            || url.username() != ""
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("vault-local-url-invalid");
        }
        let host = url.host_str().ok_or("vault-local-url-invalid")?;
        if host != "localhost" && host != "127.0.0.1" && host != "[::1]" {
            return Err("vault-local-url-invalid");
        }
        let port = url
            .port_or_known_default()
            .ok_or("vault-local-url-invalid")?;
        return Ok(Some(SocketAddr::from(([127, 0, 0, 1], port))));
    }
    Ok(None)
}

fn fallback_endpoints() -> Vec<SocketAddr> {
    if let Ok(bind) = crate::shared::config::declared_bind() {
        return vec![SocketAddr::from(([127, 0, 0, 1], bind.port()))];
    }
    vec![SocketAddr::from(([127, 0, 0, 1], 3014)), SocketAddr::from(([127, 0, 0, 1], 8787))]
}

fn exchange_tcp(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &Value,
) -> Result<(u16, Value), &'static str> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|_| "vault-serve-unavailable")?;
    stream
        .set_read_timeout(Some(VAULT_REPLY_TIMEOUT))
        .map_err(|_| "vault-serve-unavailable")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "vault-serve-unavailable")?;
    let payload = if method == "GET" {
        Vec::new()
    } else {
        serde_json::to_vec(body).map_err(|_| "vault-request-invalid")?
    };
    let header = format!("{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&payload))
        .map_err(|_| "vault-serve-unavailable")?;
    let mut response = Vec::new();
    stream
        .take(REPLY_LIMIT as u64 + 1)
        .read_to_end(&mut response)
        .map_err(|_| "vault-serve-unavailable")?;
    if response.len() > REPLY_LIMIT {
        return Err("vault-response-too-large");
    }
    let split = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("vault-response-invalid")?;
    let header = std::str::from_utf8(&response[..split]).map_err(|_| "vault-response-invalid")?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or("vault-response-invalid")?;
    let value =
        serde_json::from_slice(&response[split + 4..]).map_err(|_| "vault-response-invalid")?;
    Ok((status, value))
}

#[derive(Clone, Copy)]
enum Carrier {
    Unix,
    Tcp(SocketAddr),
}

impl Carrier {
    fn exchange(self, method: &str, path: &str, body: &Value, dispatched: &mut bool) -> Result<(u16, Value), &'static str> {
        match self {
            Self::Tcp(addr) => exchange_tcp(addr, method, path, body),
            Self::Unix => {
                let payload = if method == "GET" { Vec::new() } else {
                    serde_json::to_vec(body).map_err(|_| "vault-request-invalid")?
                };
                let (status, bytes) = exchange_unix(
                    method, path, &payload, VAULT_REPLY_TIMEOUT, REPLY_LIMIT, dispatched,
                ).map_err(|error| match error.signal() {
                    "caduceus-serve-response-invalid" => "vault-response-invalid",
                    "caduceus-serve-response-too-large" => "vault-response-too-large",
                    _ => "vault-serve-unavailable",
                })?;
                let value = serde_json::from_slice(&bytes).map_err(|_| "vault-response-invalid")?;
                Ok((status, value))
            }
        }
    }
}

fn gate() -> Result<(Carrier, Value), &'static str> {
    let accepted = |status: u16, value: &Value| (200..300).contains(&status) && value["ok"] == true;
    let endpoints = if let Some(addr) = explicit_endpoint()? {
        vec![addr]
    } else {
        let mut dispatched = false;
        match Carrier::Unix.exchange("GET", GATE, &Value::Null, &mut dispatched) {
            Ok((status, value)) if accepted(status, &value) => return Ok((Carrier::Unix, value)),
            Err("vault-serve-unavailable") if !dispatched => fallback_endpoints(),
            _ => return Err("vault-gate-unavailable"),
        }
    };
    for addr in endpoints {
        let carrier = Carrier::Tcp(addr);
        if let Ok((status, value)) = carrier.exchange("GET", GATE, &Value::Null, &mut false) {
            if accepted(status, &value) { return Ok((carrier, value)); }
        }
    }
    Err("vault-gate-unavailable")
}

#[derive(Clone, Copy)]
enum Operation {
    Status,
    Unlock,
    AutoUnlock(bool),
    FlipBreaker,
}

struct Command {
    words: &'static [&'static str],
    operation: Operation,
}

// This table is both the accepted grammar and the operation dispatch map.
const COMMANDS: &[Command] = &[
    Command {
        words: &["status"],
        operation: Operation::Status,
    },
    Command {
        words: &["unlock"],
        operation: Operation::Unlock,
    },
    Command {
        words: &["auto-unlock", "on"],
        operation: Operation::AutoUnlock(true),
    },
    Command {
        words: &["auto-unlock", "off"],
        operation: Operation::AutoUnlock(false),
    },
    Command {
        words: &["flip-breaker"],
        operation: Operation::FlipBreaker,
    },
];

fn command_args(command: &Command) -> String {
    command.words.join(" ")
}

fn command_line(command: &Command) -> String {
    format!("caduceus vault {}", command_args(command))
}

fn exact_command(args: &[String]) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| {
        args.iter()
            .map(String::as_str)
            .eq(command.words.iter().copied())
    })
}

fn is_prefix(args: &[String], command: &Command) -> bool {
    args.len() < command.words.len()
        && args
            .iter()
            .zip(command.words.iter())
            .all(|(arg, word)| arg.as_str() == *word)
}

fn print_help() {
    println!(
        "{}",
        COMMANDS
            .iter()
            .map(command_line)
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1)
                .min(row[j] + 1)
                .min(diagonal + usize::from(a != b));
            diagonal = above;
        }
    }
    row[right.len()]
}

fn refusal(
    args: &[String],
    stopped_at: &str,
    walked: &[&str],
    valid_commands: Vec<String>,
    nearest: Option<String>,
    next_commands: Vec<String>,
) -> i32 {
    // Never reflect arbitrary argv: this leaf accepts secret-bearing operations.
    let words: Vec<&str> = (0..args.len())
        .map(|index| walked.get(index).copied().unwrap_or("<not-a-command>"))
        .collect();
    let signal = "vault-command-invalid";
    println!(
        "{}",
        json!({
            "schema": "caduceus.staff.receipt.v1", "ok": false,
            "first_missing_signal": signal, "door_signal": signal, "mutation_performed": false,
            "stop": {"noun": "vault", "verb": "command"},
            "observed": {"words": words, "walked": walked, "stopped_at": stopped_at},
            "could_change_to": {
                "valid_commands": valid_commands,
                "nearest": nearest,
                "next_commands": next_commands
            },
            "attempt": {"attempted": false, "step": "command-walk"},
            "final_receipt": {"ok": false, "first_missing_signal": signal}
        })
    );
    2
}

fn fork(args: &[String], prefix: &[&str], stopped_at: &str) -> i32 {
    let commands: Vec<&Command> = COMMANDS
        .iter()
        .filter(|command| {
            prefix.len() <= command.words.len()
                && prefix
                    .iter()
                    .zip(command.words.iter())
                    .all(|(part, word)| part == word)
        })
        .collect();
    let mut valid_commands = Vec::new();
    let mut next_commands = Vec::new();
    for command in &commands {
        let remaining = command.words[prefix.len()..].join(" ");
        if !valid_commands.contains(&remaining) {
            valid_commands.push(remaining);
        }
        let line = format!("{} --help", command_line(command));
        if !next_commands.contains(&line) {
            next_commands.push(line);
        }
    }
    refusal(
        args,
        stopped_at,
        prefix,
        valid_commands,
        None,
        next_commands,
    )
}

fn invalid(args: &[String]) -> i32 {
    // Extra words after an otherwise complete command point back to that command.
    if let Some(command) = COMMANDS
        .iter()
        .filter(|command| {
            args.len() > command.words.len()
                && args
                    .iter()
                    .zip(command.words.iter())
                    .all(|(arg, word)| arg.as_str() == *word)
        })
        .max_by_key(|command| command.words.len())
    {
        let walked: Vec<&str> = command.words.to_vec();
        return refusal(
            args,
            "argument-walk",
            &walked,
            vec![command_args(command)],
            Some(command_args(command)),
            vec![command_line(command)],
        );
    }

    let matched = COMMANDS
        .iter()
        .map(|command| {
            args.iter()
                .zip(command.words.iter())
                .take_while(|(arg, word)| arg.as_str() == **word)
                .count()
        })
        .max()
        .unwrap_or(0);
    let candidates: Vec<&Command> = COMMANDS
        .iter()
        .filter(|command| {
            matched < command.words.len()
                && args
                    .iter()
                    .take(matched)
                    .zip(command.words.iter())
                    .all(|(arg, word)| arg.as_str() == *word)
        })
        .collect();
    let offending = args.get(matched).map(String::as_str).unwrap_or("");
    let mut children: Vec<&str> = Vec::new();
    for command in &candidates {
        let child = command.words[matched];
        if !children.contains(&child) {
            children.push(child);
        }
    }
    let best_distance = children
        .iter()
        .map(|child| levenshtein(offending, child))
        .min()
        .unwrap_or(0);
    let nearest_children: Vec<&str> = children
        .iter()
        .copied()
        .filter(|child| levenshtein(offending, child) == best_distance)
        .collect();
    let nearest = nearest_children.first().map(|child| (*child).to_string());
    let mut valid_commands = Vec::new();
    let mut next_commands = Vec::new();
    for command in &candidates {
        let child = command.words[matched];
        let remaining = command.words[matched..].join(" ");
        if !valid_commands.contains(&remaining) {
            valid_commands.push(remaining);
        }
        if nearest_children.contains(&child) {
            let line = command_line(command);
            if !next_commands.contains(&line) {
                next_commands.push(line);
            }
        }
    }
    let walked: Vec<&str> = args.iter().take(matched).map(String::as_str).collect();
    refusal(
        args,
        "command-walk",
        &walked,
        valid_commands,
        nearest,
        next_commands,
    )
}

fn pin_required(status: &Value) -> Result<bool, &'static str> {
    if status.pointer("/pin/readable").and_then(Value::as_bool) != Some(true) {
        return Err("vault-pin-status-unreadable");
    }
    status
        .pointer("/pin/pin_required")
        .and_then(Value::as_bool)
        .ok_or("vault-pin-status-unreadable")
}

fn run_inner(operation: Operation) -> Result<i32, &'static str> {
    if matches!(operation, Operation::FlipBreaker) {
        confirm_breaker()?;
    }
    let (carrier, status) = gate()?;
    let (path, body, secrets) = match operation {
        Operation::Status => {
            println!("{status}");
            return Ok(0);
        }
        Operation::Unlock => {
            let password = secret("Vault password")?;
            (UNLOCK, json!({"password": password}), vec![password])
        }
        Operation::AutoUnlock(enabled) => {
            let pin_required = pin_required(&status)?;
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
        }
        Operation::FlipBreaker => {
            let pin = if pin_required(&status)? {
                let pin = secret("Appliance PIN")?;
                if pin.is_empty() {
                    return Err("exousia-pin-required");
                }
                Some(pin)
            } else {
                None
            };
            let password = secret("Current Owner Password")?;
            if password.is_empty() {
                return Err("vault-owner-password-required");
            }
            let mut body = json!({
                "owner_password": password,
                "confirm_evict_factory_skeleton_key": true,
            });
            let mut secrets = vec![password];
            if let Some(pin) = pin {
                body["flags"] = json!({"exousia": {"pin": pin}});
                secrets.push(pin);
            }
            (BREAKER, body, secrets)
        }
    };
    let (http, receipt) = carrier.exchange("POST", path, &body, &mut false)?;
    let success = (200..300).contains(&http)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false)
        && receipt.get("success").and_then(Value::as_bool) != Some(false)
        && (receipt.get("ok").and_then(Value::as_bool) == Some(true)
            || receipt.get("success").and_then(Value::as_bool) == Some(true));
    let signal = receipt
        .receipt_signal()
        .filter(|s| {
            secrets
                .iter()
                .all(|secret| secret.is_empty() || !s.contains(secret))
        })
        .unwrap_or(if success {
            "vault-operation-complete"
        } else {
            "vault-operation-refused"
        });
    if success {
        println!("{}", json!({"ok": true, "first_missing_signal": null}));
    } else {
        print_refusal(signal);
    }
    Ok(if success { 0 } else { 1 })
}

fn print_refusal(signal: &str) {
    println!("{}", json!({"ok": false, "first_missing_signal": signal,
        "next_commands": ["caduceus vault --help", "caduceus vault status"]}));
}

pub(crate) fn run(args: &[String]) -> i32 {
    let is_help = |arg: &String| matches!(arg.as_str(), "--help" | "-h");
    let first_command = args.get(..1).and_then(exact_command);
    if let Some(command) =
        first_command.filter(|cmd| matches!(cmd.operation, Operation::FlipBreaker))
    {
        if args.len() == 2 && is_help(&args[1]) {
            println!("{}", command_line(command));
            println!("Permanently remove the factory Skeleton Key from root and vault recovery.");
            println!("Type {BREAKER_CONFIRMATION} to confirm. Enter the Appliance PIN (if required)");
            println!("and the current Owner Password when prompted. Never pass credentials in argv.");
            return 0;
        }
    } else if args.iter().any(is_help) {
        print_help();
        return 0;
    }
    if let Some(command) = exact_command(args) {
        return match run_inner(command.operation) {
            Ok(code) => code,
            Err(signal) => {
                print_refusal(signal);
                if matches!(signal, "vault-input-required" | "vault-local-url-invalid") { 2 } else { 1 }
            }
        };
    }
    if args.is_empty() || COMMANDS.iter().any(|command| is_prefix(args, command)) {
        let prefix: Vec<&str> = args.iter().map(String::as_str).collect();
        return fork(args, &prefix, "fork");
    }
    invalid(args)
}
