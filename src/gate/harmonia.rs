use crate::protocol::receipt_fields::ReceiptFields;
use crate::shared::paths;
use crate::shared::config;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
#[cfg(leaf_pid2)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub const DEFAULT_HARMONIA_BIN: &str = paths::HARMONIA_BIN;
const HARMONIA_UPDATE_NOW_BAND: &str =
    "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now";

// Match receipt options only after the operation and its operands. In
// particular, interactable list owns its own --json argument.
fn update_receipt_options(args: &[&str]) -> bool {
    matches!(
        args,
        [] | ["--json"]
            | ["--intent-id", _]
            | ["--json", "--intent-id", _]
            | ["--intent-id", _, "--json"]
    )
}

fn harmonia_band(argv: &[String]) -> Option<&'static str> {
    let tail: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
    Some(match tail.as_slice() {
        ["update", "--check", options @ ..] if update_receipt_options(options) =>
            "appliance/harmonia-update-engine/verify-whether-a-harmonia-update-is-available-and-record-the-check",
        ["update", "--apply", options @ ..] if update_receipt_options(options) =>
            HARMONIA_UPDATE_NOW_BAND,
        ["update-module", _, "--module", _, "--apply", options @ ..] if update_receipt_options(options) =>
            "appliance/harmonia-update-engine/converge-one-named-harmonia-module-on-this-appliance-now",
        ["update-module", _, "--module", _, options @ ..] if update_receipt_options(options) =>
            "appliance/harmonia-update-engine/verify-one-named-harmonia-module-on-this-appliance-without-applying",
        ["interactable", "list", "--all", "--json"] => "appliance/harmonia-pending-interactables/list-every-pending-harmonia-interactable",
        ["interactable", "run", _] => "appliance/harmonia-pending-interactables/run-one-pending-harmonia-interactable-by-its-id",
        ["interactable", "silence", _] => "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-on-by-its-id",
        ["interactable", "unsilence", _] => "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-off-by-its-id",
        _ => return None,
    })
}
const HARMONIA_PRESS_LONG_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

pub fn load_profile_value() -> Result<Value, String> {
    Ok(config::carapace().clone())
}

pub fn route(route_key: &str) -> Result<Value, String> {
    let profile = load_profile_value()?;
    profile
        .get("harmonia_routes")
        .and_then(|routes| routes.get(route_key))
        .cloned()
        .ok_or_else(|| format!("caduceus-harmonia-route-missing:{route_key}"))
}

fn declared_args(route: &Value) -> impl Iterator<Item = &str> {
    route
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

pub fn build_argv(route: &Value, rest: &[String]) -> Result<Vec<String>, String> {
    let bin = route
        .get("bin")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_HARMONIA_BIN)
        .to_string();
    let mut args = declared_args(route).map(str::to_owned).collect::<Vec<_>>();
    if let Some(flags) = route.get("flags").and_then(Value::as_object) {
        for flag in rest {
            if let Some(extra) = flags.get(flag).and_then(Value::as_array) {
                for item in extra {
                    if let Some(arg) = item.as_str() {
                        args.push(arg.to_string());
                    }
                }
            }
        }
    }
    if route
        .get("positional")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        args.extend(rest.iter().cloned());
    }
    let mut argv = vec![bin];
    argv.extend(args);
    Ok(argv)
}

struct InvocationOutput {
    stdout: String,
    stderr: String,
    success: bool,
    exit_code: i32,
}

fn create_transcripts() -> io::Result<(String, File, File)> {
    let directory = config::path(paths::HARMONIA_TRANSCRIPTS);
    fs::create_dir_all(&directory)?;

    for _ in 0..3 {
        let invocation_id = uuid::Uuid::new_v4().to_string();
        let stdout_path = directory.join(format!("{invocation_id}.stdout"));
        let stderr_path = directory.join(format!("{invocation_id}.stderr"));
        let open_transcript = |path: &std::path::Path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
        };
        let stdout = match open_transcript(&stdout_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let stderr = match open_transcript(&stderr_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        return Ok((invocation_id, stdout, stderr));
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique Harmonia transcript files",
    ))
}

fn strip_manager_footer(stderr: &mut String, invocation_id: &str) -> Option<(i32, bool)> {
    let without_final_newline = stderr.strip_suffix('\n')?;
    let (body, footer) = without_final_newline.rsplit_once('\n')?;
    let marker = format!("__CADUCEUS_HARMONIA_EXIT_V1_{invocation_id}__|");
    let values = footer.strip_prefix(&marker)?;
    let (exit_kind, exit_status) = values.split_once('|')?;
    if exit_status.contains('|') {
        return None;
    }

    let completion = match exit_kind {
        "exited" => {
            let code = exit_status.parse::<i32>().ok()?;
            (code, code == 0)
        }
        "killed" | "dumped" => (-1, false),
        _ => return None,
    };
    stderr.truncate(body.len());
    Some(completion)
}

fn harmonia_press_payload(invocation_id: &str, argv: &[String], intent_id: Option<&str>) -> Option<Value> {
    let tail: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
    let mapped = match tail.as_slice() {
        ["update", "--check", options @ ..] if update_receipt_options(options) => {
            Some(("update-check", Value::Null, json!({})))
        }
        ["update", "--apply", options @ ..] if update_receipt_options(options) => {
            Some(("update", Value::Null, json!({"apply": true})))
        }
        ["update-module", profile, "--module", module, "--apply", options @ ..]
            if update_receipt_options(options) => Some((
                "update-module", json!({"profile_index_json": profile}),
                json!({"module": module, "apply": true}),
            )),
        ["update-module", profile, "--module", module, options @ ..]
            if update_receipt_options(options) => Some((
                "update-module", json!({"profile_index_json": profile}),
                json!({"module": module, "apply": false}),
            )),
        ["interactable", "list", "--all", "--json"] => Some(("interactable/list", Value::Null, json!({"all": true}))),
        ["interactable", "run", id] => Some(("interactable/run", json!({"id": id}), json!({}))),
        ["interactable", "silence", id] => Some(("interactable/silence", json!({"id": id}), json!({}))),
        ["interactable", "unsilence", id] => Some(("interactable/unsilence", json!({"id": id}), json!({}))),
        _ => None,
    };
    if let Some((transition, target, flags)) = mapped {
        // An explicit CLI option already took precedence in the legacy staff path.
        let cli_intent = tail.windows(2).find(|pair| pair[0] == "--intent-id").map(|pair| pair[1]);
        let identity = cli_intent.or(intent_id).map(str::to_owned)
            .unwrap_or_else(|| format!("caduceus-{invocation_id}"));
        let mut input = json!({
            "invocation_id": invocation_id,
            "envelope": {
                "schema": "harmonia.command.v1",
                "intent_id": identity,
                "transition": transition,
                "version": "1.0.0",
                "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "target": target,
            }
        });
        // The one-name seat checks the crossing payload, not the Harmonia envelope.
        match transition {
            "interactable/run" | "interactable/silence" | "interactable/unsilence" => {
                input["id"] = target["id"].clone();
            }
            "update-module" => {
                input["target"] = json!({"module": flags["module"]});
                if flags["apply"] == true {
                    input["flags"] = json!({"apply": true});
                }
            }
            _ => {}
        }
        if flags.as_object().is_some_and(|fields| !fields.is_empty()) {
            input["envelope"]["flags"] = flags;
        }
        return Some(input);
    }
    None
}

// The staff band owns systemd-run and its dollar escaping. The transient
// service itself remains systemd-owned if this caller is restarted.
fn invoke_harmonia_press_band(
    invocation_id: &str,
    argv: &[String],
    intent_id: Option<&str>,
    stdout_file: &File,
    stderr_file: &File,
) -> io::Result<std::process::ExitStatus> {
    let invalid_argv = || io::Error::new(io::ErrorKind::InvalidInput, "caduceus-harmonia-update-argv-invalid");
    let band = harmonia_band(argv).ok_or_else(invalid_argv)?;
    let input = harmonia_press_payload(invocation_id, argv, intent_id).ok_or_else(invalid_argv)?;
    crate::gate::snake::crossing_path_with_streamed_output(
        band,
        &input,
        HARMONIA_PRESS_LONG_DEADLINE,
        stdout_file,
        stderr_file,
    )
}

fn invoke_in_transient_service(
    argv: &[String],
    intent_id: Option<&str>,
) -> io::Result<InvocationOutput> {
    let (invocation_id, mut stdout_file, mut stderr_file) = create_transcripts()?;
    let manager_status = invoke_harmonia_press_band(
        &invocation_id,
        argv,
        intent_id,
        &stdout_file,
        &stderr_file,
    )?;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    stdout_file.seek(SeekFrom::Start(0))?;
    stdout_file.read_to_end(&mut stdout_bytes)?;
    stderr_file.seek(SeekFrom::Start(0))?;
    stderr_file.read_to_end(&mut stderr_bytes)?;

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let mut stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let completion = strip_manager_footer(&mut stderr, &invocation_id);
    // A signal-terminated systemd-run can wake the still-alive waiter before the
    // detached child finishes; don't unlink incomplete streams.
    if completion.is_some() || manager_status.code().is_some() {
        let transcript_directory = config::path(paths::HARMONIA_TRANSCRIPTS);
        for stream in ["stdout", "stderr"] {
            let filename = format!("{invocation_id}.{stream}");
            if let Err(error) = fs::remove_file(transcript_directory.join(&filename)) {
                eprintln!("failed to remove Harmonia transcript {filename}: {error}");
            }
        }
    }
    let (exit_code, success) = completion.unwrap_or((
        manager_status.code().unwrap_or(-1),
        manager_status.success(),
    ));
    Ok(InvocationOutput {
        stdout,
        stderr,
        success,
        exit_code,
    })
}

pub fn invoke_body_to_json(route_key: &str, code: i32, body: &str) -> Value {
    let mut fields = serde_json::Map::new();
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        fields.insert(key.to_string(), Value::String(value.to_string()));
    }
    let json_fields = serde_json::from_str::<Value>(body.trim()).ok();
    let typed_string = |key: &str| {
        json_fields
            .as_ref()
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
            .or_else(|| fields.get(key).and_then(Value::as_str))
    };
    let explicit_false = |value: &Value| {
        value.as_bool() == Some(false) || value.as_str().is_some_and(|v| v.trim() == "false")
    };
    let semantic_ok = !json_fields.as_ref().is_some_and(|value| {
        value.get("ok").is_some_and(explicit_false)
            || value.pointer("/final_receipt/ok").is_some_and(explicit_false)
    }) && !fields.get("ok").is_some_and(explicit_false)
        && !fields.get("final_receipt.ok").is_some_and(explicit_false)
        && !fields.get("final_receipt").and_then(Value::as_str)
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .is_some_and(|value| value.get("ok").is_some_and(explicit_false));
    let ok = (code == 0) && semantic_ok;
    let first_signal = json_fields.as_ref().and_then(Value::receipt_signal_field)
        .or_else(|| fields.receipt_signal_field())
        .or_else(|| json_fields.as_ref()?.get("final_receipt")?.receipt_signal_field())
        .and_then(Value::as_str)
        .filter(|signal| !matches!(signal.trim(), "" | "none"))
        .or_else(|| (!ok).then_some("caduceus-harmonia-command-failed"));
    let intent_id = json_fields
        .as_ref()
        .and_then(|value| value.get("intent_id"))
        .and_then(Value::as_str);
    let mut receipt = json!({
        "schema": typed_string("schema").unwrap_or("caduceus.harmonia.invoke.v1"),
        "route": route_key,
        "ok": ok,
        "exitCode": code,
        "body": body,
        "intent_id": intent_id
    });
    if receipt["schema"] == "caduceus.harmonia.invoke.v1" {
        receipt["first_missing_signal"] = json!(first_signal);
    } else {
        receipt["firstMissingSignal"] = json!(first_signal.unwrap_or("none"));
    }
    if let Some(ref parsed) = json_fields {
        if parsed.get("schema").and_then(Value::as_str) == Some("harmonia.receipt.v1") {
            receipt["receiptPayload"] = parsed.get("payload")
                .filter(|value| value.is_object() || value.is_array())
                .unwrap_or(parsed).clone();
            receipt["harmoniaReceipt"] = parsed.clone();
            for key in ["envelope", "observed", "could_change_to", "attempt", "final_receipt"] {
                receipt[key] = parsed.get(key).cloned().unwrap_or(Value::Null);
            }
            receipt["stamps"] = parsed.pointer("/final_receipt/stamps").cloned().unwrap_or(Value::Null);
            return receipt;
        }
    }
    receipt["receiptPayload"] = json_fields.unwrap_or_else(|| Value::String(body.to_owned()));
    receipt
}

fn invoke_argv(
    route_key: &str,
    route_value: &Value,
    argv: &[String],
    intent_id: Option<&str>,
) -> (i32, String) {
    let (bin, output) = match argv.first() {
        Some(bin) => (bin.as_str(), invoke_in_transient_service(argv, intent_id)),
        None => ("", Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))),
    };
    match output {
        Ok(result) => {
            let ok = result.success;
            if route_value
                .get("raw_json")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                // Harmonia receipts are authoritative even when the process refuses.
                // The refusal receipt is emitted on stdout by contract and must not
                // be replaced with sudo/stderr text.
                let body = if result.stdout.is_empty() {
                    result.stderr
                } else {
                    result.stdout
                };
                // Direct-stdout consumers need the payload at the top while
                // retaining the complete answered receipt beside it.
                if matches!(route_key, "update_check" | "interactable_list" | "interactable_silence" | "interactable_unsilence") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(body.trim()) {
                        if parsed.get("schema").and_then(Value::as_str) == Some("harmonia.receipt.v1") {
                            if let Some(mut payload) = parsed.get("payload").and_then(Value::as_object)
                                .or_else(|| parsed.get("observed").and_then(Value::as_object)).cloned() {
                                let receipt_ok = parsed.get("ok").and_then(Value::as_bool);
                                let final_ok = parsed.pointer("/final_receipt/ok").and_then(Value::as_bool);
                                if receipt_ok == Some(false) || final_ok == Some(false) {
                                    payload.insert("ok".into(), Value::Bool(false));
                                } else if !payload.contains_key("ok") && (receipt_ok == Some(true) || final_ok == Some(true)) {
                                    payload.insert("ok".into(), Value::Bool(true));
                                }
                                payload.insert("harmoniaReceipt".into(), parsed);
                                return (if ok { 0 } else { 1 }, Value::Object(payload).to_string());
                            }
                        }
                    }
                }
                return (if ok { 0 } else { 1 }, body);
            }
            let body = format!(
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute={route_key}\nok={ok}\nexit_code={}\ncommand={}\nfirst_missing_signal={}\n",
                result.exit_code,
                bin,
                if ok { "none" } else { "caduceus-harmonia-command-failed" }
            );
            (if ok { 0 } else { 1 }, body)
        }
        Err(err) => {
            let body = format!(
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute={route_key}\nok=false\nfirst_missing_signal=caduceus-harmonia-command-failed:{err}\n"
            );
            (1, body)
        }
    }
}

pub fn invoke(route_key: &str, rest: &[String], dry_run: bool) -> (i32, String) {
    if dry_run {
        let body = format!(
            "schema=caduceus.harmonia.invoke.v1\nmutation=false\nroute={route_key}\nfirst_missing_signal=none\n"
        );
        return (0, body);
    }
    let route_value = match route(route_key) {
        Ok(value) => value,
        Err(err) => {
            let body = format!(
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute={route_key}\nok=false\nfirst_missing_signal={err}\n"
            );
            return (1, body);
        }
    };
    let argv = match build_argv(&route_value, rest) {
        Ok(value) => value,
        Err(err) => {
            let body = format!(
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute={route_key}\nok=false\nfirst_missing_signal={err}\n"
            );
            return (1, body);
        }
    };
    invoke_argv(route_key, &route_value, &argv, None)
}

fn invoke_with_args(route_key: &str, args: &[String], intent_id: Option<&str>) -> (i32, String) {
    let route_value = match route(route_key) {
        Ok(value) => value,
        Err(err) => {
            let body = format!(
                "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute={route_key}\nok=false\nfirst_missing_signal={err}\n"
            );
            return (1, body);
        }
    };
    let bin = route_value
        .get("bin")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_HARMONIA_BIN)
        .to_string();
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(bin);
    argv.extend(args.iter().cloned());
    argv.extend(declared_args(&route_value).map(str::to_owned));
    invoke_argv(route_key, &route_value, &argv, intent_id)
}

pub fn invoke_update_module(module_id: &str, apply: bool) -> (i32, String) {
    invoke_update_module_with_intent(module_id, apply, None)
}

pub(crate) fn invoke_update_module_with_intent(
    module_id: &str,
    apply: bool,
    intent_id: Option<&str>,
) -> (i32, String) {
    let profile_ref = match config::harmonia_profile_index_path() {
        Ok(profile_ref) => profile_ref,
        Err(err) => {
            return (
                1,
                format!("schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute=update_module\nok=false\nfirst_missing_signal={err}\n"),
            )
        }
    };
    let mut args = vec![
        "update-module".to_string(),
        profile_ref,
        "--module".to_string(),
        module_id.to_string(),
    ];
    if apply {
        args.push("--apply".to_string());
    }
    invoke_with_args("update_module", &args, intent_id)
}

const UPDATE_NOW_HISTORY: &str = "/api/v1/appliance/harmonia-update-engine/list-every-harmonia-update-history-entry";
const UPDATE_NOW_HANDOFF_WAIT: Duration = Duration::from_millis(1_000);
const UPDATE_NOW_START_WAIT: Duration = Duration::from_millis(1_800);
const UPDATE_NOW_SYSTEMCTL_WAIT: Duration = Duration::from_millis(150);
const UPDATE_NOW_HANDOFF_POLL: Duration = Duration::from_millis(25);
const HARMONIA_EXIT_MARKER: &str = "__CADUCEUS_HARMONIA_EXIT_V1_";
pub(crate) const UPDATE_WAIT_TIMED_OUT: &str = "harmonia-update-wait-timed-out";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EngineLockObservation {
    Idle,
    Live(u32),
}

pub(crate) fn live_harmonia_engine_pid() -> Result<EngineLockObservation, &'static str> {
    let path = config::path(paths::HARMONIA_ENGINE_LOCK);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(EngineLockObservation::Idle);
        }
        Err(_) => return Err("harmonia-update-lock-unreadable"),
    };
    if !file
        .metadata()
        .map_err(|_| "harmonia-update-lock-unreadable")?
        .is_file()
    {
        return Err("harmonia-update-lock-invalid");
    }
    let mut contents = String::new();
    file.take(128)
        .read_to_string(&mut contents)
        .map_err(|_| "harmonia-update-lock-unreadable")?;
    let pid = contents
        .trim()
        .strip_prefix("pid=")
        .ok_or("harmonia-update-lock-invalid")?
        .parse::<u32>()
        .map_err(|_| "harmonia-update-lock-invalid")?;
    if pid == 0 || pid > i32::MAX as u32 {
        return Err("harmonia-update-lock-invalid");
    }
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if result == 0 {
        return Ok(EngineLockObservation::Live(pid));
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(EngineLockObservation::Idle),
        Some(libc::EPERM) => Ok(EngineLockObservation::Live(pid)),
        _ => Err("harmonia-update-lock-pid-unavailable"),
    }
}

fn fire_engine_pid() -> Result<EngineLockObservation, &'static str> {
    let engine = live_harmonia_engine_pid()?;
    if let EngineLockObservation::Live(pid) = engine {
        // kill(0) also sees zombies. A stale lock naming an exited but
        // unreaped process must not keep a busy retry spinning on a ready fd.
        if fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(") ").is_some_and(|(_, fields)| {
                matches!(fields.as_bytes().first(), Some(b'Z' | b'X'))
            })
        }) {
            return Ok(EngineLockObservation::Idle);
        }
    }
    Ok(engine)
}

/// Wait for the external engine itself, not the staff launcher that started it.
/// `false` means the fire's deadline expired.
#[cfg(leaf_pid2)]
pub(crate) fn wait_for_update_pid(pid: u32, deadline: Instant) -> Result<bool, &'static str> {
    if Instant::now() >= deadline {
        return Ok(false);
    }
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Ok(true),
            _ => Err("harmonia-update-pidfd-unavailable"),
        };
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
    let mut interest = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        // Schedule budgets are at most 86,400 seconds, within poll's i32 ms.
        let millis = remaining.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        match unsafe { libc::poll(&mut interest, 1, millis) } {
            0 => return Ok(false),
            n if n > 0 && interest.revents & (libc::POLLIN | libc::POLLHUP) != 0 => return Ok(true),
            n if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
            _ => return Err("harmonia-update-wait-unavailable"),
        }
    }
}

#[cfg(leaf_pid2)]
pub(crate) enum UpdateWait {
    Idle,
    Exited,
    TimedOut,
}

#[cfg(leaf_pid2)]
pub(crate) fn wait_for_live_update(deadline: Instant) -> Result<UpdateWait, &'static str> {
    if Instant::now() >= deadline {
        return Ok(UpdateWait::TimedOut);
    }
    match fire_engine_pid()? {
        EngineLockObservation::Idle => Ok(UpdateWait::Idle),
        EngineLockObservation::Live(pid) if wait_for_update_pid(pid, deadline)? => Ok(UpdateWait::Exited),
        EngineLockObservation::Live(_) => Ok(UpdateWait::TimedOut),
    }
}

fn try_update_now_handoff_lock() -> Result<Option<File>, &'static str> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(config::path(paths::HARMONIA_UPDATE_HANDOFF_LOCK))
        .map_err(|_| "caduceus-update-handoff-lock-unavailable")?;
    if !file
        .metadata()
        .map_err(|_| "caduceus-update-handoff-lock-unavailable")?
        .is_file()
    {
        return Err("caduceus-update-handoff-lock-invalid");
    }
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(Some(file));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock
        || error.raw_os_error() == Some(libc::EWOULDBLOCK)
        || error.raw_os_error() == Some(libc::EAGAIN)
    {
        Ok(None)
    } else {
        Err("caduceus-update-handoff-lock-unavailable")
    }
}

fn cgroup_for_process(pid: Option<u32>) -> Result<String, &'static str> {
    let path = match pid {
        Some(pid) => format!("/proc/{pid}/cgroup"),
        None => "/proc/self/cgroup".to_string(),
    };
    let contents = fs::read_to_string(path).map_err(|_| "caduceus-update-cgroup-unavailable")?;
    let cgroup = contents.lines().find_map(|line| {
        if let Some((_, path)) = line.split_once("::") {
            return Some(path);
        }
        let mut fields = line.splitn(3, ':');
        let _hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        controllers
            .split(',')
            .any(|controller| controller == "name=systemd")
            .then_some(path)
    });
    cgroup
        .filter(|path| path.starts_with('/') && !path.contains('\0'))
        .map(str::to_owned)
        .ok_or("caduceus-update-cgroup-unavailable")
}

fn transient_unit(cgroup: &str) -> Option<&str> {
    let unit = cgroup.rsplit('/').next()?;
    (unit.starts_with("run-")
        && unit.ends_with(".service")
        && unit.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'@' | b'.')
        }))
    .then_some(unit)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransientOwner {
    ThisInvocation,
    OtherInvocation,
    Unproven,
}

fn marker_invocation_id(text: &str) -> Option<String> {
    let remainder = text.split_once(HARMONIA_EXIT_MARKER)?.1;
    let candidate = remainder.split_once("__|")?.0;
    uuid::Uuid::parse_str(candidate)
        .ok()
        .map(|value| value.to_string())
}

// This is a read-only manager readback. Launch remains exclusively on the
// update-now staff crossing.
fn transient_owner(
    unit: &str,
    expected_cgroup: &str,
    invocation_id: &str,
    deadline: Option<Instant>,
) -> TransientOwner {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return TransientOwner::Unproven;
    }
    let mut command = Command::new("/usr/bin/systemctl");
    command.args(["show", "--no-pager", "--property=ControlGroup", "--property=ExecStopPost", unit]);
    let end = Instant::now() + UPDATE_NOW_SYSTEMCTL_WAIT;
    let Ok(output) = crate::shared::command::capture_sync(&mut command, None,
        deadline.map_or(end, |limit| end.min(limit)), 16 * 1024, 0) else {
        return TransientOwner::Unproven;
    };
    if !output.status.success() { return TransientOwner::Unproven; }
    let Ok(properties) = String::from_utf8(output.stdout) else { return TransientOwner::Unproven; };
    let observed_cgroup = properties
        .lines()
        .find_map(|line| line.strip_prefix("ControlGroup="));
    if observed_cgroup != Some(expected_cgroup) {
        return TransientOwner::Unproven;
    }
    match marker_invocation_id(&properties).as_deref() {
        Some(owner) if owner == invocation_id => TransientOwner::ThisInvocation,
        Some(_) => TransientOwner::OtherInvocation,
        None => TransientOwner::Unproven,
    }
}

fn update_engine_owner(
    pid: u32,
    caduceus_cgroup: &str,
    invocation_id: &str,
    deadline: Option<Instant>,
) -> TransientOwner {
    let Ok(engine_cgroup) = cgroup_for_process(Some(pid)) else {
        return TransientOwner::Unproven;
    };
    let within_caduceus = engine_cgroup == caduceus_cgroup
        || engine_cgroup.starts_with(&format!("{caduceus_cgroup}/"));
    if within_caduceus {
        return TransientOwner::Unproven;
    }
    let Some(unit) = transient_unit(&engine_cgroup) else {
        return TransientOwner::Unproven;
    };
    let owner = transient_owner(unit, &engine_cgroup, invocation_id, deadline);
    match (owner, live_harmonia_engine_pid()) {
        (TransientOwner::ThisInvocation, Ok(EngineLockObservation::Live(current)))
            if current == pid => TransientOwner::ThisInvocation,
        (TransientOwner::OtherInvocation, Ok(EngineLockObservation::Live(current)))
            if current == pid => TransientOwner::OtherInvocation,
        _ => TransientOwner::Unproven,
    }
}

fn update_now_response(
    code: i32,
    ok: bool,
    state: &str,
    signal: &str,
    started_at: Option<&str>,
    invocation_id: Option<&str>,
) -> Value {
    let dispatch = match (state, ok, invocation_id.is_some()) {
        ("started", _, _) => "initiated",
        ("unknown", true, _) => "accepted",
        ("busy", _, true) => "refused-busy",
        ("busy", _, false) => "not-dispatched",
        (_, true, _) => "accepted",
        _ => "not-dispatched",
    };
    let mut body = format!(
        "schema=caduceus.harmonia.invoke.v1\nmutation=true\nroute=update_now\nok={ok}\nexit_code={code}\nstate={state}\ndispatch={dispatch}\noutcome=null\nfirst_missing_signal={signal}\n"
    );
    if let Some(started_at) = started_at {
        body.push_str(&format!("started_at={started_at}\n"));
    }
    if let Some(invocation_id) = invocation_id {
        body.push_str(&format!("invocation_id={invocation_id}\ncorrelation_id={invocation_id}\n"));
    }
    body.push_str(&format!("history={UPDATE_NOW_HISTORY}\n"));
    let mut response = invoke_body_to_json("update_now", code, &body);
    response["state"] = json!(state);
    response["outcome"] = Value::Null;
    response["startedAt"] = json!(started_at);
    response["runId"] = Value::Null;
    response["invocationId"] = json!(invocation_id);
    response["history"] = json!(UPDATE_NOW_HISTORY);
    response
}

fn reap_harmonia_waiter(child: Child) {
    let _ = std::thread::Builder::new()
        .name("caduceus-harmonia-waiter".to_string())
        .spawn(move || {
            let mut child = child;
            let _ = child.wait();
        });
}

pub fn start_update_now_json() -> Value {
    run_update_now(None, &mut None).unwrap_or_else(|signal| {
        update_now_response(1, false, "failed", signal, None, None)
    })
}

#[cfg(leaf_pid2)]
pub(crate) fn start_update_now_for_fire(deadline: Instant) -> Result<(Value, Option<u32>), &'static str> {
    let mut pid = None;
    let receipt = run_update_now(Some(deadline), &mut pid)?;
    if receipt["ok"].as_bool() == Some(true) && receipt["state"].as_str() == Some("unknown") {
        if let EngineLockObservation::Live(live) = fire_engine_pid()? {
            pid = Some(live);
        }
    }
    Ok((receipt, pid))
}

// The launch is synchronous (lock, proc, and child work). Release a
// multi-thread worker's executor slot or isolate a current-thread caller;
// never enter another executor to perform the bounded handoff wait.
fn run_update_now(deadline: Option<Instant>, engine_pid: &mut Option<u32>) -> Result<Value, &'static str> {
    let launch = move || {
        let pid = engine_pid;
        start_update_now(deadline, pid)
    };
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => Ok(tokio::task::block_in_place(launch)),
        Ok(_) => std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, launch)
                .map_err(|_| "caduceus-update-handoff-thread-unavailable")?
                .join()
                .map_err(|_| "caduceus-update-handoff-thread-unavailable")
        }),
        Err(_) => Ok(launch()),
    }
}

fn start_update_now(deadline: Option<Instant>, engine_pid: &mut Option<u32>) -> Value {
    let observe = if deadline.is_some() { fire_engine_pid } else { live_harmonia_engine_pid };
    let within_budget = |limit: Instant| deadline.map_or(limit, |end| end.min(limit));
    // Preserve the ordinary launch's existing bounded handoff and ownership
    // probes. The fire's separate process-exit wait never uses these probes.
    let pause = |phase_deadline: Instant| {
        std::thread::sleep(phase_deadline.saturating_duration_since(Instant::now()).min(UPDATE_NOW_HANDOFF_POLL));
    };
    let route_value = match route("update_now") {
        Ok(value) => value,
        Err(error) => {
            let signal = error.replace('\n', " ").replace('\r', " ");
            return update_now_response(1, false, "failed", &signal, None, None);
        }
    };
    let argv = match build_argv(&route_value, &[]) {
        Ok(argv) => argv,
        Err(error) => {
            let signal = error.replace('\n', " ").replace('\r', " ");
            return update_now_response(1, false, "failed", &signal, None, None);
        }
    };
    let band = harmonia_band(&argv);
    if argv.first().map(String::as_str) != Some(DEFAULT_HARMONIA_BIN)
        || band != Some(HARMONIA_UPDATE_NOW_BAND)
    {
        return update_now_response(
            1,
            false,
            "failed",
            "caduceus-harmonia-update-argv-invalid",
            None,
            None,
        );
    }
    let caduceus_cgroup = match cgroup_for_process(None) {
        Ok(cgroup) => cgroup,
        Err(signal) => return update_now_response(1, false, "failed", signal, None, None),
    };

    let handoff_deadline = within_budget(Instant::now() + UPDATE_NOW_HANDOFF_WAIT);
    let handoff_guard = loop {
        match try_update_now_handoff_lock() {
            Ok(Some(guard)) => break guard,
            Ok(None) => match observe() {
                Ok(EngineLockObservation::Live(_)) => {
                    return update_now_response(
                        1,
                        false,
                        "busy",
                        "harmonia-update-busy",
                        None,
                        None,
                    );
                }
                Err(signal) => {
                    return update_now_response(1, false, "unknown", signal, None, None);
                }
                Ok(EngineLockObservation::Idle) => {
                    if Instant::now() >= handoff_deadline {
                        return update_now_response(
                            1,
                            false,
                            "unknown",
                            "caduceus-update-launch-handoff-unconfirmed",
                            None,
                            None,
                        );
                    }
                    pause(handoff_deadline);
                }
            },
            Err(signal) => return update_now_response(1, false, "failed", signal, None, None),
        }
    };

    match observe() {
        Ok(EngineLockObservation::Live(_)) => {
            return update_now_response(
                1,
                false,
                "busy",
                "harmonia-update-busy",
                None,
                None,
            );
        }
        Err(signal) => return update_now_response(1, false, "unknown", signal, None, None),
        Ok(EngineLockObservation::Idle) => {}
    }

    if deadline.is_some_and(|end| Instant::now() >= end) {
        return update_now_response(1, false, "failed", UPDATE_WAIT_TIMED_OUT, None, None);
    }
    let invocation_id = uuid::Uuid::new_v4().to_string();
    let Some(payload) = harmonia_press_payload(&invocation_id, &argv, None) else {
        return update_now_response(1, false, "failed", "caduceus-harmonia-update-argv-invalid", None, None);
    };
    let started_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let child = match crate::gate::snake::crossing_spawn(HARMONIA_UPDATE_NOW_BAND, &payload) {
        Ok(child) => child,
        Err(signal) => {
            return update_now_response(
                1,
                false,
                "failed",
                &signal.wire_message().replace('\n', " ").replace('\r', " "),
                None,
                None,
            );
        }
    };
    reap_harmonia_waiter(child);

    let start_deadline = within_budget(Instant::now() + UPDATE_NOW_START_WAIT);
    loop {
        match observe() {
            Ok(EngineLockObservation::Live(pid)) => {
                match update_engine_owner(pid, &caduceus_cgroup, &invocation_id, deadline) {
                    TransientOwner::ThisInvocation => {
                        *engine_pid = Some(pid);
                        drop(handoff_guard);
                        return update_now_response(
                            0,
                            true,
                            "started",
                            "none",
                            Some(&started_at),
                            Some(&invocation_id),
                        );
                    }
                    TransientOwner::OtherInvocation => {
                        drop(handoff_guard);
                        return update_now_response(
                            1,
                            false,
                            "busy",
                            "harmonia-update-busy",
                            None,
                            Some(&invocation_id),
                        );
                    }
                    TransientOwner::Unproven => {}
                }
            }
            Ok(EngineLockObservation::Idle) | Err(_) => {}
        }
        if Instant::now() >= start_deadline {
            drop(handoff_guard);
            return update_now_response(
                0,
                true,
                "unknown",
                "harmonia-update-start-unconfirmed",
                Some(&started_at),
                Some(&invocation_id),
            );
        }
        pause(start_deadline);
    }
}
