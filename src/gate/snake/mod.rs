//! Python staff crossing, from envelope preparation to transport and receipt.
mod band_index;
mod chord;
mod ordered_serve;

use crate::shared::paths;
#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) use band_index::index_entries;
pub(crate) use band_index::{list, safe_band_path, status};
pub(crate) use chord::execute_native_chord;
pub use ordered_serve::execute_ordered_serve_with_timeout;
pub(crate) use ordered_serve::execute_ordered_serve_observed;

use band_index::{active_profile, profile_allows};
use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read, Write},
    os::{fd::{AsRawFd, FromRawFd}, unix::{ffi::OsStrExt, fs::PermissionsExt, net::UnixStream, process::ExitStatusExt}},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CHORD_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_CROSSING_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_STREAMED_CROSSING_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub use crate::shared::paths::XENOS_LAUNCHER as XENOS_LAUNCHER_PATH;
const CROSSING_SENTINEL: &str = "__caduceus_crossing_probe_nonexistent__";
fn shelf_root() -> PathBuf {
    PathBuf::from(crate::protocol::SERPENTS_SHELF_PATH).join("agathodaimon")
}
pub fn cli_path() -> PathBuf {
    std::env::var_os("CADUCEUS_AGATHODAIMON_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| shelf_root().join("cli.py"))
}

fn command_argv(
    executable: &Path,
    args: &[String],
    privileged: bool,
    preserve_env: Option<&str>,
) -> Vec<std::ffi::OsString> {
    let mut argv = Vec::with_capacity(args.len() + if preserve_env.is_some() { 4 } else { 3 });
    if privileged {
        argv.push("/usr/bin/sudo".into());
        argv.push("-n".into());
        if let Some(var) = preserve_env {
            argv.push(format!("--preserve-env={var}").into());
        }
    }
    argv.push(executable.as_os_str().to_owned());
    argv.extend(
        args.iter()
            .map(|arg| std::ffi::OsString::from(arg.as_str())),
    );
    argv
}

fn command_from_argv(argv: &[std::ffi::OsString]) -> Command {
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]);
    command
}

fn cli_argv(path: &Path, args: &[String], preserve_env: Option<&str>) -> Vec<std::ffi::OsString> {
    let privileged = std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_none();
    command_argv(path, args, privileged, preserve_env)
}

pub fn staff_command() -> Command {
    command_from_argv(&cli_argv(&cli_path(), &[], None))
}

pub fn staff_tokio_command(preserve_env: Option<&str>) -> tokio::process::Command {
    command_from_argv(&cli_argv(&cli_path(), &[], preserve_env)).into()
}

pub(crate) fn complete_kernel(fields: &mut serde_json::Map<String, Value>) {
    let version = fields.entry("version").or_insert(Value::Null);
    if version.is_null() {
        *version = json!(env!("CARGO_PKG_VERSION"));
    }
    let timestamp = fields.entry("timestamp").or_insert(Value::Null);
    if timestamp.is_null() {
        *timestamp = json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    }
}

pub(crate) fn prepare_envelope(outer_envelope: &Value) -> Result<(Value, String), CaduceusError> {
    let mut forwarded = outer_envelope.clone();
    if let Some(context) = crate::shared::load_trace::current() {
        crate::shared::load_trace::attach_to_envelope(&mut forwarded, &context, None);
    }
    let fields = forwarded
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    complete_kernel(fields);
    let outer = crate::protocol::Envelope::parse(forwarded).map_err(|message| CaduceusError::bad_request("caduceus-envelope-invalid").with_wire_message(message))?;
    let forwarded = outer.into_raw();
    // The absent-seat primitive is an intake rule; we still send a full kernel.
    for field in ["intent_id", "transition"] {
        if forwarded.get(field).is_none() {
            return Err(CaduceusError::bad_request("protocol-kernel-field-missing").with_wire_message(format!("protocol-kernel-field-missing:{field}")));
        }
    }
    let raw = serde_json::to_string(&forwarded)
        .map_err(|error| CaduceusError::unavailable("caduceus-snake-envelope-invalid").caused_by(error))?;
    Ok((forwarded, raw))
}

fn execute_command(
    band: &str,
    outer_envelope: &Value,
    argv: Vec<std::ffi::OsString>,
    timeout: Duration,
    face_path: Value,
    timeout_error: &'static str,
    spawn_error: &'static str,
    termination_grace: Option<Duration>,
    allow_crossing_socket: bool,
    output_bound: usize,
) -> Result<Value, CaduceusError> {
    let Some(context) = crate::shared::load_trace::current() else {
        let mut appended_staff_stamps = 0;
        return execute_command_raw(
            band,
            outer_envelope,
            argv,
            timeout,
            face_path,
            timeout_error,
            spawn_error,
            termination_grace,
            allow_crossing_socket,
            output_bound,
            None,
            &mut appended_staff_stamps,
        );
    };
    let invocation = crate::shared::load_trace::begin_invocation(&context);
    let mut forwarded = outer_envelope.clone();
    crate::shared::load_trace::attach_to_envelope(
        &mut forwarded,
        &context,
        Some(crate::shared::load_trace::invocation_id(&invocation)),
    );
    let mut appended_staff_stamps = 0;
    let result = execute_command_raw(
        band,
        &forwarded,
        argv,
        timeout,
        face_path,
        timeout_error,
        spawn_error,
        termination_grace,
        allow_crossing_socket,
        output_bound,
        Some(&context),
        &mut appended_staff_stamps,
    );
    let staff_instrumented = appended_staff_stamps > 0;
    let outcome = match result.as_ref() {
        Err(_) => "failed",
        Ok(value) if value.get("ok").and_then(Value::as_bool) == Some(true) => "ok",
        Ok(_) => "refused",
    };
    let operation = format!("caduceus.staff.{}", band.replace('/', "."));
    let detailed = crate::protocol::benchmark_enabled(&forwarded);
    crate::shared::load_trace::finish_invocation(
        &context,
        invocation,
        &operation,
        "staff",
        "agathodaimon-crossing",
        "not-applicable",
        outcome,
        Some(staff_instrumented),
        detailed,
    );
    result
}

type CrossingOutput = (ExitStatus, Vec<u8>, Vec<u8>);

// Preserve synchronous callers without entering a nested executor. The warm
// transport needs no Tokio I/O; only fallback child supervision uses a runtime.
fn crossing_io<T: Send>(
    run: impl FnOnce() -> Result<T, CaduceusError> + Send,
) -> Result<T, CaduceusError> {
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(run),
        Ok(_) => std::thread::scope(|scope| {
            std::thread::Builder::new().spawn_scoped(scope, run)
                .map_err(|_| CaduceusError::unavailable("caduceus-crossing-io-unavailable"))?
                .join().map_err(|_| CaduceusError::unavailable("caduceus-crossing-io-unavailable"))?
        }),
        Err(_) => run(),
    }
}

fn fork_runtime() -> Result<&'static tokio::runtime::Runtime, CaduceusError> {
    static RUNTIME: std::sync::OnceLock<io::Result<tokio::runtime::Runtime>> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build())
        .as_ref()
        .map_err(|_| CaduceusError::unavailable("caduceus-crossing-io-unavailable"))
}

fn time_left(deadline: Instant, timeout_error: &'static str) -> Result<Duration, CaduceusError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() { Err(CaduceusError::unavailable(timeout_error)) } else { Ok(remaining) }
}

fn timed_out(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

fn connect_crossing_socket(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    fn connect_timeout() -> io::Error { io::ErrorKind::TimedOut.into() }
    if Instant::now() >= deadline { return Err(connect_timeout()); }
    // SAFETY: sockaddr_un may be zero initialized. The checked path fits with
    // its terminator and remains alive for the connect call.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) { *slot = *byte as _; }
    let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: on success the stream takes sole ownership of the new socket.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let connected = unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), len) };
    if connected == 0 { return Ok(stream); }
    let error = io::Error::last_os_error();
    // Linux AF_UNIX can return EAGAIN for a full listen queue. Like the
    // previous connector, treat that as unavailable, not as pending dispatch.
    if error.raw_os_error() != Some(libc::EINPROGRESS) { return Err(error); }
    let mut ready = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(connect_timeout()); }
        let timeout_ms = remaining.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: exactly one initialized pollfd is borrowed for the call.
        let result = unsafe { libc::poll(&mut ready, 1, timeout_ms) };
        if result == 0 { continue; }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(error);
        }
        if let Some(error) = stream.take_error()? { return Err(error); }
        stream.peer_addr()?;
        return Ok(stream);
    }
}

// This transport owns only the wire exchange. Once the newline is written,
// even a lost reply is indeterminate and must never trigger a second execution.
fn staff_socket_exchange(
    band: &str,
    envelope: &Value,
    deadline: Instant,
    timeout_error: &'static str,
) -> Result<Option<CrossingOutput>, CaduceusError> {
    const REQUEST_BOUND: usize = 256 * 1024;
    // JSON escaping can expand every output byte to six bytes.
    const REPLY_BOUND: usize = 6 * (MAX_CHORD_OUTPUT_BYTES + MAX_OUTPUT_BYTES) + 4096;
    const SCHEMA: &str = "caduceus.staff.crossing.v1";

    // Choose the transport before writing any request bytes. Both connects
    // share the crossing deadline, and a timeout never selects another seat.
    let connected = match connect_crossing_socket(Path::new(paths::AGATHODAIMON_CROSSING_SOCKET), deadline) {
        Err(error) if error.kind() != io::ErrorKind::TimedOut => {
            connect_crossing_socket(Path::new(paths::AGATHODAIMON_CROSSING_SOCKET_LEGACY), deadline)
        }
        result => result,
    };
    let mut stream = match connected {
        Ok(stream) => stream,
        Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(CaduceusError::unavailable(timeout_error)),
        Err(_) => return Ok(None),
    };
    stream.set_nonblocking(false).map_err(|error| CaduceusError::unavailable("caduceus-staff-socket-mode-failed").caused_by(error))?;
    let mut request = serde_json::to_vec(&json!({
        "schema": SCHEMA,
        "band": band,
        "envelope": envelope,
        "timeoutMs": time_left(deadline, timeout_error)?.as_millis().max(1),
    })).map_err(|error| CaduceusError::unavailable("caduceus-staff-socket-request-invalid").caused_by(error))?;
    request.push(b'\n');
    if request.len() > REQUEST_BOUND {
        return Err(CaduceusError::unavailable("caduceus-staff-socket-request-too-large"));
    }
    let mut sent = 0;
    while sent < request.len() {
        stream.set_write_timeout(Some(time_left(deadline, timeout_error)?))
            .map_err(|error| CaduceusError::unavailable("caduceus-staff-socket-write-timeout-failed").caused_by(error))?;
        match stream.write(&request[sent..]) {
            Ok(0) => return Ok(None),
            Ok(n) => sent += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if timed_out(&error) => return Err(CaduceusError::unavailable(timeout_error)),
            // No literal newline was accepted: this frame cannot dispatch.
            Err(_) => return Ok(None),
        }
    }

    let mut reply = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        stream.set_read_timeout(Some(time_left(deadline, timeout_error)?))
            .map_err(|error| CaduceusError::unavailable("caduceus-staff-socket-read-timeout-failed").caused_by(error))?;
        match stream.read(&mut chunk) {
            Ok(0) => return Err(CaduceusError::bad_gateway("caduceus-staff-socket-reply-eof")),
            Ok(n) => {
                let part = &chunk[..n];
                let end = part.iter().position(|b| *b == b'\n');
                let take = end.map_or(n, |i| i + 1);
                if reply.len() + take > REPLY_BOUND {
                    return Err(CaduceusError::bad_gateway("caduceus-staff-socket-reply-too-large"));
                }
                reply.extend_from_slice(&part[..take]);
                if end.is_some() { break; }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if timed_out(&error) => return Err(CaduceusError::unavailable(timeout_error)),
            Err(_) => return Err(CaduceusError::bad_gateway("caduceus-staff-socket-reply-read-failed")),
        }
    }
    let value: Value = serde_json::from_slice(&reply).map_err(|error| CaduceusError::bad_gateway("caduceus-staff-socket-reply-invalid").caused_by(error))?;
    if value.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(CaduceusError::bad_gateway("caduceus-staff-socket-schema-invalid"));
    }
    let exit = value.get("exit").and_then(Value::as_i64)
        .filter(|v| (-64..=255).contains(v)).ok_or_else(|| CaduceusError::bad_gateway("caduceus-staff-socket-exit-invalid"))? as i32;
    let stdout = value.get("stdout").and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::bad_gateway("caduceus-staff-socket-stdout-invalid"))?.as_bytes().to_vec();
    let stderr = value.get("stderr").and_then(Value::as_str)
        .ok_or_else(|| CaduceusError::bad_gateway("caduceus-staff-socket-stderr-invalid"))?.as_bytes().to_vec();
    if stdout.len() > MAX_CHORD_OUTPUT_BYTES {
        return Err(CaduceusError::bad_gateway("caduceus-staff-socket-output-too-large")
            .with_wire_message(format!("caduceus-staff-socket-output-too-large bound={} read={}", MAX_CHORD_OUTPUT_BYTES, stdout.len())));
    }
    if stderr.len() > MAX_OUTPUT_BYTES {
        return Err(CaduceusError::bad_gateway("caduceus-staff-socket-output-too-large"));
    }
    let wait_status = if exit < 0 { -exit } else { exit << 8 };
    Ok(Some((ExitStatus::from_raw(wait_status), stdout, stderr)))
}

async fn fork_exchange(
    command: Command,
    raw: &str,
    deadline: Instant,
    timeout_error: &'static str,
    spawn_error: &'static str,
    termination_grace: Option<Duration>,
    output_bound: usize,
) -> Result<(ExitStatus, Option<Vec<u8>>, Option<Vec<u8>>, bool), CaduceusError> {
    use crate::shared::command::{run_async, RunError, Stream};
    let output = run_async(command, Some(raw.as_bytes()), deadline,
        Stream::Capture(output_bound), Stream::Capture(MAX_OUTPUT_BYTES), termination_grace)
        .await.map_err(|error| match error {
            RunError::Spawn(error) => CaduceusError::unavailable(spawn_error).caused_by(error),
            _ => CaduceusError::unavailable(timeout_error),
        })?;
    Ok((output.status, output.stdout.ok().map(|out| out.into_bytes()),
        output.stderr.ok().map(|out| out.into_bytes()), output.stdin.is_ok()))
}

fn execute_command_raw(
    band: &str,
    outer_envelope: &Value,
    argv: Vec<std::ffi::OsString>,
    timeout: Duration,
    face_path: Value,
    timeout_error: &'static str,
    spawn_error: &'static str,
    termination_grace: Option<Duration>,
    allow_crossing_socket: bool,
    output_bound: usize,
    trace_context: Option<&crate::shared::load_trace::ContextHandle>,
    appended_staff_stamps: &mut usize,
) -> Result<Value, CaduceusError> {
    let (forwarded, raw) = prepare_envelope(outer_envelope)?;
    let deadline = Instant::now() + timeout;
    let (status, stdout, stderr, stdin_ok) = crossing_io(|| {
        if allow_crossing_socket && timeout <= MAX_CROSSING_TIMEOUT {
            if let Some((status, mut stdout, mut stderr)) =
                staff_socket_exchange(band, &forwarded, deadline, timeout_error)?
            {
                // Match the fork readers' `take(bound + 1)` observations.
                stdout.truncate(output_bound.saturating_add(1));
                stderr.truncate(MAX_OUTPUT_BYTES.saturating_add(1));
                return Ok((status, Some(stdout), Some(stderr), true));
            }
        }
        fork_runtime()?.block_on(fork_exchange(
            command_from_argv(&argv), &raw, deadline, timeout_error, spawn_error, termination_grace, output_bound,
        ))
    })?;
    let stdout =
        stdout.ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-cli-stdout-read-failed"))?;
    if stdout.len() > output_bound {
        return Err(CaduceusError::bad_gateway("caduceus-agathodaimon-output-too-large").with_wire_message(format!(
            "caduceus-agathodaimon-output-too-large bound={} read={}",
            output_bound, stdout.len()
        )));
    }
    if !stdin_ok {
        return Err(CaduceusError::unavailable("caduceus-agathodaimon-cli-stdin-write-failed"));
    }
    let stderr =
        stderr.ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-cli-stderr-read-failed"))?;
    let stdout = String::from_utf8_lossy(&stdout).into_owned();
    let stderr = String::from_utf8_lossy(&stderr)
        .chars()
        .take(MAX_OUTPUT_BYTES)
        .collect::<String>();
    let payload = serde_json::from_str::<Value>(stdout.trim())
        .unwrap_or_else(|_| Value::String(stdout.clone()));
    *appended_staff_stamps = trace_context.map_or(0, |context| {
        let mut appended = 0;
        if let Some(returned) = payload.get("load_context") {
            appended += crate::shared::load_trace::merge_returned_context(context, returned);
        }
        if let Some(returned) = payload.pointer("/envelope/flags/load_context") {
            appended += crate::shared::load_trace::merge_returned_context(context, returned);
        }
        appended
    });
    let ok = status.success();
    #[cfg(leaf_storage_disk_census)]
    let disk_action = (band == "storage/disk"
        || band.starts_with("storage/disk/")
        || band == "storage/disk-doors"
        || band.starts_with("storage/disk-doors/"))
        && band != "storage/disk/census"
        && !band.starts_with("storage/disk/census/");
    // Receipt success controls refresh only, never the generic snake response.
    #[cfg(leaf_storage_disk_census)]
    if disk_action
        && ok
        && payload.is_object()
        && payload.get("ok").and_then(Value::as_bool) != Some(false)
        && payload.get("converged").and_then(Value::as_bool) != Some(false)
    {
        // Invalidate before the success can reach a caller. Refresh failure cannot
        // turn this completed action into failure; the census stays unavailable.
        if let Some(effects) = super::runtime::effects() {
            (effects.refresh_disk_census)();
        }
    }
    let refusal = if ok {
        Value::Null
    } else {
        json!({"exitCode":status.code(),"signal":status.code().is_none(),"payload":payload.clone()})
    };
    let first_missing = payload
        .get("firstMissingSignal")
        .and_then(Value::as_str)
        .unwrap_or(if ok {
            "none"
        } else {
            "caduceus-agathodaimon-refused"
        });
    let mut stamped = forwarded.clone();
    let object = stamped
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    if object.contains_key("caduceusReceipt") {
        return Err(CaduceusError::unavailable("caduceus-envelope-stamp-collision"));
    }
    object.insert(
        "caduceusReceipt".into(),
        json!({
            "stepReceipt":payload,
            "rawChildStdout":stdout,
            "ok":ok,
            "bandPath":band,
            "firstMissingSignal":first_missing,
        }),
    );
    Ok(json!({
        "ok":ok,
        "profile":active_profile(),
        "bandPath":band,
        "facePath":face_path,
        "receiptPayload":payload,
        "rawChildStdout":stdout,
        "rawChildStderr":stderr,
        "rawEnvelope":forwarded,
        "envelope":stamped,
        "refusal":refusal,
        "firstMissingSignal":first_missing
    }))
}

fn band_invocation(band: &str) -> Result<(Vec<std::ffi::OsString>, Value), CaduceusError> {
    let override_cli = std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_some();
    let cli = cli_path();
    if !cli.is_file() {
        return Err(CaduceusError::unavailable("caduceus-agathodaimon-cli-missing"));
    }
    let entry = if override_cli {
        json!({"bandPath": band, "facePath": cli})
    } else {
        let entries = band_index::cached_index_entries(&shelf_root())?;
        entries
            .iter()
            .find(|value| {
                value.get("bandPath").and_then(Value::as_str) == Some(band)
                    && profile_allows(value, active_profile())
            })
            .cloned()
            .ok_or_else(|| CaduceusError::forbidden("caduceus-snake-band-not-profile-lit"))?
    };
    let argv = cli_argv(&cli, &[band.to_string()], None);
    Ok((
        argv,
        entry.get("facePath").cloned().unwrap_or(Value::Null),
    ))
}

fn execute_with_timeout(
    band: &str,
    outer_envelope: &Value,
    timeout: Duration,
) -> Result<Value, CaduceusError> {
    execute_with_timeout_and_bound(band, outer_envelope, timeout, MAX_CHORD_OUTPUT_BYTES)
}
fn execute_with_timeout_and_bound(
    band: &str,
    outer_envelope: &Value,
    timeout: Duration,
    output_bound: usize,
) -> Result<Value, CaduceusError> {
    let (argv, face_path) = band_invocation(band)?;
    execute_command(
        band,
        outer_envelope,
        argv,
        timeout,
        face_path,
        "caduceus-agathodaimon-timeout",
        "caduceus-agathodaimon-cli-unavailable",
        None,
        true,
        output_bound,
    )
}
fn execute(band: &str, outer_envelope: &Value) -> Result<Value, CaduceusError> {
    execute_with_timeout(band, outer_envelope, Duration::from_secs(30))
}

fn executable(path: &Path) -> bool {
    path.is_file()
        && fs::metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

fn resolve_cli_program(program: &Path) -> Option<PathBuf> {
    if program.is_absolute() || program.as_os_str().to_string_lossy().contains('/') {
        return executable(program).then(|| program.to_path_buf());
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|directory| directory.join(program))
            .find(|candidate| executable(candidate))
    })
}

/// Exercise the raw nonexistent-noun CLI sentinel, not a declared band.
pub fn probe_cli() -> Value {
    let requested = cli_path();
    let Some(cli) = resolve_cli_program(&requested) else {
        return json!({
            "ok":false,
            "class":"resolve",
            "exit":null,
            "stderr":format!("agathodaimon cli unavailable: {}", requested.display())
        });
    };
    let argv = cli_argv(&cli, &[CROSSING_SENTINEL.to_string()], None);
    let output = match command_from_argv(&argv).output() {
        Ok(output) => output,
        Err(error) => {
            return json!({"ok":false,"class":"spawn","exit":null,"stderr":error.to_string()});
        }
    };
    let exit = output.status.code();
    let stderr = match String::from_utf8(output.stderr) {
        Ok(stderr) => stderr,
        Err(error) => {
            return json!({"ok":false,"class":"parse","exit":exit,"stderr":error.to_string()});
        }
    };
    let expected = format!("unknown noun: {CROSSING_SENTINEL}");
    if exit != Some(2) {
        return json!({"ok":false,"class":"exit","exit":exit,"stderr":stderr});
    }
    let receipt = serde_json::from_slice::<Value>(&output.stdout).ok();
    let receipt_form = receipt.as_ref().is_some_and(|value| value.is_object()
        && value.get("schema").and_then(Value::as_str) == Some("caduceus.staff.receipt.v1")
        && value.get("ok").and_then(Value::as_bool) == Some(false));
    if stderr != expected && stderr != format!("{expected}{}", char::from(10)) && !receipt_form {
        return json!({"ok":false,"class":"parse","exit":exit,"stderr":stderr});
    }
    json!({"ok":true,"class":Value::Null,"exit":exit,"stderr":stderr})
}

pub fn run_launcher(argv: &[String], envelope: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    if argv.first().map(String::as_str) != Some(XENOS_LAUNCHER_PATH)
        || !Path::new(XENOS_LAUNCHER_PATH).is_file()
    {
        return Err(CaduceusError::unavailable("xenos-launcher-absent"));
    }
    let command_argv = command_argv(Path::new(XENOS_LAUNCHER_PATH), &argv[1..], true, None);
    execute_command(
        argv.get(3).map(String::as_str).unwrap_or("xenia/run"),
        envelope,
        command_argv,
        timeout,
        Value::Null,
        "xenos-run-timeout",
        "xenos-launcher-absent",
        None,
        false,
        MAX_CHORD_OUTPUT_BYTES,
    )
}
pub fn run(band: &str, envelope: &Value) -> Result<Value, CaduceusError> {
    let band = safe_band_path(band)?;
    execute(&band, envelope)
}

pub(crate) fn crossing_envelope(path: &str, input: &Value) -> Value {
    let context = crate::shared::load_trace::current();
    let mut payload = input.clone();
    let flags = payload
        .as_object_mut()
        .and_then(|object| object.remove("flags"));
    let mut envelope = json!({"schema":crate::protocol::SCHEMA_ID,"intent_id":format!("caduceus-{path}"),"transition":path,"origin_of_intent":"near","payload":payload});
    if let Some(flags) = flags {
        envelope["flags"] = flags;
    }
    if let Some(context) = context {
        crate::shared::load_trace::attach_to_envelope(&mut envelope, &context, None);
    }
    envelope
}

/// Produce the shared public route envelope for a caller-owned transition.
pub fn route_envelope(path: &str, input: &Value) -> Value {
    let mut envelope = if let Some(flags) = input.get("flags").cloned() {
        let mut payload = input.clone();
        if let Some(object) = payload.as_object_mut() {
            object.remove("flags");
        }
        let mut envelope = crossing_envelope(path, &payload);
        if let Some(object) = envelope.as_object_mut() {
            object.insert("flags".into(), flags);
        }
        if let Some(context) = crate::shared::load_trace::current() {
            crate::shared::load_trace::attach_to_envelope(&mut envelope, &context, None);
        }
        envelope
    } else {
        crossing_envelope(path, input)
    };
    if let Some(object) = envelope.as_object_mut() {
        complete_kernel(object);
    }
    envelope
}

/// Spawn a staff crossing and return its running child after forwarding the envelope.
pub fn crossing_spawn(path: &str, input: &Value) -> Result<std::process::Child, CaduceusError> {
    let band = safe_band_path(path)?;
    let (argv, _face_path) = band_invocation(&band)?;
    let mut command = command_from_argv(&argv);
    let envelope = crossing_envelope(&band, input);
    let (_forwarded, raw) = prepare_envelope(&envelope)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CaduceusError::unavailable("caduceus-agathodaimon-cli-unavailable").caused_by(error))?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CaduceusError::unavailable("caduceus-agathodaimon-cli-stdin-unavailable"));
    };
    if stdin.write_all(raw.as_bytes()).is_err() {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return Err(CaduceusError::unavailable("caduceus-agathodaimon-cli-stdin-write-failed"));
    }
    drop(stdin);
    Ok(child)
}

/// Run a staff crossing with direct transcript sinks and a press-bounded deadline.
pub fn crossing_path_with_streamed_output(
    path: &str,
    input: &Value,
    timeout: Duration,
    stdout_file: &std::fs::File,
    stderr_file: &std::fs::File,
) -> io::Result<ExitStatus> {
    if timeout.is_zero() || timeout > MAX_STREAMED_CROSSING_TIMEOUT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "caduceus-snake-timeout-out-of-range",
        ));
    }
    let band = safe_band_path(path)
        .map_err(|signal| io::Error::new(io::ErrorKind::InvalidInput, signal))?;
    let envelope = crossing_envelope(&band, input);
    let (_forwarded, raw) = prepare_envelope(&envelope)
        .map_err(|signal| io::Error::new(io::ErrorKind::InvalidInput, signal))?;
    let (argv, _face_path) =
        band_invocation(&band).map_err(|signal| io::Error::new(io::ErrorKind::NotFound, signal))?;
    let mut command = command_from_argv(&argv);
    use crate::shared::command::{run_sync, RunError, Stream};
    let output = run_sync(&mut command, Some(raw.as_bytes()), Instant::now() + timeout,
        Stream::File(stdout_file.try_clone()?), Stream::File(stderr_file.try_clone()?))
        .map_err(|error| match error {
            RunError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "caduceus-agathodaimon-timeout"),
            other => other.into_io(),
        })?;
    output.stdin?;
    Ok(output.status)
}

/// Run a shared staff crossing with a bounded deadline while retaining the
/// executor result, including the band's structured refusal receiptPayload.
pub fn crossing_path_with_timeout(
    path: &str,
    input: &Value,
    timeout: Duration,
) -> Result<Value, CaduceusError> {
    if timeout.is_zero() || timeout > MAX_CROSSING_TIMEOUT {
        return Err(CaduceusError::bad_request("caduceus-snake-timeout-out-of-range"));
    }
    let band = safe_band_path(path)?;
    let envelope = crossing_envelope(&band, input);
    execute_with_timeout(&band, &envelope, timeout)
}

/// Cross a chord in its own group, leaving its rescue a bounded grace.
#[cfg(leaf_storage_nas_setup)]
pub(crate) fn crossing_path_with_chord_grace(
    path: &str,
    input: &Value,
    timeout: Duration,
    grace: Duration,
) -> Result<Value, CaduceusError> {
    if timeout.is_zero() || timeout > MAX_CROSSING_TIMEOUT || grace.is_zero() {
        return Err(CaduceusError::bad_request("caduceus-snake-timeout-out-of-range"));
    }
    let band = safe_band_path(path)?;
    let envelope = crossing_envelope(&band, input);
    let (argv, face_path) = band_invocation(&band)?;
    execute_command(&band, &envelope, argv, timeout, face_path,
        "caduceus-agathodaimon-timeout", "caduceus-agathodaimon-cli-unavailable",
        Some(grace), false, MAX_CHORD_OUTPUT_BYTES)
}

/// A schedule owns its own deadline; all other crossings retain their limits.
#[cfg(leaf_pid2)]
pub fn schedule_crossing(path: &str, metadata: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    if timeout.is_zero() || timeout > Duration::from_secs(86400) {
        return Err(CaduceusError::bad_request("pid2-schedule-timeout-out-of-range"));
    }
    let band = safe_band_path(path)?;
    let envelope = if matches!(band.as_str(), "storage/backup/nas-sync/sync" | "storage/backup/forgejo/backup-b2/run" | "storage/backup/forgejo/nas-export") {
        crossing_envelope(&band, metadata)
    } else {
        let actuator = band.rsplit('/').next().unwrap_or(&band);
        let input = json!({"actuator":actuator, "metadata":metadata});
        json!({"schema":crate::protocol::SCHEMA_ID, "intent_id":format!("caduceus-{band}"),
            "transition":band, "origin_of_intent":"near", "payload":input,
            "actuator":actuator, "metadata":metadata})
    };
    let (argv,face_path)=band_invocation(&band)?;
    execute_command(&band,&envelope,argv,timeout,face_path,"caduceus-agathodaimon-timeout","caduceus-agathodaimon-cli-unavailable",Some(Duration::from_secs(1)),false,MAX_CHORD_OUTPUT_BYTES)
}

pub fn crossing_path(path: &str, input: &Value) -> Result<Value, CaduceusError> {
    let env = crossing_envelope(path, input);
    let v = execute(path, &env)?;
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(v.get("receiptPayload").cloned().unwrap_or(v))
    } else {
        Err(CaduceusError::bad_gateway(v
            .get("receiptPayload")
            .and_then(|payload| {
                payload
                    .get("error")
                    .or_else(|| payload.get("firstMissingSignal"))
                    .and_then(Value::as_str)
            })
            .or_else(|| v.get("firstMissingSignal").and_then(Value::as_str))
            .unwrap_or("caduceus-agathodaimon-refused")
            .to_owned()))
    }
}

pub fn crossing_checked(
    path: &str,
    input: &Value,
    flatten_top_level: bool,
) -> Result<Value, Value> {
    let mut env = crossing_envelope(path, input);
    if flatten_top_level {
        if let (Some(dst), Some(src)) = (env.as_object_mut(), input.as_object()) {
            for (k, v) in src {
                dst.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
    match execute(path, &env) {
        Ok(v) => {
            let exit_ok = v.get("ok").and_then(Value::as_bool) == Some(true);
            let payload = v.get("receiptPayload").cloned().unwrap_or(v);
            let receipt_ok = payload.get("ok").and_then(Value::as_bool) != Some(false);
            if exit_ok && receipt_ok {
                Ok(payload)
            } else {
                Err(payload)
            }
        }
        Err(error) => Err(json!({"ok": false, "firstMissingSignal": error.wire_message()})),
    }
}

pub fn crossing_receipt_preserving(
    path: &str,
    input: &Value,
    flatten_top_level: bool,
) -> Value {
    match crossing_checked(path, input, flatten_top_level) {
        Ok(payload) => payload,
        Err(mut payload) => {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".into(), json!(false));
            }
            payload
        }
    }
}

/// A stop answer past the crossing bound is answered as the crossed stop's one
/// receipt. The signal that tripped stays the receipt's own word, unrenamed,
/// and the dispatch it followed is recorded; the answer bytes never ride.
fn over_bound_receipt(path: &str, error: &CaduceusError) -> Option<Value> {
    let head = error.signal();
    if head != "caduceus-agathodaimon-output-too-large"
        && head != "caduceus-staff-socket-output-too-large"
        && head != "caduceus-staff-socket-reply-too-large"
    {
        return None;
    }
    let mut observed = serde_json::Map::new();
    observed.insert("band".into(), json!(path));
    observed.insert("band_crossed".into(), json!(true));
    for word in error.wire_message().split_whitespace().skip(1) {
        if let Some((key, value)) = word.split_once('=') {
            if let Ok(number) = value.parse::<u64>() {
                observed.insert(key.to_string(), json!(number));
            }
        }
    }
    let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
    Some(json!({
        "schema": "caduceus.staff.receipt.v1",
        "ok": false,
        "firstMissingSignal": head,
        "stop": {"noun": noun, "verb": verb},
        "observed": Value::Object(observed),
        "could_change_to": null,
        "attempt": {"attempted": true},
        "final_receipt": {"ok": false, "firstMissingSignal": head}
    }))
}

// A normal nonzero exit may carry a business refusal. A signal termination
// (including one after printing stdout) did not complete the crossing.
fn stop_exited(crossing: &Value) -> bool {
    crossing.get("ok").and_then(Value::as_bool) == Some(true)
        || crossing.pointer("/refusal/exitCode").and_then(Value::as_i64).is_some_and(|code| code > 0)
}

// The staff launcher stamps these invocation failures with the selected stop
// identity too. A normally exiting launcher is not evidence of a stop reply.
pub(super) fn staff_invocation_failed(receipt: &Value) -> bool {
    matches!(receipt.get("firstMissingSignal").and_then(Value::as_str),
        Some("agathodaimon-stop-raised" | "agathodaimon-stop-has-no-act"
            | "agathodaimon-envelope-invocation-failed"))
}

pub(super) fn staff_client_input_refused(receipt: &Value) -> bool {
    if receipt.get("ok").and_then(Value::as_bool) != Some(false)
        || receipt.get("doorSignal").is_some()
        || staff_invocation_failed(receipt)
    {
        return false;
    }

    let signal = receipt.get("firstMissingSignal").and_then(Value::as_str).unwrap_or("");
    match receipt.get("schema").and_then(Value::as_str) {
        Some("caduceus.chord.receipt.v1") => {
            // Chord signals also carry declaration and stage faults. Only the
            // known input preflight refusal is eligible, before any stage runs.
            return signal == "caduceus-one-name-required-field-missing"
                && receipt.get("failedStage").is_some_and(Value::is_null)
                && receipt.get("stages").and_then(Value::as_array).is_some_and(Vec::is_empty);
        }
        Some("caduceus.staff.receipt.v1") => {}
        _ => return false,
    }
    let kind = signal.split_once(':').map_or(signal, |(kind, _)| kind);
    if kind == "caduceus-one-name-required-field-missing" {
        return true;
    }
    // A declared input class must not mask an independently named crossing fault.
    if matches!(kind, "admit-refused" | "caduceus-http-route-not-found" | "chord-ref-unresolved"
        | "chord-stage-refused" | "not-the-gateway" | "single-instance-lock-contended"
        | "agathodaimon-band-not-published")
        || ["-unavailable", "-missing", "-failed", "-absent", "-stopped", "-not-running"]
            .iter().any(|suffix| kind.ends_with(suffix))
    {
        return false;
    }
    receipt.get("refusal_class").and_then(Value::as_str) == Some("client-input")
        || matches!(kind, "no-fields-supplied" | "unsupported-operation"
            | "agathodaimon-house-ca-refused" | "agathodaimon-portal-retire-refused")
        || ["invalid-", "invalid:", "file_ingress.validation"]
            .iter().any(|prefix| signal.starts_with(prefix))
        || ["-invalid", "-required", "-malformed", "-empty", "-not-declared", "-not-listed",
            "-not-admitted", "-unknown"].iter().any(|suffix| kind.ends_with(suffix))
        || signal.contains("must be a ") || signal.contains("must be an ")
}

pub(super) fn attach_door_signal(receipt: &mut Value, signal: &str) {
    let Some(object) = receipt.as_object_mut() else { return; };
    let signal = object.entry("doorSignal")
        .or_insert_with(|| json!(signal)).as_str().unwrap_or(signal).to_owned();
    fn mark_failed(object: &mut serde_json::Map<String, Value>, signal: &str) {
        object.insert("ok".into(), json!(false));
        if object.get("firstMissingSignal").and_then(Value::as_str).is_none_or(|s| s.is_empty() || s == "none") {
            object.insert("firstMissingSignal".into(), json!(signal));
        }
    }
    mark_failed(object, &signal);
    if let Some(final_receipt) = object.get_mut("final_receipt").and_then(Value::as_object_mut) {
        mark_failed(final_receipt, &signal);
    }
}

/// Pass the stop's receipt whole, including refusals, under ReceiptPassage.
pub fn crossing_path_receipt(path: &str, input: &Value) -> Result<Value, CaduceusError> {
    let env = crossing_envelope(path, input);
    let v = match execute(path, &env) {
        Ok(v) => v,
        Err(signal) => return over_bound_receipt(path, &signal).ok_or(signal),
    };
    let mut receipt = v.get("receiptPayload")
        .cloned()
        .ok_or_else(|| CaduceusError::bad_gateway("caduceus-snake-receipt-missing"))?;
    if !receipt.is_object() {
        return Err(CaduceusError::bad_gateway(if v.get("ok").and_then(Value::as_bool) == Some(true) {
            "caduceus-staff-invalid-receipt"
        } else {
            receipt.get("error")
                .or_else(|| receipt.get("firstMissingSignal"))
                .and_then(Value::as_str)
                .or_else(|| v.get("firstMissingSignal").and_then(Value::as_str))
                .unwrap_or("caduceus-agathodaimon-refused")
        }.to_owned()));
    }
    if v.get("ok").and_then(Value::as_bool) == Some(false)
        && receipt.get("ok").and_then(Value::as_bool) != Some(false)
    {
        attach_door_signal(&mut receipt, v.get("firstMissingSignal").and_then(Value::as_str)
            .filter(|signal| !signal.is_empty() && *signal != "none")
            .unwrap_or("caduceus-agathodaimon-refused"));
    }
    if !crate::protocol::schema::bound(&receipt, path)
        && !crate::protocol::schema::aggregate_bound(&receipt, path)
    {
        attach_door_signal(&mut receipt, "caduceus-schema-desync");
    }
    Ok(receipt)
}
