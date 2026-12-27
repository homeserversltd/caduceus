use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CHORD_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_CROSSING_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_STREAMED_CROSSING_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub const XENOS_LAUNCHER_PATH: &str = "/usr/local/sbin/agathodaimon/caduceus-xenos-run";
const CROSSING_SENTINEL: &str = "__caduceus_crossing_probe_nonexistent__";
fn shelf_root() -> PathBuf {
    PathBuf::from(crate::protocol::SERPENTS_SHELF_PATH).join("agathodaimon")
}
pub fn cli_path() -> PathBuf {
    std::env::var_os("CADUCEUS_AGATHODAIMON_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| shelf_root().join("cli.py"))
}

fn command_argv(executable: &Path, args: &[String], privileged: bool) -> Vec<std::ffi::OsString> {
    let mut argv = Vec::with_capacity(args.len() + 3);
    if privileged {
        argv.push("/usr/bin/sudo".into());
        argv.push("-n".into());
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

fn cli_argv(path: &Path, args: &[String]) -> Vec<std::ffi::OsString> {
    let privileged = std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_none();
    command_argv(path, args, privileged)
}

pub fn safe_band_path(value: &str) -> Result<String, CaduceusError> {
    let value = value.trim_matches('/');
    if value.is_empty()
        || value.split('/').any(|p| {
            p.is_empty()
                || p == "."
                || p == ".."
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(CaduceusError::bad_request("caduceus-snake-band-path-invalid"));
    }
    Ok(value.into())
}
/// Walk only children named by the authoritative recursive index chain.
pub fn index_entries(root: &Path) -> Result<Vec<Value>, CaduceusError> {
    let root_path = root.join("index.json");
    let text = fs::read_to_string(&root_path)
        .map_err(|error| CaduceusError::unavailable("caduceus-agathodaimon-index-missing").caused_by(error))?;
    let root_index: Value = serde_json::from_str(&text)
        .map_err(|error| CaduceusError::unavailable("caduceus-agathodaimon-index-invalid").caused_by(error))?;
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new(), root_index, false)];
    while let Some((dir, prefix, index, terminal_ok)) = stack.pop() {
        let children = if let Some(value) = index.get("children") {
            value
                .as_array()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-index-children-invalid"))?
                .as_slice()
        } else if let Some(value) = index.get("entries") {
            value
                .as_array()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-index-children-invalid"))?
                .as_slice()
        } else if terminal_ok {
            &[][..]
        } else {
            return Err(CaduceusError::unavailable("caduceus-agathodaimon-index-children-missing"));
        };
        for child in children {
            let (name, parent_meta) = match child {
                Value::String(s) => (s.clone(), Value::Object(Default::default())),
                Value::Object(m) => {
                    let name = m
                        .get("path")
                        .or_else(|| m.get("name"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| CaduceusError::unavailable("caduceus-index-child-invalid"))?
                        .to_owned();
                    (name, Value::Object(m.clone()))
                }
                _ => return Err(CaduceusError::unavailable("caduceus-index-child-invalid")),
            };
            if name.is_empty()
                || name
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return Err(CaduceusError::unavailable("caduceus-index-child-invalid"));
            }
            let child_dir = dir.join(&name);
            let index_path = child_dir.join("index.json");
            let child_index: Value = if index_path.is_file() {
                let child_text = fs::read_to_string(&index_path)
                    .map_err(|error| CaduceusError::unavailable("caduceus-index-child-missing").with_wire_message(format!("caduceus-index-child-missing:{name}")).caused_by(error))?;
                serde_json::from_str(&child_text)
                    .map_err(|error| CaduceusError::unavailable("caduceus-index-child-invalid").with_wire_message(format!("caduceus-index-child-invalid:{name}")).caused_by(error))?
            } else if child_dir.join("index.py").is_file() {
                json!({})
            } else {
                return Err(CaduceusError::unavailable("caduceus-index-child-missing").with_wire_message(format!("caduceus-index-child-missing:{name}")));
            };
            let mut meta = child_index.clone();
            if let (Some(parent), Some(child)) = (parent_meta.as_object(), meta.as_object_mut()) {
                for (key, value) in parent {
                    child.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
            let band = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if let Some(m) = meta.as_object_mut() {
                m.insert("bandPath".into(), band.clone().into());
                m.insert(
                    "indexPath".into(),
                    index_path.to_string_lossy().into_owned().into(),
                );
                let face = child_index
                    .get("face")
                    .and_then(Value::as_str)
                    .unwrap_or("index.py");
                m.insert("face".into(), face.into());
                m.insert(
                    "facePath".into(),
                    child_dir.join(face).to_string_lossy().into_owned().into(),
                );
                if let Some(p) = child_index.get("profiles") {
                    m.insert("profiles".into(), p.clone());
                }
            }
            out.push(meta);
            if index_path.is_file() {
                stack.push((child_dir, band, child_index, true));
            }
        }
    }
    Ok(out)
}
fn profile_allows(v: &Value, p: &str) -> bool {
    v.get("profiles")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|x| x.as_str() == Some(p)))
        .unwrap_or(true)
}
fn active_profile() -> &'static str {
    crate::routes::profile_routes::ACTIVE_PROFILE
}
pub fn list() -> Result<Value, CaduceusError> {
    let p = active_profile();
    let mut bands = index_entries(&shelf_root())?;
    bands.retain(|v| profile_allows(v, p));
    Ok(
        json!({"schema":"caduceus.staff.library.list.v1","ok":true,"profile":p,"bands":bands,"count":bands.len(),"firstMissingSignal":"none"}),
    )
}
pub fn status(band: Option<&str>) -> Value {
    let root = shelf_root();
    let cli = cli_path();
    let mut body = json!({"schema":"caduceus.staff.library.status.v1","ok":true,"profile":active_profile(),"shelfRoot":root,"shelfPresent":root.is_dir(),"cliEntry":cli,"cliEntryResolved":cli.is_file(),"firstMissingSignal":"none"});
    if let Ok(es) = index_entries(&root) {
        body["indexedBands"] = json!(es);
        if let Some(b) = band.and_then(|b| safe_band_path(b).ok()) {
            if let Some(e) = es.iter().find(|v| {
                v.get("bandPath").and_then(Value::as_str) == Some(&b)
                    && profile_allows(v, active_profile())
            }) {
                body["bandPath"] = b.into();
                body["facePath"] = e.get("facePath").cloned().unwrap_or(Value::Null);
                body["bandPresent"] = Value::Bool(
                    e.get("facePath")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p).is_file()),
                );
            }
        }
    } else {
        body["firstMissingSignal"] = json!("caduceus-agathodaimon-index-missing");
    }
    body
}
pub(crate) fn prepare_envelope(outer_envelope: &Value) -> Result<(Value, String), CaduceusError> {
    let mut forwarded = outer_envelope.clone();
    if let Some(context) = crate::shared::load_trace::current() {
        crate::shared::load_trace::attach_to_envelope(&mut forwarded, &context, None);
    }
    let fields = forwarded
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    let version = fields.entry("version").or_insert(Value::Null);
    if version.is_null() {
        *version = json!(env!("CARGO_PKG_VERSION"));
    }
    let timestamp = fields.entry("timestamp").or_insert(Value::Null);
    if timestamp.is_null() {
        *timestamp = json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    }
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
    command: Command,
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
            command,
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
        command,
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

// The synchronous crossing also has callers on a Tokio runtime. Run its
// deadline-driven I/O without nesting an executor in an async task.
fn crossing_io<T: Send>(
    run: impl FnOnce(&tokio::runtime::Runtime) -> Result<T, CaduceusError> + Send,
) -> Result<T, CaduceusError> {
    let run = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| CaduceusError::unavailable("caduceus-crossing-io-unavailable"))?;
        run(&runtime)
    };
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

fn time_left(deadline: Instant, timeout_error: &'static str) -> Result<Duration, CaduceusError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() { Err(CaduceusError::unavailable(timeout_error)) } else { Ok(remaining) }
}

fn timed_out(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

// This transport owns only the wire exchange. Once the newline is written,
// even a lost reply is indeterminate and must never trigger a second execution.
fn staff_socket_exchange(
    runtime: &tokio::runtime::Runtime,
    band: &str,
    envelope: &Value,
    deadline: Instant,
    timeout_error: &'static str,
) -> Result<Option<CrossingOutput>, CaduceusError> {
    const PATH: &str = "/run/caduceus/agathodaimon-crossing.sock";
    const REQUEST_BOUND: usize = 256 * 1024;
    // JSON escaping can expand every output byte to six bytes.
    const REPLY_BOUND: usize = 6 * (MAX_CHORD_OUTPUT_BYTES + MAX_OUTPUT_BYTES) + 4096;
    const SCHEMA: &str = "caduceus.staff.crossing.v1";

    // std has no deadline-aware Unix connect. Use the existing nonblocking
    // reactor just to connect, then use a standard UnixStream for framing.
    let stream = runtime.block_on(async {
        tokio::time::timeout_at(deadline.into(), tokio::net::UnixStream::connect(PATH)).await
    });
    let mut stream: UnixStream = match stream {
        Ok(Ok(stream)) => stream.into_std().map_err(|error| CaduceusError::unavailable("caduceus-staff-socket-connect-failed").caused_by(error))?,
        Ok(Err(_)) => return Ok(None),
        Err(_) => return Err(CaduceusError::unavailable(timeout_error)),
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
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    async fn read(pipe: Option<impl AsyncRead + Unpin>, bound: usize) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        pipe?.take(bound.saturating_add(1) as u64).read_to_end(&mut bytes).await.ok()?;
        Some(bytes)
    }

    time_left(deadline, timeout_error)?;
    let mut child = tokio::process::Command::from(command)
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| CaduceusError::unavailable(spawn_error).caused_by(error))?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // These are cancellable futures, not detached pipe threads. Do not reap
    // the group leader before the pipes finish: even an exited leader may
    // have descendants that still hold them open.
    let result = tokio::time::timeout_at(deadline.into(), async {
        let (stdin_ok, stdout, stderr) = tokio::join!(
            async move {
                match stdin {
                    Some(mut pipe) => pipe.write_all(raw.as_bytes()).await.is_ok(),
                    None => false,
                }
            },
            read(stdout, output_bound),
            read(stderr, MAX_OUTPUT_BYTES),
        );
        child.wait().await.map(|status| (status, stdout, stderr, stdin_ok))
    }).await;
    if let Ok(Ok(output)) = result {
        return Ok(output);
    }

    // On expiry the pipe futures have been dropped; even descendants that
    // left the group cannot keep this invocation stuck draining their pipes.
    if let Some(pid) = child.id() {
        if let Some(grace) = termination_grace {
            crate::shared::child_wait::signal_owned_group(pid, libc::SIGTERM);
            tokio::time::sleep(grace).await;
        }
        crate::shared::child_wait::signal_owned_group(pid, libc::SIGKILL);
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    Err(CaduceusError::unavailable(timeout_error))
}

fn execute_command_raw(
    band: &str,
    outer_envelope: &Value,
    command: Command,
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
    let (status, stdout, stderr, stdin_ok) = crossing_io(|runtime| {
        if allow_crossing_socket && timeout <= MAX_CROSSING_TIMEOUT {
            if let Some((status, mut stdout, mut stderr)) =
                staff_socket_exchange(runtime, band, &forwarded, deadline, timeout_error)?
            {
                // Match the fork readers' `take(bound + 1)` observations.
                stdout.truncate(output_bound.saturating_add(1));
                stderr.truncate(MAX_OUTPUT_BYTES.saturating_add(1));
                return Ok((status, Some(stdout), Some(stderr), true));
            }
        }
        runtime.block_on(fork_exchange(
            command, &raw, deadline, timeout_error, spawn_error, termination_grace, output_bound,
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
        crate::stats::disk_census::request_refresh();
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

fn band_invocation(band: &str) -> Result<(Command, Value), CaduceusError> {
    let override_cli = std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_some();
    let cli = cli_path();
    if !cli.is_file() {
        return Err(CaduceusError::unavailable("caduceus-agathodaimon-cli-missing"));
    }
    let entry = if override_cli {
        json!({"bandPath": band, "facePath": cli})
    } else {
        let entries = index_entries(&shelf_root())?;
        entries
            .iter()
            .find(|value| {
                value.get("bandPath").and_then(Value::as_str) == Some(band)
                    && profile_allows(value, active_profile())
            })
            .cloned()
            .ok_or_else(|| CaduceusError::forbidden("caduceus-snake-band-not-profile-lit"))?
    };
    let argv = cli_argv(&cli, &[band.to_string()]);
    Ok((
        command_from_argv(&argv),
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
    let (command, face_path) = band_invocation(band)?;
    execute_command(
        band,
        outer_envelope,
        command,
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
    let argv = cli_argv(&cli, &[CROSSING_SENTINEL.to_string()]);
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
    let command_argv = command_argv(Path::new(XENOS_LAUNCHER_PATH), &argv[1..], true);
    execute_command(
        argv.get(3).map(String::as_str).unwrap_or("xenia/run"),
        envelope,
        command_from_argv(&command_argv),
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

fn rust_step_stamp(
    base_envelope: &Value,
    primitive: &str,
    payload: &Value,
) -> Result<Value, CaduceusError> {
    let mut stamped = base_envelope.clone();
    let object = stamped
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    if object.contains_key("caduceusReceipt") {
        return Err(CaduceusError::unavailable("caduceus-envelope-stamp-collision"));
    }
    let ok = payload.get("ok").and_then(Value::as_bool) == Some(true);
    let first_missing = payload
        .get("firstMissingSignal")
        .and_then(Value::as_str)
        .unwrap_or(if ok { "none" } else { "caduceus-rust-primitive-refused" });
    let stamp = json!({
        "stepReceipt":payload,
        "ok":ok,
        "primitive":primitive,
        "firstMissingSignal":first_missing
    });
    object.insert("caduceusReceipt".into(), stamp);
    stamped
        .get("caduceusReceipt")
        .cloned()
        .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-stamp-missing"))
}

pub async fn execute_ordered_serve_with_timeout(
    route_set: &[Value],
    base_envelope: &Value,
    timeout: Option<Duration>,
) -> Result<Value, CaduceusError> {
    if timeout.is_some_and(|timeout| timeout.is_zero() || timeout > MAX_CROSSING_TIMEOUT) {
        return Err(CaduceusError::bad_request("caduceus-snake-timeout-out-of-range"));
    }
    let steps = crate::gate::discovery::walk_compiled_route_set(route_set)?;
    if steps.is_empty() {
        return Err(CaduceusError::unavailable("gate-route-set-empty"));
    }

    let mut step_receipts = Vec::with_capacity(steps.len());
    let mut receipt_payload = None;
    let mut crossed_stop = None;
    let mut all_ok = true;
    let benchmark = crate::protocol::benchmark_enabled(base_envelope);
    let mut benchmark_timings = if benchmark { Some(Vec::new()) } else { None };
    let mut staff_reports = if benchmark { Some(Vec::new()) } else { None };
    for (ordinal, step) in steps.into_iter().enumerate() {
        let started = benchmark.then(Instant::now);
        let (label, stamp, payload, stop) = if let Some(band) = step.snake {
            let band = safe_band_path(&band)?;
            let execution_band = band.clone();
            let envelope = base_envelope.clone();
            let context = crate::shared::load_trace::current();
            let result = tokio::task::spawn_blocking(move || {
                crate::shared::load_trace::with_blocking_context(context, || match timeout {
                    Some(timeout) => execute_with_timeout(&execution_band, &envelope, timeout),
                    None => execute(&execution_band, &envelope),
                })
            })
            .await
            .map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))??;
            let stamp = result
                .get("envelope")
                .and_then(|envelope| envelope.get("caduceusReceipt"))
                .cloned()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-stamp-missing"))?;
            let payload = result
                .get("receiptPayload")
                .cloned()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-receipt-missing"))?;
            let stop = Some(band.clone());
            (band, stamp, payload, stop)
        } else if let Some(primitive) = step.rust {
            let payload = match timeout {
                Some(timeout) => {
                    let context = crate::shared::load_trace::current();
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    let execute = crate::shared::primitives::execute(&primitive, base_envelope);
                    let scoped = crate::gate::door::scope_caller(
                        caller,
                        crate::shared::load_trace::scope_context(context, execute),
                    );
                    tokio::time::timeout(timeout, scoped)
                        .await
                        .map_err(|_| CaduceusError::unavailable("caduceus-rust-primitive-timeout"))??
                }
                None => crate::shared::primitives::execute(&primitive, base_envelope).await?,
            };
            let stamp = rust_step_stamp(base_envelope, &primitive, &payload)?;
            (primitive, stamp, payload, None)
        } else {
            return Err(CaduceusError::unavailable("gate-route-step-must-name-one-band"));
        };
        let elapsed = started.map(|started| started.elapsed());
        let child_ok = stamp.get("ok").and_then(Value::as_bool) == Some(true);
        let staff_ok = payload.get("ok").and_then(Value::as_bool) == Some(true);
        all_ok &= child_ok && staff_ok;
        if let (Some(elapsed), Some(timings)) = (elapsed, benchmark_timings.as_mut()) {
            timings.push(crate::protocol::benchmark_timing_row(
                crate::protocol::benchmark_serve_locus(ordinal, &label),
                elapsed,
                child_ok && staff_ok,
            ));
        }
        if let Some(reports) = staff_reports.as_mut() {
            for field in ["benchmark", "benchmarkStamp"] {
                if let Some(report) = payload.get(field) {
                    reports.push(report.clone());
                }
            }
        }
        step_receipts.push(stamp);
        receipt_payload = Some(payload);
        crossed_stop = stop;
        if !child_ok || !staff_ok {
            break;
        }
    }

    let receipt_payload =
        receipt_payload.ok_or_else(|| CaduceusError::unavailable("caduceus-snake-step-receipt-missing"))?;
    let mut aggregate = json!({
        "ok": all_ok,
        "receiptPayload": receipt_payload,
        "crossedStop": crossed_stop,
        "stepReceipts": step_receipts,
        "rawEnvelope": base_envelope,
    });
    if let Some(timings) = benchmark_timings {
        let mut stamp = json!({
            "schema": crate::protocol::BENCHMARK_REPORT_SCHEMA,
            "timings": timings
        });
        if let Some(reports) = staff_reports.filter(|reports| !reports.is_empty()) {
            stamp["staff_reports"] = json!(reports);
        }
        aggregate["benchmarkStamp"] = stamp;
    }
    Ok(aggregate)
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
    let Some(flags) = input
        .as_object()
        .and_then(|object| object.get("flags"))
        .cloned()
    else {
        return crossing_envelope(path, input);
    };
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
}

/// Spawn a staff crossing and return its running child after forwarding the envelope.
pub fn crossing_spawn(path: &str, input: &Value) -> Result<std::process::Child, CaduceusError> {
    let band = safe_band_path(path)?;
    let (mut command, _face_path) = band_invocation(&band)?;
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
    let (mut command, _face_path) =
        band_invocation(&band).map_err(|signal| io::Error::new(io::ErrorKind::NotFound, signal))?;
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::from(stdout_file.try_clone()?))
        .stderr(Stdio::from(stderr_file.try_clone()?))
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "caduceus-agathodaimon-cli-stdin-unavailable",
        ));
    };
    let writer = std::thread::spawn(move || stdin.write_all(raw.as_bytes()));
    let deadline = started + timeout;
    let status = match crate::shared::child_wait::until(&mut child, deadline) {
        Ok(Some(status)) => status,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "caduceus-agathodaimon-timeout",
            ));
        }
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            return Err(error);
        }
    };
    writer.join().map_err(|_| {
        io::Error::new(io::ErrorKind::Other, "caduceus-snake-stdin-writer-failed")
    })??;
    Ok(status)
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
    let (command, face_path) = band_invocation(&band)?;
    execute_command(&band, &envelope, command, timeout, face_path,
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
    let (command,face_path)=band_invocation(&band)?;
    execute_command(&band,&envelope,command,timeout,face_path,"caduceus-agathodaimon-timeout","caduceus-agathodaimon-cli-unavailable",Some(Duration::from_secs(1)),false,MAX_CHORD_OUTPUT_BYTES)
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
        if let Some(object) = receipt.as_object_mut() {
            object.entry("doorSignal").or_insert_with(|| {
                Value::String(v.get("firstMissingSignal").and_then(Value::as_str)
                    .filter(|signal| !signal.is_empty() && *signal != "none")
                    .unwrap_or("caduceus-agathodaimon-refused").to_string())
            });
        }
    }
    if !crate::routes::leaf_schema::bound(&receipt, path)
        && !crate::routes::leaf_schema::aggregate_bound(&receipt, path)
    {
        if let Some(object) = receipt.as_object_mut() {
            object.entry("doorSignal").or_insert_with(|| {
                Value::String("caduceus-schema-desync".to_string())
            });
        }
    }
    Ok(receipt)
}

struct NativeChordState {
    stages: Vec<Value>,
    completed: std::collections::HashMap<String, Value>,
    seen: std::collections::HashSet<String>,
    failed_stage: Option<String>,
    first_missing_signal: Option<String>,
    skip_serve: bool,
    settled_by: Option<String>,
    finally_skipped: bool,
    // None means at least one mutator did not report whether it changed.
    changed: Option<bool>,
    next_ordinal: usize,
}

fn native_chord_mark_failed(state: &mut NativeChordState, stage_id: &str, signal: &str) {
    if state.failed_stage.is_none() {
        state.failed_stage = Some(stage_id.to_owned());
        state.first_missing_signal = Some(signal.to_owned());
    }
}

fn native_chord_stage_row(
    stage_id: &str,
    transition: &str,
    outcome: &str,
    arguments: Value,
    receipt: Value,
) -> Value {
    json!({
        "stage_id": stage_id,
        "transition": transition,
        "outcome": outcome,
        "arguments": arguments,
        "receipt": receipt
    })
}

fn native_chord_dotted_lookup(value: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return None;
    }
    let mut current = value;
    for segment in path.split('.') {
        if segment.is_empty() {
            return None;
        }
        current = current.get(segment)?;
    }
    Some(current.clone())
}

fn native_chord_resolve_reference(
    reference: &str,
    request_payload: &Value,
    completed: &std::collections::HashMap<String, Value>,
) -> Option<Value> {
    if let Some(path) = reference.strip_prefix("request.payload.") {
        return native_chord_dotted_lookup(request_payload, path);
    }
    let rest = reference.strip_prefix("stages.")?;
    let (stage_id, path) = rest.split_once(".receipt.")?;
    if stage_id.is_empty() {
        return None;
    }
    native_chord_dotted_lookup(completed.get(stage_id)?, path)
}

fn native_chord_resolve_arguments(
    value: &Value,
    request_payload: &Value,
    completed: &std::collections::HashMap<String, Value>,
) -> Result<Value, CaduceusError> {
    if let Some(object) = value.as_object() {
        if object.len() == 1 {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                return native_chord_resolve_reference(reference, request_payload, completed)
                    .ok_or_else(|| CaduceusError::unavailable("caduceus-chord-ref-unresolved"));
            }
        }
        let mut resolved = serde_json::Map::new();
        for (key, entry) in object {
            resolved.insert(
                key.clone(),
                native_chord_resolve_arguments(entry, request_payload, completed)?,
            );
        }
        return Ok(Value::Object(resolved));
    }
    if let Some(array) = value.as_array() {
        return array
            .iter()
            .map(|entry| native_chord_resolve_arguments(entry, request_payload, completed))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    Ok(value.clone())
}

fn native_chord_request_envelope(
    base_envelope: &Value,
    routine_id: &str,
    stage_id: &str,
    arguments: &Value,
) -> Result<Value, CaduceusError> {
    let mut envelope = base_envelope.clone();
    let object = envelope
        .as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;

    let mut payload = match object.get("payload") {
        Some(Value::Object(payload)) => payload.clone(),
        Some(Value::Null) => return Err(CaduceusError::unavailable("caduceus-chord-request-payload-not-object")),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-request-payload-not-object")),
        None => serde_json::Map::new(),
    };
    let stage_arguments = arguments
        .as_object()
        .ok_or_else(|| CaduceusError::unavailable("caduceus-chord-stage-arguments-invalid"))?;
    for (key, value) in stage_arguments {
        payload.insert(key.clone(), value.clone());
    }
    object.insert("payload".into(), Value::Object(payload));

    let mut routine = match object.get("routine") {
        Some(Value::Object(routine)) => routine.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-routine-not-object")),
    };
    let mut stage = match routine.get("stage") {
        Some(Value::Object(stage)) => stage.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => return Err(CaduceusError::unavailable("caduceus-chord-stage-not-object")),
    };
    stage.insert("stage_id".into(), json!(stage_id));
    stage.insert("arguments".into(), arguments.clone());
    routine.insert("request".into(), base_envelope.clone());
    routine.insert("routine_id".into(), json!(routine_id));
    routine.insert("stage".into(), Value::Object(stage));
    object.insert("routine".into(), Value::Object(routine));
    Ok(envelope)
}

async fn native_chord_run_steps(
    routine_id: &str,
    route_steps: &[Value],
    base_envelope: &Value,
    request_payload: &Value,
    total_started: Instant,
    total_deadline: Duration,
    is_finally: bool,
    is_rescue: bool,
    is_ring: bool,
    state: &mut NativeChordState,
) {
    for raw_step in route_steps {
        let ordinal = state.next_ordinal;
        state.next_ordinal += 1;
        let step_id = raw_step
            .get("stage_id")
            .and_then(Value::as_str)
            .filter(|stage_id| !stage_id.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("step-{ordinal}"));
        let transition = raw_step
            .get("snake")
            .or_else(|| raw_step.get("rust"))
            .or_else(|| raw_step.get("native"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let required = raw_step
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let declared_arguments = raw_step
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let unique_stage_id = state.seen.insert(step_id.clone());

        if is_rescue {
            let triggered = raw_step.get("on_refusal_of").and_then(Value::as_array)
                .is_some_and(|ids| ids.iter().filter_map(Value::as_str).any(|id|
                    state.stages.iter().any(|row| row.get("stage_id").and_then(Value::as_str) == Some(id)
                        && row.get("outcome").and_then(Value::as_str) == Some("stage-refused"))));
            let dependencies_met = raw_step.get("depends_on").and_then(Value::as_array)
                .is_none_or(|ids| ids.iter().all(|id| id.as_str().is_some_and(|id| state.completed.contains_key(id))));
            if state.settled_by.is_some() || !triggered || !dependencies_met {
                state.stages.push(native_chord_stage_row(&step_id, &transition, "stage-skipped", declared_arguments,
                    json!({"ok":false,"firstMissingSignal":"caduceus-chord-rescue-not-triggered"})));
                continue;
            }
        }

        if !is_finally && !is_rescue && state.settled_by.is_some() {
            let mut row = native_chord_stage_row(&step_id, &transition, "stage-skipped", declared_arguments, Value::Null);
            row["skipped_by"] = json!("settled");
            state.stages.push(row);
            continue;
        }
        if !is_finally && !is_rescue && state.skip_serve {
            let signal = if state.failed_stage.is_none() && required {
                "caduceus-chord-total-deadline-exceeded"
            } else {
                "caduceus-chord-required-stage-refused"
            };
            if required && state.failed_stage.is_none() {
                native_chord_mark_failed(state, &step_id, signal);
            }
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-skipped",
                declared_arguments,
                json!({"ok":false,"firstMissingSignal":signal}),
            ));
            continue;
        }

        let parsed_step = crate::gate::discovery::RouteStep::from_value(raw_step);
        let step = match parsed_step {
            Ok(step) => step,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    declared_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        if !unique_stage_id {
            let signal = "caduceus-chord-stage-id-duplicate";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"firstMissingSignal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        if let Some(dependency) = step
            .depends_on
            .iter()
            .find(|dependency| !state.completed.contains_key(*dependency))
        {
            if is_finally {
                state.finally_skipped = true;
                state.first_missing_signal.get_or_insert_with(|| "caduceus-chord-finally-dependency-not-completed".to_owned());
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-skipped",
                    declared_arguments,
                    json!({"ok":false,"dependency":dependency,"firstMissingSignal":"caduceus-chord-finally-dependency-not-completed"}),
                ));
                continue;
            }
            let signal = "caduceus-chord-dependency-unresolved";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"dependency":dependency,"firstMissingSignal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        if raw_step.get("arguments").is_some() && !declared_arguments.is_object() {
            let signal = "caduceus-chord-stage-arguments-invalid";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-refused",
                declared_arguments,
                json!({"ok":false,"firstMissingSignal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
            continue;
        }

        let resolved_arguments = match native_chord_resolve_arguments(
            &declared_arguments,
            request_payload,
            &state.completed,
        ) {
            Ok(arguments) => arguments,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    declared_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let snake = match step.snake.as_deref().map(safe_band_path).transpose() {
            Ok(snake) => snake,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let remaining = total_deadline.saturating_sub(total_started.elapsed());
        if remaining.is_zero() && !is_finally {
            let signal = "caduceus-chord-total-deadline-exceeded";
            state.stages.push(native_chord_stage_row(
                &step_id,
                &transition,
                "stage-skipped",
                resolved_arguments,
                json!({"ok":false,"firstMissingSignal":signal}),
            ));
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally {
                state.skip_serve = true;
            }
            continue;
        }

        let leaf_deadline = crate::routes::selected_declaration(routine_id)
            .and_then(|source| serde_json::from_str::<Value>(source).ok())
            .and_then(|declaration| declaration.get("deadline_seconds").and_then(Value::as_u64))
            .unwrap_or(total_deadline.as_secs());
        let deadline_cap = if !is_finally && raw_step.get("receipt").and_then(Value::as_str) == Some("caduceus.chord.receipt.v1") {
            leaf_deadline
        } else {
            leaf_deadline.min(600)
        };
        let stage_timeout = match step.deadline_seconds {
            Some(seconds) if seconds == 0 || seconds > deadline_cap => {
                let signal = "caduceus-snake-timeout-out-of-range";
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"firstMissingSignal":signal}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
            Some(seconds) => Duration::from_secs(seconds),
            None => Duration::from_secs(30),
        }
        .min(if is_finally { remaining.max(Duration::from_millis(1)) } else { remaining });

        let stage_envelope = match native_chord_request_envelope(
            base_envelope,
            routine_id,
            &step_id,
            &resolved_arguments,
        ) {
            Ok(envelope) => envelope,
            Err(signal) => {
                state.stages.push(native_chord_stage_row(
                    &step_id,
                    &transition,
                    "stage-refused",
                    resolved_arguments,
                    json!({"ok":false,"firstMissingSignal":signal.wire_message()}),
                ));
                if is_finally || required { native_chord_mark_failed(state, &step_id, signal.wire_message()); }
                if !is_finally && step.required {
                    state.skip_serve = true;
                }
                continue;
            }
        };

        let crossed_snake = snake.clone();
        let result = if let Some(stage_snake) = snake {
            let context = crate::shared::load_trace::current();
            tokio::task::spawn_blocking(move || {
                crate::shared::load_trace::with_blocking_context(context, || {
                    execute_with_timeout_and_bound(&stage_snake, &stage_envelope, stage_timeout, MAX_CHORD_OUTPUT_BYTES)
                })
            }).await.map_err(|_| CaduceusError::unavailable("caduceus-blocking-task-join-failed"))
                .and_then(|result| result)
        } else if let Some(native) = step.native.as_deref() {
            let id = resolved_arguments.get("routine_id").or_else(||resolved_arguments.get("schedule_id")).and_then(Value::as_str).unwrap_or("").to_owned();
            let acquired=resolved_arguments.get("acquired").and_then(Value::as_bool);
            let native = native.to_owned();
            let is_swap=routine_id=="storage/nas/role/swap";
            #[cfg(leaf_pid2)]
            let deadline=Instant::now()+stage_timeout;
            tokio::task::spawn_blocking(move || {
                #[cfg(leaf_pid2)]
                let reply: Result<Value, String> = match native.as_str() {
                    "pid2/hold" => {
                        let receipt = if is_swap { crate::pid2::hold_from_swap(&id) } else { crate::pid2::hold(&id) }?;
                        // HomeServer's swap is safe only when both continuity
                        // routines were actually registered and held. Other
                        // profiles retain the no-op for an absent routine.
                        if is_swap && receipt.get("held").and_then(Value::as_bool)!=Some(true)
                            && crate::shared::config::resolved_profile()?.as_str()=="homeserver" {
                            return Err(format!("pid2-swap-routine-not-registered: {id}"));
                        }
                        if let Err(signal) = crate::pid2::solver::quiesce_held(&id,deadline) {
                            if receipt.get("acquired").and_then(Value::as_bool)==Some(true) {
                                let rollback = if is_swap { crate::pid2::release_from_swap(&id) } else { crate::pid2::release(&id) };
                                if let Err(error)=rollback { return Err(format!("{signal}; pid2-hold-rollback-failed: {error}")); }
                            }
                            Err(signal)
                        } else { Ok(receipt) }
                    },
                    "pid2/schedule-disable" => crate::pid2::schedule::pause_for_swap(&id),
                    "pid2/release" if is_swap && acquired==Some(false) => Ok(json!({"ok":true,"changed":false})),
                    "pid2/release" if is_swap && acquired==Some(true) => crate::pid2::release_from_swap(&id),
                    "pid2/release" if is_swap => Err("pid2-swap-hold-ownership-missing".into()),
                    "pid2/release" => crate::pid2::release(&id),
                    _ => Err("caduceus-chord-native-unknown".into()),
                };
                #[cfg(not(leaf_pid2))]
                let reply: Result<Value,String> = { let _ = (native,id,is_swap,acquired); Err("caduceus-pid2-leaf-unavailable".into()) };
                reply.map(|receipt| json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true),"receiptPayload":receipt}))
            }).await.map_err(|error| CaduceusError::unavailable("caduceus-blocking-task-join-failed").caused_by(error))
                .and_then(|result| result.map_err(|message| CaduceusError::unavailable("caduceus-pid2-chord-stage-failed").with_wire_message(message)))
        } else if let Some(primitive) = step.rust.as_deref() {
            match tokio::time::timeout(stage_timeout, crate::shared::primitives::execute(primitive, &stage_envelope)).await {
                Ok(Ok(receipt)) => Ok(json!({"ok":receipt.get("ok").and_then(Value::as_bool)==Some(true), "receiptPayload":receipt})),
                Ok(Err(signal)) => Err(signal),
                Err(_) => Err(CaduceusError::unavailable("caduceus-rust-primitive-timeout")),
            }
        } else { Err(CaduceusError::unavailable("gate-route-step-must-name-one-band")) };

        let (mut outcome, receipt, mut failure_signal) = match result {
            Err(signal) => {
                // A timed-out or broken mutating crossing cannot prove it changed nothing.
                if !is_ring { state.changed = None; }
                match crossed_snake.as_deref().and_then(|path| over_bound_receipt(path, &signal)) {
                    Some(receipt) => {
                        let head = receipt.get("firstMissingSignal").and_then(Value::as_str)
                            .unwrap_or("caduceus-agathodaimon-output-too-large").to_owned();
                        ("stage-refused", receipt, Some(head))
                    },
                    None => {
                        let mut receipt = json!({"ok":false,"firstMissingSignal":signal.wire_message()});
                        if let Some(path) = crossed_snake.as_deref() {
                            let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
                            receipt["stop"] = json!({"noun": noun, "verb": verb});
                        }
                        ("stage-refused", receipt, Some(signal.to_string()))
                    }
                }
            },
            Ok(result) => {
                let receipt = result
                    .get("receiptPayload")
                    .cloned()
                    .unwrap_or(Value::Null);
                let crossing_ok = result.get("ok").and_then(Value::as_bool) == Some(true);
                let receipt_ok = receipt.get("ok").and_then(Value::as_bool) == Some(true);
                let stage_declaration = crate::routes::selected_declaration(&transition)
                    .and_then(|source| serde_json::from_str::<Value>(source).ok());
                let expected_schema = raw_step.get("receipt").and_then(Value::as_str).map(ToOwned::to_owned)
                    .or_else(|| stage_declaration.as_ref().and_then(|d| d.get("receipt").and_then(Value::as_str)
                        .or_else(|| d.pointer("/flags/receiptSchema").and_then(Value::as_str))).map(ToOwned::to_owned));
                let stage_stop = raw_step.get("snake").and_then(Value::as_str);
                let schema_ok = expected_schema.as_deref().is_none_or(|schema| {
                    (schema != "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|stop| crate::routes::leaf_schema::bound(&receipt, stop)))
                        || (schema == "caduceus.chord.receipt.v1" && stage_stop.is_some_and(|path| crate::routes::leaf_schema::aggregate_bound(&receipt, path)))
                }) && (expected_schema.is_some() || crossed_snake.as_deref().is_none_or(|path| {
                    receipt.get("stop").is_none() || {
                        let (noun, verb) = path.rsplit_once('/').unwrap_or((path, ""));
                        receipt.pointer("/stop/noun").and_then(Value::as_str) == Some(noun)
                            && receipt.pointer("/stop/verb").and_then(Value::as_str) == Some(verb)
                    }
                }));
                if !schema_ok && result.get("firstMissingSignal").and_then(Value::as_str)
                    != Some("caduceus-agathodaimon-output-too-large") {
                    if !is_ring { state.changed = None; }
                    ("stage-refused", receipt, Some("caduceus-schema-desync".to_owned()))
                } else {
                    if !is_ring {
                        let stage_changed = if crossed_snake.is_none() {
                            // Native and Rust stages produce their own in-process receipts,
                            // not a staff receipt bound to a snake stop.
                            receipt.get("changed").and_then(Value::as_bool)
                                .or_else(|| receipt.get("mutationPerformed").and_then(Value::as_bool))
                                .or_else(|| receipt.get("mutation_performed").and_then(Value::as_bool))
                        } else {
                            crate::gate::door::declared_receipt_change(expected_schema.as_deref(), stage_stop, stage_stop, &receipt)
                        };
                        state.changed = match (state.changed, stage_changed) {
                            (Some(true), _) | (_, Some(true)) => Some(true),
                            (Some(false), Some(false)) => Some(false),
                            _ => None,
                        };
                    }
                    if crossing_ok && receipt_ok {
                        state.completed.insert(step_id.clone(), receipt.clone());
                        ("stage-completed", receipt, None)
                    } else {
                        let signal = receipt
                            .get("firstMissingSignal")
                            .and_then(Value::as_str)
                            .filter(|signal| *signal != "none")
                            .or_else(|| result.get("firstMissingSignal").and_then(Value::as_str))
                            .filter(|signal| *signal != "none")
                            .unwrap_or("caduceus-agathodaimon-refused")
                            .to_owned();
                        ("stage-refused", receipt, Some(signal))
                    }
                }
            }
        };

        if is_ring && step_id == "observe" && outcome == "stage-completed" {
            match receipt.pointer("/result/diff/empty").and_then(Value::as_bool) {
                Some(true) => state.settled_by = Some(step_id.clone()),
                Some(false) => {},
                None => {
                    state.completed.remove(&step_id);
                    outcome = "stage-refused";
                    failure_signal = Some("ouroboros-observe-shape-invalid".to_owned());
                }
            }
        }
        if !is_ring && !is_finally && !is_rescue && outcome == "stage-completed"
            && raw_step.get("settles_on").and_then(Value::as_str)
                .and_then(|path| native_chord_dotted_lookup(&receipt, path)).as_ref() == Some(&Value::Bool(true)) {
            state.settled_by = Some(step_id.clone());
        }
        if let Some(signal) = failure_signal.as_deref() {
            if is_finally || required { native_chord_mark_failed(state, &step_id, signal); }
            if !is_finally && step.required {
                state.skip_serve = true;
            }
        }
        state.stages.push(native_chord_stage_row(
            &step_id,
            &transition,
            outcome,
            resolved_arguments,
            receipt,
        ));
    }
}

/// Execute the declaration's serve chord and unconditional finally chord.
/// `routine_id` is the declaration namespace, independent of request values.
pub async fn execute_native_chord(
    namespace: &str,
    serve: &[Value],
    finally: &[Value],
    base_envelope: &Value,
    receipt_schema: &str,
    total_deadline: Duration,
) -> Result<Value, CaduceusError> {
    // Own the complete chord, including its lease and finalizers, separately
    // from the requesting future so a disconnected caller cannot abandon it.
    let namespace=namespace.to_owned();
    let serve=serve.to_vec();
    let finally=finally.to_vec();
    let base_envelope=base_envelope.clone();
    let receipt_schema=receipt_schema.to_owned();
    tokio::spawn(async move {
        execute_owned_chord(&namespace,&serve,&finally,&base_envelope,&receipt_schema,total_deadline).await
    }).await.map_err(|error| CaduceusError::unavailable("caduceus-chord-owner-task-failed").caused_by(error))?
}

async fn execute_owned_chord(
    namespace: &str,
    serve: &[Value],
    finally: &[Value],
    base_envelope: &Value,
    receipt_schema: &str,
    total_deadline: Duration,
) -> Result<Value, CaduceusError> {
    if namespace.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-namespace-missing"));
    }
    if receipt_schema.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-receipt-schema-missing"));
    }
    if total_deadline.is_zero() {
        return Err(CaduceusError::unavailable("caduceus-chord-total-deadline-out-of-range"));
    }
    if serve.is_empty() && finally.is_empty() {
        return Err(CaduceusError::unavailable("caduceus-chord-empty"));
    }
    // HTTP and CLI processes must not share and prematurely release each
    // other's boot-scoped NAS holds while either swap is still executing.
    #[cfg(leaf_pid2)]
    let _swap_lease=if namespace=="storage/nas/role/swap" { Some(crate::pid2::swap_lease().map_err(|message| CaduceusError::refusal(axum::http::StatusCode::CONFLICT, "caduceus-pid2-swap-lease-failed").with_wire_message(message))?) } else { None };
    let routine_id = namespace;
    // The generic door already supplies the namespace; read the same compiled
    // declaration so adding rescue does not alter its existing call boundary.
    let declaration = crate::routes::selected_declaration(namespace)
        .and_then(|source| serde_json::from_str::<Value>(source).ok());
    let rescue = declaration.as_ref().and_then(|d| d.get(crate::gate::door::ARPEGGIO_RESCUE))
        .and_then(Value::as_array).cloned().unwrap_or_default();
    let ring = declaration.as_ref().and_then(|d| d.get(crate::gate::door::ARPEGGIO_OUROBOROS));
    let ring_steps = if let Some(ring) = ring {
        let path = ring.get("observe").and_then(Value::as_str)
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-observe-path-invalid"))?;
        let safe = safe_band_path(path)?;
        if safe != path { return Err(CaduceusError::unavailable("ouroboros-observe-path-invalid")); }
        let arguments = ring.get("arguments").and_then(Value::as_object)
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-arguments-invalid"))?;
        let deadline = |name: &str| ring.get(name).and_then(Value::as_u64)
            .filter(|seconds| *seconds > 0 && *seconds <= 600 && *seconds <= total_deadline.as_secs())
            .ok_or_else(|| CaduceusError::unavailable("ouroboros-deadline-invalid"));
        let observe_deadline = deadline("deadline_seconds")?;
        let reobserve_deadline = deadline("reobserve_deadline_seconds")?;
        let finalizer_seconds = finally.iter().fold(0u64, |sum, step| {
            sum.saturating_add(step.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 600))
        });
        if observe_deadline.saturating_add(reobserve_deadline).saturating_add(finalizer_seconds) > total_deadline.as_secs() {
            return Err(CaduceusError::unavailable("ouroboros-deadline-budget-invalid"));
        }
        let mut observe_args = arguments.clone();
        observe_args.insert("settle".into(), json!(false));
        let mut reobserve_args = arguments.clone();
        reobserve_args.insert("settle".into(), json!(true));
        Some((json!({"stage_id":"observe", "snake":path, "arguments":observe_args, "deadline_seconds":observe_deadline}),
              json!({"stage_id":"reobserve", "snake":path, "arguments":reobserve_args, "deadline_seconds":reobserve_deadline}),
              reobserve_deadline))
    } else { None };
    let empty_payload = Value::Object(serde_json::Map::new());
    let request_payload = base_envelope.get("payload").unwrap_or(&empty_payload);
    let total_started = Instant::now();
    let mut state = NativeChordState {
        stages: Vec::with_capacity(serve.len() + rescue.len() + finally.len()),
        completed: std::collections::HashMap::new(),
        seen: std::collections::HashSet::new(),
        failed_stage: None,
        first_missing_signal: None,
        skip_serve: false,
        settled_by: None,
        finally_skipped: false,
        changed: Some(false),
        next_ordinal: 0,
    };

    // Reserve each finalizer's declared bound, capped at the whole budget.
    let finalizer_seconds = finally.iter().fold(0u64, |sum, step| {
        sum.saturating_add(step.get("deadline_seconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 600))
    });
    let finalizer_reserve = Duration::from_secs(finalizer_seconds).min(total_deadline);
    let ring_reserve = ring_steps.as_ref().map(|(_, _, seconds)| Duration::from_secs(*seconds)).unwrap_or_default();
    let reserve = finalizer_reserve.saturating_add(ring_reserve).min(total_deadline);
    if let Some((observe, _, _)) = &ring_steps {
        native_chord_run_steps(routine_id, std::slice::from_ref(observe), base_envelope, request_payload,
            total_started, total_deadline.saturating_sub(reserve), false, false, true, &mut state).await;
    }
    native_chord_run_steps(
        routine_id,
        serve,
        base_envelope,
        request_payload,
        total_started,
        total_deadline.saturating_sub(reserve),
        false,
        false,
        false,
        &mut state,
    )
    .await;
    if namespace == "storage/nas/role/swap" && state.completed.contains_key("snake-swap") {
        // The drive roles changed even if releasing a hold fails later.
        crate::stats::nas_drives::request_refresh();
    }
    native_chord_run_steps(
        routine_id, &rescue, base_envelope, request_payload, total_started,
        total_deadline.saturating_sub(reserve), false, true, false, &mut state,
    ).await;
    if let Some((_, reobserve, _)) = &ring_steps {
        native_chord_run_steps(routine_id, std::slice::from_ref(reobserve), base_envelope, request_payload,
            total_started, total_deadline.saturating_sub(finalizer_reserve), true, false, true, &mut state).await;
    }
    native_chord_run_steps(
        routine_id,
        finally,
        base_envelope,
        request_payload,
        total_started,
        total_deadline,
        true,
        false,
        false,
        &mut state,
    )
    .await;

    let ok = state.failed_stage.is_none() && !state.finally_skipped;
    let mut aggregate = json!({
        "schema": receipt_schema,
        "namespace": namespace,
        "ok": ok,
        "routine_id": routine_id,
        "stages": state.stages,
        "failedStage": state.failed_stage,
        "firstMissingSignal": state.first_missing_signal.unwrap_or_else(|| "none".into())
    });
    if let Some(changed) = state.changed { aggregate["changed"] = json!(changed); }
    if let Some(stage) = state.settled_by { aggregate["settledBy"] = json!(stage); }
    Ok(aggregate)
}
