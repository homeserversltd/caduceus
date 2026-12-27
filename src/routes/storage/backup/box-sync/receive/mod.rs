use axum::http::StatusCode;
use axum::{
    body::Body,
    http::{header, Request},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    io,
    pin::Pin,
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, BufReader},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
    task::JoinSet,
};

const PROTOCOL: &str = "caduceus-rsync";
const MAC_ENV: &str = "CADUCEUS_BOX_SYNC_MAC";
const RECEIVE_FAILED: &str = "box-sync-receive-failed";
const EARLY_EXIT_WINDOW: Duration = Duration::from_secs(2);
const EXIT_GRACE: Duration = Duration::from_secs(2);
static BOX_SYNC_ACTIVE: AtomicBool = AtomicBool::new(false);

struct Lease;
impl Drop for Lease {
    fn drop(&mut self) {
        BOX_SYNC_ACTIVE.store(false, Ordering::Release);
    }
}

fn refusal(status: StatusCode, signal: &str) -> Response {
    (status, Json(json!({"ok": false, "signal": signal}))).into_response()
}

#[derive(Default)]
struct TransferBytes {
    input: u64,
    output: u64,
}

struct Counted<'a, W> {
    inner: W,
    bytes: &'a mut u64,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Counted<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                *self.bytes = self.bytes.saturating_add(n as u64);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn record(mac: String, signal: &'static str, started: Instant, bytes: TransferBytes) {
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let ok = signal == "none";
    let _ = tokio::task::spawn_blocking(move || {
        crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "organ":"box-sync", "kind":"deed", "ok":ok, "message":"box sync receive",
            "attributes_redacted":{
                "who":"caduceus", "verb":"receive", "target":mac, "mac":mac,
                "outcome":if ok {"ok"} else {"failed"}, "signal":signal,
                "duration_ms":duration_ms, "bytes_in":bytes.input, "bytes_out":bytes.output
            }
        }))
    }).await;
}

fn declared_child_signal(signal: &str) -> Option<&'static str> {
    // Only public failures seated by the receive intent. A prefix check alone
    // could reflect a credential or a filename supplied by the child.
    match signal {
        "box-sync-peer-unknown" => Some("box-sync-peer-unknown"),
        "box-sync-delete-refused" => Some("box-sync-delete-refused"),
        "box-sync-nas-unavailable" => Some("box-sync-nas-unavailable"),
        "box-sync-receive-failed" => Some(RECEIVE_FAILED),
        _ => None,
    }
}

async fn drain_stderr(stderr: ChildStderr) -> Option<&'static str> {
    let mut stderr = BufReader::new(stderr);
    let signal = {
        let mut line = Vec::new();
        (&mut stderr).take(4096).read_until(b'\n', &mut line).await.ok()?;
        let line = std::str::from_utf8(&line).ok().map(str::trim).unwrap_or("");
        declared_child_signal(line).or_else(|| {
            let row: Value = serde_json::from_str(line).ok()?;
            ["firstMissingSignal", "signal"].into_iter().find_map(|key| {
                row.get(key).and_then(Value::as_str).and_then(declared_child_signal)
            })
        })
    };
    let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
    signal
}

async fn bridge(
    upgrade: hyper::upgrade::OnUpgrade,
    stdin: ChildStdin,
    mut stdout: ChildStdout,
    bytes: &mut TransferBytes,
) -> Result<(), &'static str> {
    let stream = upgrade.await.map_err(|_| "box-sync-upgrade-failed")?;
    let (mut reader, writer) = tokio::io::split(hyper_util::rt::TokioIo::new(stream));
    let mut out = Counted { inner: writer, bytes: &mut bytes.output };
    let input_bytes = &mut bytes.input;
    let received = async move {
        // Dropping this pipe on EOF sends EOF to the child without closing the
        // reply direction of the upgraded socket.
        let mut input = Counted { inner: stdin, bytes: input_bytes };
        tokio::io::copy(&mut reader, &mut input).await
    };
    let sent = tokio::io::copy(&mut stdout, &mut out);
    tokio::pin!(received, sent);
    let result = tokio::select! {
        received = &mut received => match received {
            Ok(_) => sent.await,
            Err(error) => Err(error),
        },
        sent = &mut sent => sent,
    };
    result.map(|_| ()).map_err(|_| RECEIVE_FAILED)
}

async fn terminate(child: &mut Child) {
    // Let sudo relay termination to its privileged child before killing the
    // direct child; neither a disconnected peer nor an error owns the lease.
    if let Some(pid) = child.id() {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); }
    }
    if !matches!(tokio::time::timeout(EXIT_GRACE, child.wait()).await, Ok(Ok(_))) {
        let _ = child.kill().await;
    }
}

async fn route(mut request: Request<Body>) -> Response {
    let headers = request.headers();
    let presented = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let (Some(mac), Some(credential)) = (
        presented("x-caduceus-pair-mac"),
        presented("x-caduceus-pair-credential"),
    ) else {
        return refusal(StatusCode::UNAUTHORIZED, "box-sync-peer-unknown");
    };
    let (pair_mac, credential) = (mac.to_owned(), credential.to_owned());
    match tokio::task::spawn_blocking(move || {
        crate::routes::leaf_storage_backup_pair::admitted(&pair_mac, &credential)
    }).await {
        Ok(true) => {},
        Ok(false) => return refusal(StatusCode::UNAUTHORIZED, "box-sync-peer-unknown"),
        Err(_) => return refusal(StatusCode::SERVICE_UNAVAILABLE, "box-sync-pair-unavailable"),
    }
    let has_protocol = presented("upgrade").is_some_and(|v| v.eq_ignore_ascii_case(PROTOCOL));
    let has_upgrade = headers.get_all(header::CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|v| v.split(',').any(|s| s.trim().eq_ignore_ascii_case("upgrade")))
    });
    if !has_protocol || !has_upgrade || request.extensions().get::<hyper::upgrade::OnUpgrade>().is_none() {
        return refusal(StatusCode::BAD_REQUEST, "box-sync-upgrade-required");
    }
    if BOX_SYNC_ACTIVE.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return refusal(StatusCode::CONFLICT, "box-sync-receive-busy");
    }
    let lease = Lease;
    let started = Instant::now();
    let mac = mac.to_owned();
    let upgrade = hyper::upgrade::on(&mut request);
    let path = crate::gate::snake::cli_path();
    let mut command = if std::env::var_os("CADUCEUS_AGATHODAIMON_CLI").is_some() {
        Command::new(path)
    } else {
        let mut sudo = Command::new("/usr/bin/sudo");
        // env_reset must not silently discard the authenticated box identity.
        sudo.args(["-n", "--preserve-env=CADUCEUS_BOX_SYNC_MAC"]).arg(path);
        sudo
    };
    command.arg("storage/backup/box-sync/receive").env(MAC_ENV, &mac)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            let signal = "box-sync-spawn-failed";
            record(mac, signal, started, TransferBytes::default()).await;
            return refusal(StatusCode::INTERNAL_SERVER_ERROR, signal);
        }
    };
    // Child::wait closes stdin unless we take the pipe first.
    let (Some(stdin), Some(stdout), Some(stderr_pipe)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill().await;
        let signal = "box-sync-receive-pipes-unavailable";
        record(mac, signal, started, TransferBytes::default()).await;
        return refusal(StatusCode::INTERNAL_SERVER_ERROR, signal);
    };
    let mut stderr = JoinSet::new();
    stderr.spawn(drain_stderr(stderr_pipe));
    let early = tokio::time::Instant::now() + EARLY_EXIT_WINDOW;
    match tokio::time::timeout_at(early, child.wait()).await {
        Ok(Ok(_)) => {
            let signal = tokio::time::timeout_at(early, stderr.join_next()).await.ok().flatten()
                .and_then(Result::ok).flatten().unwrap_or(RECEIVE_FAILED);
            record(mac, signal, started, TransferBytes::default()).await;
            return refusal(StatusCode::CONFLICT, signal);
        }
        Ok(Err(_)) => {
            terminate(&mut child).await;
            record(mac, RECEIVE_FAILED, started, TransferBytes::default()).await;
            return refusal(StatusCode::INTERNAL_SERVER_ERROR, RECEIVE_FAILED);
        }
        Err(_) => {},
    }

    tokio::spawn(async move {
        let _lease = lease;
        let mut bytes = TransferBytes::default();
        let signal = match bridge(upgrade, stdin, stdout, &mut bytes).await {
            Err(signal) => {
                terminate(&mut child).await;
                signal
            }
            Ok(()) => match tokio::time::timeout(EXIT_GRACE, child.wait()).await {
                Ok(Ok(status)) if status.success() => "none",
                Ok(Ok(_)) => RECEIVE_FAILED,
                _ => {
                    terminate(&mut child).await;
                    RECEIVE_FAILED
                }
            },
        };
        stderr.abort_all();
        record(mac, signal, started, bytes).await;
    });
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response.headers_mut().insert(header::CONNECTION, header::HeaderValue::from_static("Upgrade"));
    response.headers_mut().insert(header::UPGRADE, header::HeaderValue::from_static(PROTOCOL));
    response
}

pub fn register(router: Router) -> Router {
    router.route("/api/v1/storage/backup/box-sync/receive", post(route))
}
