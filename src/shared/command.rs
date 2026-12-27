#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReceipt {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

use super::child_wait;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::{fd::AsRawFd, unix::process::CommandExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub(crate) enum Stream {
    Discard,
    Capture(usize),
    Sensitive(usize),
    File(File),
}

impl Stream {
    fn configure(self) -> (Stdio, Capture) {
        let (mode, limit, sensitive) = match self {
            Self::Discard => (Stdio::null(), 0, false),
            Self::Capture(limit) => (Stdio::piped(), limit, false),
            Self::Sensitive(limit) => (Stdio::piped(), limit, true),
            Self::File(file) => (Stdio::from(file), 0, false),
        };
        let bytes = if sensitive { Vec::with_capacity(limit.saturating_add(1)) } else { Vec::new() };
        (mode, Capture { bytes, limit, sensitive })
    }
}

pub(crate) struct Capture {
    bytes: Vec<u8>,
    limit: usize,
    sensitive: bool,
}

impl Capture {
    fn prepare_read(&mut self) -> usize {
        let start = self.bytes.len();
        // One sentinel byte distinguishes an exact fit from overflow.
        self.bytes.resize(start.saturating_add(8192).min(self.limit.saturating_add(1)), 0);
        start
    }

    pub(crate) fn truncated(&self) -> bool { self.bytes.len() > self.limit }
    pub(crate) fn as_bytes(&self) -> &[u8] { &self.bytes }
    pub(crate) fn into_bytes(mut self) -> Vec<u8> {
        assert!(!self.sensitive, "sensitive capture must be borrowed");
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if self.sensitive {
            for byte in &mut self.bytes {
                // SAFETY: the buffer is exclusively owned here.
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
        }
    }
}

pub(crate) struct Output {
    pub(crate) status: ExitStatus,
    pub(crate) stdin: io::Result<()>,
    pub(crate) stdout: io::Result<Capture>,
    pub(crate) stderr: io::Result<Capture>,
}

#[derive(Debug)]
pub(crate) enum RunError {
    Spawn(io::Error),
    Wait(io::Error),
    Timeout,
}

impl RunError {
    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::Spawn(error) | Self::Wait(error) => error,
            Self::Timeout => io::Error::new(io::ErrorKind::TimedOut, "child deadline expired"),
        }
    }
}

fn configure(command: &mut Command, input: Option<&[u8]>, stdout: Stream, stderr: Stream) -> (Capture, Capture) {
    let (out_mode, out) = stdout.configure();
    let (err_mode, err) = stderr.configure();
    command.process_group(0)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(out_mode).stderr(err_mode);
    (out, err)
}

const REAP_GRACE: Duration = Duration::from_secs(1);

struct AsyncChild(tokio::process::Child);

impl Drop for AsyncChild {
    fn drop(&mut self) {
        // On cancellation the leader still owns its PID; Tokio's kill-on-drop
        // and reaper take care of the direct child after this guard drops.
        if let Some(pid) = self.0.id() {
            child_wait::signal_owned_group(pid, libc::SIGKILL);
        }
    }
}

async fn read_async<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>, mut output: Capture) -> io::Result<Capture> {
    use tokio::io::AsyncReadExt;
    if let Some(mut pipe) = pipe {
        while !output.truncated() {
            let start = output.prepare_read();
            let n = pipe.read(&mut output.bytes[start..]).await?;
            output.bytes.truncate(start + n);
            if n == 0 { break; }
        }
    }
    Ok(output)
}

pub(crate) async fn run_async(
    mut command: Command, input: Option<&[u8]>, deadline: Instant,
    stdout: Stream, stderr: Stream, termination_grace: Option<Duration>,
) -> Result<Output, RunError> {
    use tokio::io::AsyncWriteExt;
    if Instant::now() >= deadline { return Err(RunError::Timeout); }
    let (out, err) = configure(&mut command, input, stdout, stderr);
    let mut child = AsyncChild(tokio::process::Command::from(command)
        .kill_on_drop(true).spawn().map_err(RunError::Spawn)?);
    let stdin = child.0.stdin.take();
    let stdout = child.0.stdout.take();
    let stderr = child.0.stderr.take();
    let result = tokio::time::timeout_at(deadline.into(), async {
        let (stdin, stdout, stderr) = tokio::join!(
            async move {
                match (stdin, input) {
                    (Some(mut pipe), Some(bytes)) => pipe.write_all(bytes).await,
                    (None, Some(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                    _ => Ok(()),
                }
            },
            read_async(stdout, out),
            read_async(stderr, err),
        );
        // Do not reap while any descendant could still hold a pipe open.
        child.0.wait().await.map(|status| Output { status, stdin, stdout, stderr })
    }).await;
    let failure = match result {
        Ok(Ok(output)) => return Ok(output),
        Ok(Err(error)) => RunError::Wait(error),
        Err(_) => RunError::Timeout,
    };
    if let Some(pid) = child.0.id() {
        if let Some(grace) = termination_grace {
            child_wait::signal_owned_group(pid, libc::SIGTERM);
            tokio::time::sleep(grace).await;
        }
        child_wait::signal_owned_group(pid, libc::SIGKILL);
        let _ = child.0.start_kill();
        let _ = tokio::time::timeout(REAP_GRACE, child.0.wait()).await;
    }
    Err(failure)
}

fn poll_slot(pipe: &Option<impl AsRawFd>, events: libc::c_short) -> libc::pollfd {
    libc::pollfd { fd: pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd), events, revents: 0 }
}

fn transient(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock)
}

fn ready_read<R: Read>(pipe: &mut Option<R>, capture: &mut io::Result<Capture>) {
    if let (Some(reader), Ok(output)) = (pipe.as_mut(), capture.as_mut()) {
        let start = output.prepare_read();
        match reader.read(&mut output.bytes[start..]) {
            Ok(n) => {
                output.bytes.truncate(start + n);
                if n == 0 || output.truncated() { pipe.take(); }
            }
            Err(error) if transient(&error) => output.bytes.truncate(start),
            Err(error) => { *capture = Err(error); pipe.take(); }
        }
    }
}

fn pump_sync(child: &mut Child, mut input: &[u8], deadline: Instant, out: Capture, err: Capture) -> Result<Output, RunError> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    if input.is_empty() { stdin.take(); }
    let (mut written, mut out, mut err) = (Ok(()), Ok(out), Ok(err));
    for slot in [poll_slot(&stdin, libc::POLLOUT), poll_slot(&stdout, libc::POLLIN), poll_slot(&stderr, libc::POLLIN)] {
        if slot.fd >= 0 {
            // SAFETY: these are exclusively owned parent pipe ends.
            let flags = unsafe { libc::fcntl(slot.fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(slot.fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(RunError::Wait(io::Error::last_os_error()));
            }
        }
    }
    while stdin.is_some() || stdout.is_some() || stderr.is_some() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(RunError::Timeout); }
        let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        let mut ready = [poll_slot(&stdin, libc::POLLOUT), poll_slot(&stdout, libc::POLLIN), poll_slot(&stderr, libc::POLLIN)];
        // SAFETY: ready is a live array whose fds stay owned throughout poll.
        if unsafe { libc::poll(ready.as_mut_ptr(), ready.len() as libc::nfds_t, ms) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(RunError::Wait(error));
        }
        if ready[0].revents != 0 {
            if let Some(writer) = stdin.as_mut() {
                match writer.write(input) {
                    Ok(0) => written = Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(n) => input = &input[n..],
                    Err(error) if transient(&error) => {},
                    Err(error) => written = Err(error),
                }
                if input.is_empty() || written.is_err() { stdin.take(); }
            }
        }
        if ready[1].revents != 0 { ready_read(&mut stdout, &mut out); }
        if ready[2].revents != 0 { ready_read(&mut stderr, &mut err); }
    }
    let status = child_wait::until(child, deadline).map_err(RunError::Wait)?.ok_or(RunError::Timeout)?;
    Ok(Output { status, stdin: written, stdout: out, stderr: err })
}

pub(crate) fn run_sync(
    command: &mut Command, input: Option<&[u8]>, deadline: Instant, stdout: Stream, stderr: Stream,
) -> Result<Output, RunError> {
    if Instant::now() >= deadline { return Err(RunError::Timeout); }
    let (out, err) = configure(command, input, stdout, stderr);
    let mut child = command.spawn().map_err(RunError::Spawn)?;
    let result = pump_sync(&mut child, input.unwrap_or_default(), deadline, out, err);
    if result.is_err() {
        child_wait::signal_owned_group(child.id(), libc::SIGKILL);
        let _ = child.kill();
        if !matches!(child_wait::grace(&mut child, REAP_GRACE), Ok(Some(_))) {
            // If the kernel holds the child in uninterruptible I/O, do not
            // hold up the caller or transfer any pipes to its deferred reap.
            let _ = std::thread::Builder::new().name("command-reap".into()).spawn(move || child.wait());
        }
    }
    result
}

/// Adapt a synchronous read whose parser needs complete stdout and stderr.
pub(crate) fn capture_sync(command: &mut Command, input: Option<&[u8]>, deadline: Instant, stdout: usize, stderr: usize) -> io::Result<std::process::Output> {
    let mode = |limit| if limit == 0 { Stream::Discard } else { Stream::Capture(limit) };
    let output = run_sync(command, input, deadline, mode(stdout), mode(stderr)).map_err(RunError::into_io)?;
    output.stdin?;
    let stdout = output.stdout?;
    let stderr = output.stderr?;
    if stdout.truncated() || stderr.truncated() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "child output exceeded byte limit"));
    }
    Ok(std::process::Output { status: output.status, stdout: stdout.into_bytes(), stderr: stderr.into_bytes() })
}
