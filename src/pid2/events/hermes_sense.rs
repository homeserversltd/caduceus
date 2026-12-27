//! The Hermes home is private to its account. Only the listening child enters
//! it; its parent receives one bit, and stdin carries only requests to look.
use crate::shared::paths;
use super::{DirtyKey, Wake};
use crate::shared::config;
use serde::{de::IgnoredAny, Deserialize};
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{unix::AsyncFd, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::{ChildStdin, Command},
    sync::watch,
    task::{self, JoinHandle},
    time::{self, Instant},
};

pub(in crate::pid2) const KIND: &str = "await-hermes-stillness";
const VERB: &str = "pid2-hermes-sense";
const ASK_BOUND: Duration = Duration::from_secs(8);
// A failed child is restarted on the owner sense's five-minute backstop,
// not on a walk or an unrelated reconfiguration.
const RESTART_DELAY: Duration = Duration::from_secs(300);
const POINTER_BOUND: u64 = 4096;
const RESPONSE_BOUND: usize = 512 * 1024;
const REQUEST: &[u8] = b"{\"verb\":\"active-work\",\"id\":1,\"protocol\":1}\n";

fn account() -> io::Result<(libc::uid_t, PathBuf)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buf = [0u8; 16384];
    let status = unsafe {
        libc::getpwnam_r(
            c"hermes".as_ptr(),
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if result.is_null() || pwd.pw_dir.is_null() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "Hermes account unavailable",
        ));
    }
    // getpwnam_r keeps the returned string in our scratch buffer.
    let home = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_str()
        .map_err(io::Error::other)?;
    if !Path::new(home).is_absolute() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid Hermes account home",
        ));
    }
    Ok((pwd.pw_uid, config::path(home).join(".hermes")))
}

// The question, accepted answers, and absence rules match Harmonia's
// hermes-maintenance/gateway.rs. The state file is a wake, never an answer.
fn socket_path(home: &Path) -> io::Result<PathBuf> {
    let pointer = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(home.join("gateway.sock.path"))
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(home.join("gateway.sock")),
        Err(e) => return Err(e),
    };
    if !pointer.metadata()?.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    pointer.take(POINTER_BOUND).read_to_end(&mut bytes)?;
    if bytes.len() as u64 == POINTER_BOUND {
        return Err(ErrorKind::InvalidData.into());
    }
    let path = Path::new(
        std::str::from_utf8(&bytes)
            .map_err(io::Error::other)?
            .trim(),
    );
    if !path.is_absolute() || path.as_os_str().as_bytes().contains(&0) {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(path.to_owned())
}

#[derive(Deserialize)]
struct Reply<'a> {
    ok: bool,
    id: Option<u64>,
    protocol: Option<u64>,
    error: Option<&'a str>,
    result: Option<ActiveWork>,
}

#[derive(Deserialize)]
struct ActiveWork {
    pid: u32,
    active_agents: usize,
    active_work: Vec<IgnoredAny>,
}

fn reply_is_rest(line: &[u8]) -> bool {
    let Ok(reply) = serde_json::from_slice::<Reply<'_>>(line) else {
        return false;
    };
    if reply.id.is_some_and(|id| id != 1) || reply.protocol.is_some_and(|protocol| protocol != 1) {
        return false;
    }
    if !reply.ok
        && matches!(
            reply.error,
            Some("unknown verb: 'active-work'" | "unknown verb: active-work")
        )
    {
        return true;
    }
    matches!((reply.ok, reply.id, reply.protocol, reply.result),
        (true, Some(1), Some(1), Some(work))
            if work.pid != 0 && work.active_agents == 0 && work.active_work.is_empty())
}

type PointerLookup = JoinHandle<io::Result<Option<PathBuf>>>;

async fn ask(home: &Path, uid: libc::uid_t, pending: &mut Option<PointerLookup>) -> bool {
    let deadline = Instant::now() + ASK_BOUND;
    let answer = time::timeout_at(deadline, async {
        // A stalled filesystem read must not stall the deadline or stdin EOF.
        // Keep one lookup in flight, and never certify rest from a late lookup
        // (the pointer can have been replaced in the meantime).
        if let Some(late) = pending.as_mut() {
            let _ = late.await;
            *pending = None;
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        let home = home.to_owned();
        let result = pending
            .insert(task::spawn_blocking(move || {
                let path = socket_path(&home)?;
                if path.as_os_str().as_bytes().len() < 108 {
                    return Ok(Some(path));
                }
                // A long path may still name an absent socket. If it exists
                // but cannot fit in Linux's sun_path, it is silent, not absent.
                match fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e),
                    Ok(_) => Err(ErrorKind::InvalidData.into()),
                }
            }))
            .await;
        *pending = None;
        if Instant::now() >= deadline {
            return Ok(false);
        }
        let Some(path) = result.map_err(io::Error::other)?? else {
            return Ok(true);
        };
        let mut socket = match UnixStream::connect(&path).await {
            Ok(socket) => socket,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        if socket.peer_cred()?.uid() != uid {
            return Ok(false);
        }
        socket.write_all(REQUEST).await?;
        let mut line = Vec::new();
        BufReader::new(socket)
            .take((RESPONSE_BOUND + 2) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if line.len() > RESPONSE_BOUND + 1 || line.last() != Some(&b'\n') {
            return Ok(false);
        }
        Ok(reply_is_rest(&line[..line.len() - 1]))
    })
    .await;
    // A continuously readable peer can complete without yielding to the timer.
    Instant::now() < deadline && matches!(answer, Ok(Ok(true)))
}

struct HomeWatch {
    fd: AsyncFd<OwnedFd>,
    parent: i32,
    home: Option<i32>,
}

impl HomeWatch {
    fn open(home: &Path) -> io::Result<Self> {
        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let add = |path: &Path, events| {
            let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
            let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), events) };
            if wd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(wd)
            }
        };
        let entries = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;
        let dirs = libc::IN_ONLYDIR | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
        // Install the parent first so a renamed/recreated home cannot lose its watch.
        let parent = add(
            home.parent().ok_or(ErrorKind::InvalidInput)?,
            dirs | entries | libc::IN_ATTRIB,
        )?;
        let home = match add(
            home,
            dirs | entries | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE,
        ) {
            Ok(wd) => Some(wd),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            fd: AsyncFd::new(fd)?,
            parent,
            home,
        })
    }

    // True means the subscription needs to be installed again before asking.
    async fn changed(&self) -> io::Result<bool> {
        let mut buffer = [0u8; 8192];
        loop {
            let mut ready = self.fd.readable().await?;
            let n = match ready.try_io(|fd| {
                let n =
                    unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(0)) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(Ok(n)) => n,
                Ok(Err(e)) if e.kind() != ErrorKind::Interrupted => return Err(e),
                _ => continue,
            };
            let mut bytes = &buffer[..n];
            let mut relevant = false;
            while !bytes.is_empty() {
                let header = std::mem::size_of::<libc::inotify_event>();
                if bytes.len() < header {
                    return Err(ErrorKind::InvalidData.into());
                }
                let ev: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                let end = header + ev.len as usize;
                if end > bytes.len() {
                    return Err(ErrorKind::InvalidData.into());
                }
                let name = bytes[header..end]
                    .split(|&byte| byte == 0)
                    .next()
                    .unwrap_or_default();
                if ev.mask
                    & (libc::IN_Q_OVERFLOW
                        | libc::IN_IGNORED
                        | libc::IN_DELETE_SELF
                        | libc::IN_MOVE_SELF)
                    != 0
                    || (ev.wd == self.parent && name == b".hermes")
                {
                    return Ok(true);
                }
                if Some(ev.wd) == self.home
                    && matches!(
                        name,
                        b"gateway_state.json" | b"gateway.sock" | b"gateway.sock.path"
                    )
                {
                    relevant = true;
                }
                bytes = &bytes[end..];
            }
            if relevant {
                return Ok(false);
            }
        }
    }
}

async fn receive_looks(looks: watch::Sender<u64>) -> io::Result<()> {
    let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut input = tokio::fs::File::from_std(file);
    let mut buf = [0u8; 256];
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        let lines = buf[..n].iter().filter(|&&byte| byte == b'\n').count() as u64;
        if lines != 0 {
            looks.send_modify(|seq| *seq = seq.wrapping_add(lines));
        }
    }
}

async fn observe(home: &Path, uid: libc::uid_t, mut looks: watch::Receiver<u64>) -> io::Result<()> {
    let mut ear = HomeWatch::open(home)?;
    let mut seen = 0u64;
    let mut previous = None;
    let mut pending = None;
    loop {
        let rest = ask(home, uid, &mut pending).await;
        if previous != Some(rest) {
            let answer = if rest { "rest" } else { "not-rest" };
            let ready = if previous.is_none() { "ready " } else { "" };
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{ready}{answer}")?;
            stdout.flush()?;
            previous = Some(rest);
        }
        tokio::select! {
            changed = ear.changed() => if changed? { ear = HomeWatch::open(home)?; },
            requested = looks.wait_for(|seq| *seq != seen) => {
                requested.map_err(io::Error::other)?;
                seen = seen.wrapping_add(1);
            }
        }
    }
}

pub(crate) fn cli() -> i32 {
    let result = (|| -> io::Result<()> {
        let (uid, home) = account()?;
        if unsafe { libc::geteuid() } != uid {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "wrong account"));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let (tx, rx) = watch::channel(0);
            tokio::select! {
                biased;
                input = receive_looks(tx) => input,
                observed = observe(&home, uid, rx) => observed,
            }
        });
        // Do not join the blocking stdin reader if the watch or stdout failed.
        runtime.shutdown_background();
        result
    })();
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{VERB}: {e}");
            1
        }
    }
}

#[derive(Default)]
pub(in crate::pid2) struct Sense(Mutex<State>);

#[derive(Default)]
struct State {
    input: Option<ChildStdin>,
    rest: Option<bool>,
}

impl Sense {
    pub(in crate::pid2) fn last_answer(&self) -> Option<bool> {
        self.0.lock().ok()?.rest
    }

    pub(in crate::pid2) fn look(&self) {
        let Ok(state) = self.0.lock() else {
            return;
        };
        if let Some(pipe) = &state.input {
            // Tokio registers this pipe nonblocking. A full pipe already has
            // queued looks; never stall the solver, or fork to make the ask.
            loop {
                let n = unsafe { libc::write(pipe.as_raw_fd(), b"\n".as_ptr().cast(), 1) };
                if n >= 0 || io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                    break;
                }
            }
        }
    }

    fn record(&self, rest: bool, wake: &Wake) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        if state.rest.replace(rest) != Some(rest) {
            drop(state);
            wake.push(DirtyKey::Hermes);
        }
    }
}

struct Attached<'a> {
    sense: &'a Sense,
    wake: &'a Wake,
}

impl Drop for Attached<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.sense.0.lock() {
            drop(state.input.take());
            let changed = state.rest.take().is_some();
            drop(state);
            if changed {
                self.wake.push(DirtyKey::Hermes);
            }
        }
    }
}

fn child_command() -> Result<Command, String> {
    let (uid, _) = account().map_err(|e| e.to_string())?;
    let euid = unsafe { libc::geteuid() };
    let mut command = if euid == 0 {
        let mut command = Command::new("runuser");
        command
            .args(["-u", "hermes", "--"])
            .arg(std::env::current_exe().map_err(|e| e.to_string())?);
        command
    } else if euid == uid {
        Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
    } else {
        let mut command = Command::new("/usr/bin/sudo");
        command.args(["-n", "-u", "hermes", "--", paths::CADUCEUS_BIN]);
        command
    };
    command
        .arg(VERB)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    Ok(command)
}

async fn listen(
    wake: &Wake,
    sense: &Sense,
    config: &mut watch::Receiver<()>,
) -> Result<(), String> {
    // Account lookup may reach NSS; only command construction goes to the
    // blocking pool. This long-lived framed subscription is not a batch child.
    let mut child = task::spawn_blocking(child_command).await.map_err(|e| e.to_string())??
        .spawn().map_err(|e| e.to_string())?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("child stdout missing")?);
    sense.0.lock().map_err(|_| "sense lock poisoned")?.input =
        Some(child.stdin.take().ok_or("child stdin missing")?);
    let attached = Attached { sense, wake };
    let outcome = async {
        let mut ready = false;
        let mut frame = Vec::new();
        loop {
            let mut bounded = (&mut stdout).take((32usize.saturating_sub(frame.len())) as u64);
            tokio::select! {
                biased;
                changed = config.changed() => {
                    if changed.is_err() || !super::super::solver::watched_hermes()? {
                        return Ok(());
                    }
                    continue;
                }
                status = child.wait() => return Err(format!("child exited: {}", status.map_err(|e|e.to_string())?)),
                read = bounded.read_until(b'\n', &mut frame) => {
                    if read.map_err(|e| e.to_string())? == 0 {
                        return Err("child stdout closed".into());
                    }
                }
            }
            let rest = match (ready, frame.as_slice()) {
                (false, b"ready rest\n") | (true, b"rest\n") => true,
                (false, b"ready not-rest\n") | (true, b"not-rest\n") => false,
                _ => return Err("invalid child frame".into()),
            };
            ready = true;
            frame.clear();
            sense.record(rest, wake);
        }
    }.await;
    // EOF ends the helper even when it is behind sudo. Reap before admitting
    // another child. kill_on_drop also covers cancellation of the parent task.
    drop(attached);
    let _ = child.wait().await;
    outcome
}

pub(super) async fn watch(wake: Wake, sense: Arc<Sense>, mut config: watch::Receiver<()>) {
    let mut retry_at = None;
    loop {
        config.borrow_and_update();
        match super::super::solver::watched_hermes() {
            Ok(true) => {}
            other => {
                if let Err(e) = other {
                    eprintln!("{VERB}: routine configuration: {e}");
                }
                if config.changed().await.is_err() {
                    return;
                }
                continue;
            }
        }
        if let Some(at) = retry_at.filter(|at| *at > Instant::now()) {
            tokio::select! {
                _ = time::sleep_until(at) => {},
                changed = config.changed() => if changed.is_err() { return; },
            }
            continue;
        }
        if let Err(e) = listen(&wake, &sense, &mut config).await {
            eprintln!("{VERB}: {e}");
            retry_at = Some(Instant::now() + RESTART_DELAY);
        }
        if wake.closed() || config.has_changed().is_err() {
            return;
        }
    }
}
