//! Event-fed observation of Hermes boards. All SQLite connections are read-only
//! and remain open across wakes; neither shm nor WAL inodes are watched.
use super::{Cache, Wake};
use futures_util::future::select_all;
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::CString,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::unix::AsyncFd, sync::watch, time::Instant};

struct Board {
    path: PathBuf,
    db: Option<Connection>,
    attempted: bool,
    offline: String,
}
#[derive(Default)]
struct Home {
    boards: BTreeMap<String, Board>,
    exits: u64,
    dead: HashSet<i32>,
    scan_failed: bool,
}
struct Ear {
    fd: AsyncFd<OwnedFd>,
    dirs: HashMap<i32, PathBuf>,
    paths: HashMap<PathBuf, i32>,
}
impl Ear {
    fn new() -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd) })?,
            dirs: HashMap::new(),
            paths: HashMap::new(),
        })
    }
    fn add(&mut self, path: &Path) -> io::Result<()> {
        if self.paths.contains_key(path) || !path.is_dir() {
            return Ok(());
        }
        let name = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let flags = libc::IN_ONLYDIR
            | libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_ATTRIB
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO;
        let wd =
            unsafe { libc::inotify_add_watch(self.fd.get_ref().as_raw_fd(), name.as_ptr(), flags) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        self.dirs.insert(wd, path.to_owned());
        self.paths.insert(path.to_owned(), wd);
        Ok(())
    }
    fn retain(&mut self, wanted: &HashSet<PathBuf>) {
        let stale: Vec<_> = self
            .paths
            .keys()
            .filter(|p| !wanted.contains(*p))
            .cloned()
            .collect();
        for p in stale {
            if let Some(wd) = self.paths.remove(&p) {
                self.dirs.remove(&wd);
                unsafe {
                    libc::inotify_rm_watch(self.fd.get_ref().as_raw_fd(), wd);
                }
            }
        }
    }
    async fn events(&mut self) -> io::Result<Vec<(PathBuf, u32, Vec<u8>)>> {
        let mut result = Vec::new();
        let mut ready = self.fd.readable().await?;
        let mut buf = [0u8; 32768];
        loop {
            let n = unsafe {
                libc::read(
                    self.fd.get_ref().as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if e.kind() == io::ErrorKind::WouldBlock {
                    ready.clear_ready();
                    return Ok(result);
                }
                return Err(e);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "inotify closed",
                ));
            }
            let mut off = 0;
            while off < n as usize {
                if off + std::mem::size_of::<libc::inotify_event>() > n as usize {
                    return Err(io::Error::other("short inotify"));
                }
                let ev = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<libc::inotify_event>())
                };
                let start = off + std::mem::size_of::<libc::inotify_event>();
                let end = start + ev.len as usize;
                if end > n as usize {
                    return Err(io::Error::other("invalid inotify"));
                }
                if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                    return Err(io::Error::other("inotify overflow"));
                }
                if ev.mask & libc::IN_IGNORED != 0 {
                    if let Some(path) = self.dirs.remove(&ev.wd) {
                        self.paths.remove(&path);
                    }
                } else if let Some(path) = self.dirs.get(&ev.wd) {
                    let raw = &buf[start..end];
                    let len = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                    result.push((path.clone(), ev.mask, raw[..len].to_vec()));
                }
                off = end;
            }
        }
    }
}
fn scan(
    home: &Path,
    state: &mut Home,
    ear: &mut Ear,
    wanted: &mut HashSet<PathBuf>,
) -> io::Result<()> {
    if !home.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative kanban home",
        ));
    }
    // Retain the nearest existing ancestor even when the home itself is unreadable.
    if let Some(parent) = home.ancestors().skip(1).find(|p| p.is_dir()) {
        wanted.insert(parent.to_owned());
        ear.add(parent)?;
    }
    wanted.insert(home.to_owned());
    ear.add(home)?;
    // The boards directory can be born after the sense starts. Its parent is
    // watched only for that directory entry, never for arbitrary home noise.
    let parent = home.join("kanban");
    wanted.insert(parent.clone());
    ear.add(&parent)?;
    let boards = parent.join("boards");
    wanted.insert(boards.clone());
    ear.add(&boards)?;
    let mut found = BTreeMap::new();
    found.insert("default".to_owned(), home.to_owned());
    match std::fs::read_dir(&boards) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let Some(slug) = name.to_str() else {
                    continue;
                };
                if slug == "default" {
                    continue;
                }
                let path = entry.path();
                let tombstone = !path.join("kanban.db").exists()
                    && std::fs::read(path.join("board.json"))
                        .ok()
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        .and_then(|v| v.get("archived").and_then(|x| x.as_bool()))
                        == Some(true);
                if !tombstone {
                    wanted.insert(path.clone());
                    ear.add(&path)?;
                    found.insert(slug.to_owned(), path);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    state
        .boards
        .retain(|slug, board| found.get(slug) == Some(&board.path));
    for (slug, path) in found {
        state.boards.entry(slug).or_insert(Board {
            path,
            db: None,
            attempted: false,
            offline: "missing".to_owned(),
        });
    }
    Ok(())
}
fn read_home(
    home: &Path,
    state: &mut Home,
    cache: &Cache,
    tx: &Wake,
) -> io::Result<(Option<i64>, HashSet<i32>)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut values = BTreeMap::new();
    let mut deadline: Option<i64> = None;
    let mut pids = HashSet::new();
    for (slug, board) in &mut state.boards {
        if board.db.is_none() && !board.attempted {
            board.attempted = true;
            let path = board.path.join("kanban.db");
            if path.exists()
                && board.path.join("kanban.db-wal").exists()
                && board.path.join("kanban.db-shm").exists()
            {
                match Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ) {
                    Ok(db) => board.db = Some(db),
                    Err(error) => {
                        board.offline = error
                            .sqlite_error_code()
                            .map(|c| format!("{c:?}"))
                            .unwrap_or_else(|| "open".to_owned())
                    }
                }
            } else {
                board.offline = "unpublished".to_owned();
            }
        }
        let result = board.db.as_ref().map(|db| -> rusqlite::Result<_> {
            let event = db.query_row("SELECT MAX(id) FROM task_events", [], |r| {
                r.get::<_, Option<i64>>(0)
            })?;
            let mut q =
                db.prepare("SELECT claim_expires,worker_pid FROM tasks WHERE status='running'")?;
            let rows = q.query_map([], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i32>>(1)?))
            })?;
            let mut passed = None;
            let mut next = None;
            let mut workers = HashSet::new();
            for row in rows {
                let (claim, pid) = row?;
                if let Some(c) = claim {
                    if c <= now {
                        passed = Some(passed.map_or(c, |p: i64| p.max(c)));
                    } else {
                        next = Some(next.map_or(c, |p: i64| p.min(c)));
                    }
                }
                if let Some(pid) = pid.filter(|p| *p > 0) {
                    workers.insert(pid);
                }
            }
            Ok((event, passed, next, workers))
        });
        match result {
            Some(Ok((event, passed, next, workers))) => {
                if let Some(next) = next {
                    deadline = Some(deadline.map_or(next, |d| d.min(next)));
                }
                pids.extend(workers);
                values.insert(
                    slug.clone(),
                    json!({"event_through":event,"claims_passed_through":passed}),
                );
            }
            Some(Err(error)) => {
                let code = error
                    .sqlite_error_code()
                    .map(|c| format!("{c:?}"))
                    .unwrap_or_else(|| "query".to_owned());
                board.db = None;
                board.attempted = false;
                values.insert(slug.clone(), json!({"offline":code}));
            }
            None => {
                values.insert(slug.clone(), json!({"offline":board.offline}));
            }
        }
    }
    cache.kanban_value(
        tx,
        home,
        Some(json!({"boards":values,"exits":state.exits}).to_string()),
    );
    Ok((deadline, pids))
}
fn open_pid(pid: i32) -> io::Result<AsyncFd<OwnedFd>> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd) })
}
async fn pid_ready(pids: &HashMap<(PathBuf, i32), AsyncFd<OwnedFd>>) -> Option<(PathBuf, i32)> {
    if pids.is_empty() {
        return std::future::pending().await;
    }
    let waits: Vec<_> = pids
        .iter()
        .map(|(key, fd)| {
            let key = key.clone();
            Box::pin(async move {
                let _ = fd.readable().await;
                key
            })
        })
        .collect();
    Some(select_all(waits).await.0)
}
async fn deadline_wait(deadline: Option<i64>) {
    match deadline {
        Some(second) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let delay = Duration::from_secs(second.max(0) as u64).saturating_sub(now);
            tokio::time::sleep_until(Instant::now() + delay).await;
        }
        None => std::future::pending().await,
    }
}
pub(super) async fn run(
    tx: Wake,
    cache: Arc<Cache>,
    mut changes: watch::Receiver<HashSet<PathBuf>>,
) {
    const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
    const MAX_BACKOFF: Duration = Duration::from_secs(5);
    let mut backoff = INITIAL_BACKOFF;
    let mut retry_at = None;
    let mut ear = None;
    let mut homes: HashMap<PathBuf, Home> = HashMap::new();
    let mut pids: HashMap<(PathBuf, i32), AsyncFd<OwnedFd>> = HashMap::new();
    let mut deadline;
    loop {
        let requested = changes.borrow_and_update().clone();
        if requested.is_empty() {
            ear = None;
            homes.clear();
            pids.clear();
            backoff = INITIAL_BACKOFF;
            retry_at = None;
            if changes.changed().await.is_err() { return; }
            continue;
        }
        if let Some(at) = retry_at.filter(|at| *at > Instant::now()) {
            // The deadline limits retries after a failed subscription; it
            // never discovers ordinary changes or speeds up on reloads.
            tokio::select! {
                _ = tokio::time::sleep_until(at) => {},
                result = changes.changed() => if result.is_err() { return; },
            }
            continue;
        }
        if ear.is_none() {
            match Ear::new() {
                Ok(new) => ear = Some(new),
                Err(error) => {
                    eprintln!("pid2-kanban-inotify: {error}");
                    retry_at = Some(Instant::now() + backoff);
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            }
        }
        let Some(active_ear) = ear.as_mut() else { continue; };
        homes.retain(|h, _| requested.contains(h));
        for home in &requested {
            homes.entry(home.clone()).or_default();
        }
        let mut dirs = HashSet::new();
        let mut dirty = HashSet::new();
        for (home, state) in &mut homes {
            match scan(home, state, active_ear, &mut dirs) {
                Ok(()) => {
                    state.scan_failed = false;
                    cache.kanban_scan_failed(home, false);
                    dirty.insert(home.clone());
                }
                Err(e) => {
                    state.scan_failed = true;
                    cache.kanban_scan_failed(home, true);
                    eprintln!("pid2-kanban-watch: {e}");
                    cache.kanban_value(
                        &tx,
                        home,
                        Some(json!({"offline":e.to_string()}).to_string()),
                    );
                }
            }
        }
        active_ear.retain(&dirs);
        'refresh: loop {
            let mut next = None;
            let mut live = HashSet::new();
            for (home, state) in &mut homes {
                if state.scan_failed {
                    continue;
                }
                match read_home(home, state, &cache, &tx) {
                    Ok((d, workers)) => {
                        if let Some(d) = d {
                            next = Some(next.map_or(d, |n: i64| n.min(d)));
                        }
                        state.dead.retain(|pid| workers.contains(pid));
                        for pid in workers {
                            live.insert((home.clone(), pid));
                        }
                    }
                    Err(e) => {
                        eprintln!("pid2-kanban-read: {e}");
                        cache.kanban_value(&tx, home, None);
                    }
                }
            }
            deadline = next;
            pids.retain(|key, _| live.contains(key));
            let mut missed = false;
            for (home, pid) in live {
                let key = (home.clone(), pid);
                if pids.contains_key(&key)
                    || homes.get(&home).is_some_and(|s| s.dead.contains(&pid))
                {
                    continue;
                }
                match open_pid(pid) {
                    Ok(fd) => {
                        pids.insert(key, fd);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                        if let Some(s) = homes.get_mut(&home) {
                            s.dead.insert(pid);
                            s.exits = s.exits.saturating_add(1);
                            missed = true;
                        }
                    }
                    Err(e) => {
                        eprintln!("pid2-kanban-pidfd: {e}");
                        cache.kanban_value(&tx, &home, None);
                    }
                }
            }
            if missed {
                continue 'refresh;
            }
            break;
        }
        let _ = dirty;
        loop {
            tokio::select! {
                changed=changes.changed()=>if changed.is_err(){return;}else{break;},
                _=cache.kanban_retry.notified()=>break,
                events=active_ear.events()=>match events {
                    Err(error)=>{
                        eprintln!("pid2-kanban-lost: {error}");
                        for home in homes.keys() {cache.kanban_value(&tx,home,None);}
                        ear = None;
                        retry_at = Some(Instant::now() + backoff);
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        break;
                    },
                    Ok(events)=>{
                        backoff = INITIAL_BACKOFF;
                        retry_at = None;
                        let mut relevant=false;
                        for (dir,mask,name) in events {
                            for (home,state) in &mut homes {
                                let boards=home.join("kanban/boards");
                                // A missing home can be born beneath its watched ancestor.
                                if home.strip_prefix(&dir).ok().and_then(|p|p.components().next()).is_some_and(|part|part.as_os_str().as_bytes()==name.as_slice()) {relevant=true;}
                                if state.scan_failed && (home.starts_with(&dir) || dir.starts_with(home)) {relevant=true;}
                                if dir==*home && name==b"kanban" && mask&libc::IN_ISDIR!=0 && mask&(libc::IN_CREATE|libc::IN_DELETE|libc::IN_MOVED_FROM|libc::IN_MOVED_TO)!=0 {relevant=true;}
                                if dir==home.join("kanban") && name==b"boards" && mask&libc::IN_ISDIR!=0 && mask&(libc::IN_CREATE|libc::IN_DELETE|libc::IN_MOVED_FROM|libc::IN_MOVED_TO)!=0 {relevant=true;}
                                if dir==boards && mask&libc::IN_ISDIR!=0 && mask&(libc::IN_CREATE|libc::IN_DELETE|libc::IN_MOVED_FROM|libc::IN_MOVED_TO)!=0 {relevant=true;}
                                if (dir==*home || state.boards.values().any(|b|b.path==dir)) && (name==b"kanban.db" || name==b"kanban.db-wal") {
                                    relevant=true;for board in state.boards.values_mut().filter(|b|b.path==dir && b.db.is_none()) {board.attempted=false;}
                                }
                            }
                        }
                        if relevant {break;}
                    }
                },
                key=pid_ready(&pids)=>if let Some((home,pid))=key {pids.remove(&(home.clone(),pid));if let Some(state)=homes.get_mut(&home) {if state.dead.insert(pid) {state.exits=state.exits.saturating_add(1);}}break;},
                _=deadline_wait(deadline)=>break,
            }
        }
    }
}
