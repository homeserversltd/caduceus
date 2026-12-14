//! One disk collector beside CPU telemetry; HTTP only clones held state.
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

const BACKSTOP: Duration = Duration::from_secs(60);
const RETRY_MIN: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(30);
const UNAVAILABLE: &str = "caduceus-disk-census-unavailable";

struct State {
    latest: Option<Value>,
    generation: u64,
    // A hydrated snapshot or a failed pass has no fresh generation.
    fresh_generation: Option<u64>,
}
static STATE: Mutex<State> = Mutex::new(State {
    latest: None,
    generation: 0,
    fresh_generation: None,
});
static EVENT_FD: OnceLock<OwnedFd> = OnceLock::new();
static START: Once = Once::new();

pub(crate) fn current() -> Result<Value, String> {
    let state = STATE.lock().map_err(|_| UNAVAILABLE.to_owned())?;
    let mut value = state.latest.clone().ok_or(UNAVAILABLE)?;
    value["stale"] = Value::Bool(state.fresh_generation != Some(state.generation));
    Ok(value)
}

/// Called only after a dispatched disk action succeeds. No I/O or lazy startup.
pub(crate) fn request_refresh() {
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    state.generation = state.generation.wrapping_add(1);
    if let Some(event_fd) = EVENT_FD.get() {
        if let Err(error) = signal_event_fd(event_fd.as_raw_fd()) {
            eprintln!("{UNAVAILABLE}: refresh wake: {error}");
        }
    }
}

pub(super) fn start() {
    START.call_once(|| {
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if raw < 0 {
            eprintln!("{UNAVAILABLE}: eventfd: {}", io::Error::last_os_error());
            return;
        }
        let event_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if EVENT_FD.set(event_fd).is_err() {
            eprintln!("{UNAVAILABLE}: eventfd already initialized");
            return;
        }
        if let Err(error) = std::thread::Builder::new()
            .name("caduceus-disk-census".into())
            .spawn(collect_loop)
        {
            eprintln!("{UNAVAILABLE}: {error}");
        }
    });
}

fn open() -> Result<&'static Mutex<Connection>, String> {
    let database = super::open_db()?;
    let connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS disk_census_devices (
            device TEXT NOT NULL, mount TEXT NOT NULL, position INTEGER NOT NULL,
            row TEXT NOT NULL, PRIMARY KEY(device,mount));
         CREATE TABLE IF NOT EXISTS disk_census_snapshot (
            id INTEGER PRIMARY KEY CHECK(id=1), envelope TEXT NOT NULL);",
        )
        .map_err(|error| error.to_string())?;
    drop(connection);
    Ok(database)
}

fn hydrate(database: &Mutex<Connection>) -> Result<Option<Value>, String> {
    let mut connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = connection
        .transaction()
        .map_err(|error| error.to_string())?;
    let envelope: Option<String> = tx
        .query_row(
            "SELECT envelope FROM disk_census_snapshot WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let Some(envelope) = envelope else {
        return Ok(None);
    };
    let mut value: Value = serde_json::from_str(&envelope).map_err(|error| error.to_string())?;
    let devices = {
        let mut statement = tx
            .prepare("SELECT row FROM disk_census_devices ORDER BY position")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let row = row.map_err(|error| error.to_string())?;
            serde_json::from_str::<Value>(&row).map_err(|error| error.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?
    };
    let fields = value.as_object_mut().ok_or(UNAVAILABLE)?;
    // Existing rows without a recorded observation time still carry their devices.
    fields.entry("observedAt").or_insert(Value::Null);
    fields.insert("devices".into(), Value::Array(devices));
    tx.commit().map_err(|error| error.to_string())?;
    Ok(Some(value))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredDevice {
    device: String,
    mount: String,
    position: i64,
    row: String,
}

impl StoredDevice {
    fn key(&self) -> (String, String) {
        (self.device.clone(), self.mount.clone())
    }
}

fn desired_devices(value: &Value) -> Result<BTreeMap<(String, String), StoredDevice>, String> {
    let devices = value["devices"].as_array().ok_or(UNAVAILABLE)?;
    let mut desired = BTreeMap::new();
    for (position, row) in devices.iter().enumerate() {
        // JSON-encoded identity preserves null, delimiters and mount whitespace.
        let device = serde_json::json!([
            row.get("name").cloned().unwrap_or(Value::Null),
            row.get("partition").cloned().unwrap_or(Value::Null)
        ])
        .to_string();
        let mount = row
            .get("mountpoint")
            .cloned()
            .unwrap_or(Value::Null)
            .to_string();
        let record = StoredDevice {
            device: device.clone(),
            mount: mount.clone(),
            position: i64::try_from(position).map_err(|_| UNAVAILABLE.to_owned())?,
            row: row.to_string(),
        };
        if desired.insert((device, mount), record).is_some() {
            return Err("caduceus-disk-census-duplicate-device-identity".into());
        }
    }
    Ok(desired)
}

fn persist(database: &Mutex<Connection>, value: &Value, repair_snapshot: bool) -> Result<(), String> {
    let desired = desired_devices(value)?;
    let mut envelope = value.clone();
    envelope
        .as_object_mut()
        .ok_or(UNAVAILABLE)?
        .remove("devices");
    let envelope = envelope.to_string();

    let mut connection = database
        .lock()
        .map_err(|_| "stats database lock poisoned".to_string())?;
    let tx = connection
        .transaction()
        .map_err(|error| error.to_string())?;
    let previous = {
        let mut statement = tx
            .prepare("SELECT device,mount,position,row FROM disk_census_devices")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok(StoredDevice {
                    device: row.get(0)?,
                    mount: row.get(1)?,
                    position: row.get(2)?,
                    row: row.get(3)?,
                })
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|record| (record.key(), record))
            .collect::<BTreeMap<_, _>>()
    };
    let snapshot_exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM disk_census_snapshot WHERE id=1)",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    let devices_changed = previous.len() != desired.len()
        || desired
            .iter()
            .any(|(key, record)| previous.get(key) != Some(record));

    // A quiet collection refreshes the held RAM value and its observedAt, but
    // does not rewrite device rows or the persisted envelope/timestamp.
    if !devices_changed && snapshot_exists && !repair_snapshot {
        return tx.commit().map_err(|error| error.to_string());
    }

    for (key, record) in &previous {
        if !desired.contains_key(key) {
            tx.execute(
                "DELETE FROM disk_census_devices WHERE device=?1 AND mount=?2",
                params![record.device, record.mount],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for (key, record) in &desired {
        if previous.get(key) != Some(record) {
            tx.execute(
                "INSERT INTO disk_census_devices(device,mount,position,row) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(device,mount) DO UPDATE SET position=excluded.position,row=excluded.row",
                params![record.device, record.mount, record.position, record.row],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    tx.execute(
        "INSERT INTO disk_census_snapshot(id,envelope) VALUES(1,?1)
         ON CONFLICT(id) DO UPDATE SET envelope=excluded.envelope",
        [envelope],
    )
    .map_err(|error| error.to_string())?;
    tx.commit().map_err(|error| error.to_string())
}

fn collect_loop() {
    let Some(event_fd) = EVENT_FD.get().map(|fd| fd.as_raw_fd()) else {
        eprintln!("{UNAVAILABLE}: eventfd unavailable");
        return;
    };
    let mut watchers = Watchers::new();
    let mut database = None;
    let mut hydrated = false;
    let mut last_persisted_devices: Option<Value> = None;

    loop {
        watchers.ensure();
        let generation = match generation_snapshot(event_fd) {
            Ok(generation) => generation,
            Err(error) => {
                eprintln!("{UNAVAILABLE}: eventfd read: {error}");
                return;
            }
        };
        if database.is_none() {
            match open() {
                Ok(db) => database = Some(db),
                Err(error) => eprintln!("{UNAVAILABLE}: database: {error}"),
            }
        }
        if !hydrated {
            if let Some(db) = database {
                hydrated = true;
                match hydrate(db) {
                    Ok(Some(snapshot)) => {
                        last_persisted_devices = snapshot.get("devices").cloned();
                        let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
                        // Hydration never satisfies a refresh, even one requested during startup.
                        state.latest = Some(snapshot);
                    }
                    Ok(None) => {}
                    Err(error) => eprintln!("{UNAVAILABLE}: hydration: {error}"),
                }
            }
        }
        let result = crate::routes::disk::collect_json().map(|mut value| {
            value["observedAt"] = Value::String(
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            );
            if last_persisted_devices.as_ref() != Some(&value["devices"]) {
                if let Some(db) = database {
                    match persist(db, &value, true) {
                        Ok(()) => last_persisted_devices = Some(value["devices"].clone()),
                        Err(error) => eprintln!("{UNAVAILABLE}: persistence: {error}"),
                    }
                }
            }
            value
        });
        let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
        match result {
            Ok(value) => {
                state.latest = Some(value);
                state.fresh_generation = Some(generation);
            }
            Err(error) => {
                state.fresh_generation = None;
                eprintln!("{UNAVAILABLE}: {error}");
            }
        }
        let refresh_during_collection = state.generation != generation;
        drop(state);
        if refresh_during_collection {
            continue;
        }

        let backstop = Instant::now() + BACKSTOP;
        match wait_for_activity(event_fd, &mut watchers, backstop) {
            Ok(WaitOutcome::Refresh | WaitOutcome::Backstop) => {}
            Err(error) => {
                eprintln!("{UNAVAILABLE}: collector wait: {error}");
                return;
            }
        }
    }
}

fn generation_snapshot(event_fd: RawFd) -> Result<u64, String> {
    // request_refresh increments the generation and writes under this same
    // lock, so draining before reading the generation cannot lose its wake.
    let state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    drain_eventfd(event_fd).map_err(|error| error.to_string())?;
    Ok(state.generation)
}

fn signal_event_fd(event_fd: RawFd) -> io::Result<()> {
    let value = 1u64.to_ne_bytes();
    loop {
        let written = unsafe { libc::write(event_fd, value.as_ptr().cast(), value.len()) };
        if written == value.len() as isize {
            return Ok(());
        }
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // A saturated eventfd is already readable, so the wake is pending.
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short eventfd write",
        ));
    }
}

fn drain_eventfd(event_fd: RawFd) -> io::Result<()> {
    let mut value = [0u8; std::mem::size_of::<u64>()];
    loop {
        let count = unsafe { libc::read(event_fd, value.as_mut_ptr().cast(), value.len()) };
        if count == value.len() as isize {
            continue;
        }
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(error);
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short eventfd read",
        ));
    }
}

struct Watchers {
    uevent: Option<OwnedFd>,
    mountinfo: Option<File>,
    uevent_retry_at: Instant,
    mountinfo_retry_at: Instant,
    uevent_backoff: Duration,
    mountinfo_backoff: Duration,
}

impl Watchers {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            uevent: None,
            mountinfo: None,
            uevent_retry_at: now,
            mountinfo_retry_at: now,
            uevent_backoff: RETRY_MIN,
            mountinfo_backoff: RETRY_MIN,
        }
    }

    fn ensure(&mut self) {
        let now = Instant::now();
        if self.uevent.is_none() && now >= self.uevent_retry_at {
            match uevent_socket() {
                Ok(socket) => {
                    self.uevent = Some(socket);
                    self.uevent_backoff = RETRY_MIN;
                }
                Err(error) => self.fail_uevent(error),
            }
        }
        if self.mountinfo.is_none() && now >= self.mountinfo_retry_at {
            match open_mountinfo() {
                Ok(file) => {
                    self.mountinfo = Some(file);
                    self.mountinfo_backoff = RETRY_MIN;
                }
                Err(error) => self.fail_mountinfo(error),
            }
        }
    }

    fn fail_uevent(&mut self, error: io::Error) {
        self.uevent = None;
        eprintln!("{UNAVAILABLE}: block uevent watch: {error}");
        self.uevent_retry_at = Instant::now() + self.uevent_backoff;
        self.uevent_backoff = self.uevent_backoff.saturating_mul(2).min(RETRY_MAX);
    }

    fn fail_mountinfo(&mut self, error: io::Error) {
        self.mountinfo = None;
        eprintln!("{UNAVAILABLE}: mountinfo watch: {error}");
        self.mountinfo_retry_at = Instant::now() + self.mountinfo_backoff;
        self.mountinfo_backoff = self.mountinfo_backoff.saturating_mul(2).min(RETRY_MAX);
    }

    fn next_retry_at(&self) -> Option<Instant> {
        match (self.uevent.is_none(), self.mountinfo.is_none()) {
            (true, true) => Some(self.uevent_retry_at.min(self.mountinfo_retry_at)),
            (true, false) => Some(self.uevent_retry_at),
            (false, true) => Some(self.mountinfo_retry_at),
            (false, false) => None,
        }
    }
}

fn uevent_socket() -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    // Group 2 is the libudev monitor multicast group used by PID 2.
    address.nl_groups = 2;
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn open_mountinfo() -> io::Result<File> {
    let mut file = File::open("/proc/self/mountinfo")?;
    drain_mountinfo(&mut file)?;
    Ok(file)
}

fn drain_mountinfo(file: &mut File) -> io::Result<()> {
    if unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = [0u8; 8192];
    loop {
        let count = unsafe {
            libc::read(
                file.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if count > 0 {
            continue;
        }
        if count == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

#[derive(Clone, Copy)]
enum WaitOutcome {
    Refresh,
    Backstop,
}

fn wait_for_activity(
    event_fd: RawFd,
    watchers: &mut Watchers,
    backstop: Instant,
) -> io::Result<WaitOutcome> {
    loop {
        watchers.ensure();
        let now = Instant::now();
        if now >= backstop {
            return Ok(WaitOutcome::Backstop);
        }
        let deadline = watchers
            .next_retry_at()
            .map_or(backstop, |retry| retry.min(backstop));
        let remaining = deadline.saturating_duration_since(now);
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;

        let mut descriptors = Vec::with_capacity(3);
        descriptors.push(libc::pollfd {
            fd: event_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let uevent_index = watchers.uevent.as_ref().map(|socket| {
            descriptors.push(libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            descriptors.len() - 1
        });
        let mountinfo_index = watchers.mountinfo.as_ref().map(|file| {
            descriptors.push(libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            });
            descriptors.len() - 1
        });
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            continue;
        }

        let event_revents = descriptors[0].revents;
        if event_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("eventfd poll reported failure"));
        }
        let mut refresh = false;
        if event_revents & libc::POLLIN != 0 {
            drain_eventfd(event_fd)?;
            refresh = true;
        }

        let mut kernel_change = false;
        if let Some(index) = uevent_index {
            let revents = descriptors[index].revents;
            if revents & (libc::POLLIN | libc::POLLPRI) != 0 {
                let result = watchers
                    .uevent
                    .as_ref()
                    .map(|socket| drain_uevents(socket.as_raw_fd()));
                if let Some(result) = result {
                    match result {
                        Ok(changed) => kernel_change |= changed,
                        Err(error) => {
                            kernel_change = true;
                            watchers.fail_uevent(error);
                        }
                    }
                }
            }
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                && watchers.uevent.is_some()
            {
                kernel_change = true;
                watchers.fail_uevent(io::Error::other("netlink poll reported failure"));
            }
        }
        if let Some(index) = mountinfo_index {
            let revents = descriptors[index].revents;
            // procfs reports POLLERR together with POLLPRI for a mount change;
            // a successful reread clears that notification, it is not a failure.
            if revents & (libc::POLLPRI | libc::POLLERR) != 0 {
                kernel_change = true;
                let result = watchers.mountinfo.as_mut().map(drain_mountinfo);
                if let Some(Err(error)) = result {
                    watchers.fail_mountinfo(error);
                }
            }
            if revents & (libc::POLLHUP | libc::POLLNVAL) != 0
                && watchers.mountinfo.is_some()
            {
                kernel_change = true;
                watchers.fail_mountinfo(io::Error::other("mountinfo poll reported failure"));
            }
        }
        if kernel_change {
            // A kernel event makes the held generation stale before collection.
            note_refresh_generation();
            refresh = true;
        }
        if refresh {
            return Ok(WaitOutcome::Refresh);
        }
    }
}

fn note_refresh_generation() {
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    state.generation = state.generation.wrapping_add(1);
}

fn drain_uevents(fd: RawFd) -> io::Result<bool> {
    let mut buffer = [0u8; 16 * 1024];
    let mut changed = false;
    loop {
        let count = unsafe {
            libc::recv(
                fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if count > 0 {
            if count as usize > buffer.len() {
                // A truncated frame cannot be filtered safely; refresh conservatively.
                changed = true;
            } else {
                match uevent_is_block(&buffer[..count as usize]) {
                    Ok(is_block) => changed |= is_block,
                    Err(()) => changed = true,
                }
            }
            continue;
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty uevent datagram",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(changed);
        }
        if error.raw_os_error() == Some(libc::ENOBUFS) {
            // Some events were lost; the current scan repairs the cache.
            return Ok(true);
        }
        return Err(error);
    }
}

fn uevent_is_block(data: &[u8]) -> Result<bool, ()> {
    // Match PID 2's group-2 libudev monitor framing and property validation.
    if data.len() < 40 || &data[..8] != b"libudev\0" || &data[8..12] != [0xfe, 0xed, 0xca, 0xfe] {
        return Err(());
    }
    let word = |offset: usize| u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    let header = word(12);
    let offset = word(16);
    let length = word(20);
    let end = offset.checked_add(length).ok_or(())?;
    if header < 40 || offset < header || end > data.len() {
        return Err(());
    }

    let mut subsystem = None;
    let mut device = None;
    let mut action = None;
    for field in data[offset..end]
        .split(|byte| *byte == 0)
        .filter(|field| !field.is_empty())
    {
        let value = std::str::from_utf8(field).map_err(|_| ())?;
        let (key, value) = value.split_once('=').ok_or(())?;
        let slot = match key {
            "SUBSYSTEM" => Some(&mut subsystem),
            "DEVPATH" => Some(&mut device),
            "ACTION" => Some(&mut action),
            _ => None,
        };
        if let Some(slot) = slot {
            if let Some(old) = *slot {
                if old != value {
                    return Err(());
                }
            }
            *slot = Some(value);
        }
    }
    let subsystem = subsystem.ok_or(())?;
    if subsystem != "block" {
        return Ok(false);
    }
    let device = device.filter(|value| value.starts_with('/') && value.len() <= 4096).ok_or(())?;
    let _action = action.ok_or(())?;
    let _ = device;
    Ok(true)
}
