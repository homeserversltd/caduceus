//! Independent, bounded systemd subscription for the services indicator.
use super::{unit_state, WorkerControl};
use futures_util::{FutureExt, StreamExt};
use std::{collections::{BTreeSet, HashMap, HashSet, VecDeque}, sync::{Arc, Mutex, OnceLock, Weak}};
use tokio::sync::watch;
use zbus::{Connection, MatchRule, Message, MessageStream, Proxy, message::Type, zvariant::{OwnedObjectPath, OwnedValue}};

type Units = BTreeSet<String>;
static WATCH: OnceLock<watch::Sender<Units>> = OnceLock::new();
static SERVICES_WORKER: Mutex<Weak<WorkerControl>> = Mutex::new(Weak::new());

pub(super) fn register_services_worker(control: &Arc<WorkerControl>) {
    *SERVICES_WORKER.lock().unwrap_or_else(|p| p.into_inner()) = Arc::downgrade(control);
    // The first snapshot can finish before spawn_worker returns to the caller.
    if unit_state::stats_is_online() {
        control.wake();
    }
}

fn wake_services_worker() {
    let worker = SERVICES_WORKER.lock().unwrap_or_else(|p| p.into_inner()).upgrade();
    if let Some(worker) = worker {
        worker.wake();
    }
}

pub(super) fn configure(units: Units) {
    let sender = WATCH.get_or_init(|| {
        let (tx, rx) = watch::channel(Units::new());
        let spawn = std::thread::Builder::new().name("caduceus-stats-unit-watch".into()).spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                runtime.block_on(run(rx));
            }
        });
        if spawn.is_err() { unit_state::stats_online(false); }
        tx
    });
    // Retrying a disconnected subscriber uses the already-existing sample wake;
    // it introduces no new clock or periodic bus read while online.
    if *sender.borrow() != units || !unit_state::stats_is_online() {
        unit_state::stats_online(false);
        sender.send_replace(units);
    }
}

fn unit_path(unit: &str) -> String {
    let label: String = unit.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("_{b:02x}") }).collect();
    format!("/org/freedesktop/systemd1/unit/{label}")
}

async fn run(mut desired: watch::Receiver<Units>) {
    loop {
        let names = desired.borrow_and_update().clone();
        unit_state::stats_online(false);
        let change = tokio::select! {
            _ = subscribe(names.clone()) => Some(false),
            // A retry of the same set must not interrupt a snapshot in progress.
            changed = desired.wait_for(|configured| *configured != names) => changed.ok().map(|_| true),
        };
        unit_state::stats_disconnected();
        let Some(configuration_changed) = change else { return; };
        // When a connection fails, wait for the sampling worker to request a
        // retry, or for an actual configuration change. Never busy-loop.
        if !configuration_changed && !desired.has_changed().unwrap_or(false) && desired.changed().await.is_err() { return; }
    }
}

fn owner_changed(message: &Message) -> bool {
    let h = message.header();
    h.sender().is_some_and(|v| v.as_str() == "org.freedesktop.DBus") &&
    h.interface().is_some_and(|v| v.as_str() == "org.freedesktop.DBus") &&
    h.member().is_some_and(|v| v.as_str() == "NameOwnerChanged") &&
    message.body().deserialize::<(String,String,String)>().is_ok_and(|(name,_,_)| name == "org.freedesktop.systemd1")
}

fn relevant(message: &Message, owner: &str) -> bool {
    if !message.header().sender().is_some_and(|s| s.as_str() == owner) { return false; }
    match message.header().member().map(|m| m.as_str()) {
        Some("PropertiesChanged") => message.header().path().is_some_and(|p| p.as_str().starts_with("/org/freedesktop/systemd1/unit/")) &&
            message.body().deserialize::<(String,HashMap<String,OwnedValue>,Vec<String>)>().is_ok_and(|(interface, changed, invalid)| {
                interface == "org.freedesktop.systemd1.Unit" && ["ActiveState", "SubState"].iter().any(|key| changed.contains_key(*key) || invalid.iter().any(|value| value == key))
            }),
        Some("UnitNew" | "UnitRemoved") => message.body().deserialize::<(String,OwnedObjectPath)>().is_ok(),
        Some("Reloading" | "UnitFilesChanged") => true,
        _ => false,
    }
}

// Drain the bounded stream while a manager call is outstanding, preserving
// receive order and refusing overflow rather than silently losing state.
enum CallError { Bus(zbus::Error), Stream(String) }
impl std::fmt::Debug for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bus(error) => f.debug_tuple("Bus").field(error).finish(),
            Self::Stream(error) => f.debug_tuple("Stream").field(error).finish(),
        }
    }
}
async fn call(conn: &Connection, events: &mut MessageStream, pending: &mut VecDeque<Message>, owner: &str, member: &str, unit: Option<&str>) -> Result<Message,CallError> {
    let request = async {
        if let Some(unit) = unit {
            conn.call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), member, &(unit,)).await
        } else {
            conn.call_method(Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), member, &()).await
        }
    };
    tokio::pin!(request);
    loop {
        tokio::select! {
            biased;
            result = &mut request => return result.map_err(CallError::Bus),
            item = events.next() => match item {
                Some(Ok(message)) if owner_changed(&message) => return Err(CallError::Stream("systemd-owner-changed".into())),
                Some(Ok(message)) if relevant(&message,owner) => {
                    if pending.len() >= 1024 { return Err(CallError::Stream("stats-unit-signal-overflow".into())); }
                    pending.push_back(message);
                },
                Some(Ok(_)) => {},
                Some(Err(e)) => return Err(CallError::Stream(e.to_string())),
                None => return Err(CallError::Stream("stats-unit-stream-closed".into())),
            }
        }
    }
}

async fn subscribe(units: Units) -> Result<(),String> {
    let names: HashSet<String> = units.into_iter().collect();
    let paths: HashMap<String,String> = names.iter().map(|name| (unit_path(name),name.clone())).collect();
    let conn = Connection::system().await.map_err(|e|e.to_string())?;
    let mut events = MessageStream::from(&conn);
    events.set_max_queued(1024);
    let bus = Proxy::new(&conn,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus").await.map_err(|e|e.to_string())?;
    let rule = MatchRule::builder().msg_type(Type::Signal).sender("org.freedesktop.DBus").map_err(|e|e.to_string())?.path("/org/freedesktop/DBus").map_err(|e|e.to_string())?.interface("org.freedesktop.DBus").map_err(|e|e.to_string())?.member("NameOwnerChanged").map_err(|e|e.to_string())?.add_arg("org.freedesktop.systemd1").map_err(|e|e.to_string())?.build();
    let _: () = bus.call("AddMatch", &(rule.to_string(),)).await.map_err(|e|e.to_string())?;
    let owner: String = bus.call("GetNameOwner", &("org.freedesktop.systemd1",)).await.map_err(|e|e.to_string())?;
    for member in ["UnitNew", "UnitRemoved", "Reloading", "UnitFilesChanged"] {
        let rule = MatchRule::builder().msg_type(Type::Signal).sender("org.freedesktop.systemd1").map_err(|e|e.to_string())?.path("/org/freedesktop/systemd1").map_err(|e|e.to_string())?.interface("org.freedesktop.systemd1.Manager").map_err(|e|e.to_string())?.member(member).map_err(|e|e.to_string())?.build();
        let _: () = bus.call("AddMatch", &(rule.to_string(),)).await.map_err(|e|e.to_string())?;
    }
    // The global observation is on this separate stats connection only.
    let rule = MatchRule::builder().msg_type(Type::Signal).sender("org.freedesktop.systemd1").map_err(|e|e.to_string())?
        .path_namespace("/org/freedesktop/systemd1/unit").map_err(|e|e.to_string())?
        .interface("org.freedesktop.DBus.Properties").map_err(|e|e.to_string())?
        .member("PropertiesChanged").map_err(|e|e.to_string())?
        .add_arg("org.freedesktop.systemd1.Unit").map_err(|e|e.to_string())?.build();
    let _: () = bus.call("AddMatch", &(rule.to_string(),)).await.map_err(|e|e.to_string())?;
    let manager = Proxy::new(&conn,"org.freedesktop.systemd1","/org/freedesktop/systemd1","org.freedesktop.systemd1.Manager").await.map_err(|e|e.to_string())?;
    let _: () = manager.call("Subscribe", &()).await.map_err(|e|e.to_string())?;
    unit_state::stats_retain(&names);
    let mut loaded = HashMap::<String, String>::new();
    let mut pending = VecDeque::new();
    let mut resnapshot = true;
    let mut refiles = true;
    loop {
        if resnapshot {
            unit_state::stats_online(false);
            let reply = call(&conn,&mut events,&mut pending,&owner,"ListUnits",None).await.map_err(|e|format!("{e:?}"))?;
            let position = reply.recv_position();
            let rows: Vec<unit_state::UnitRow> = reply.body().deserialize().map_err(|e|e.to_string())?;
            loaded = rows.iter().map(|row| (row.6.as_str().to_owned(), row.0.clone())).collect();
            unit_state::stats_failed_snapshot(&rows);
            unit_state::snapshot("stats",&names,rows);
            pending.retain(|message| message.recv_position() > position || message.header().member().is_some_and(|m| m.as_str() == "UnitFilesChanged"));
            resnapshot = false;
        }
        if refiles {
            unit_state::stats_online(false);
            for name in &names {
                match call(&conn,&mut events,&mut pending,&owner,"GetUnitFileState",Some(name)).await {
                    Ok(reply) => {
                        let state: String = reply.body().deserialize().map_err(|e|e.to_string())?;
                        unit_state::stats_file_state(name,Some(state),false);
                    },
                    Err(CallError::Bus(zbus::Error::MethodError(error,_,_))) if error.as_str() == "org.freedesktop.systemd1.NoSuchUnit" || error.as_str() == "org.freedesktop.DBus.Error.FileNotFound" => unit_state::stats_file_state(name,None,true),
                    Err(error) => return Err(format!("{error:?}")),
                }
            }
            refiles = false;
        }
        let item = if let Some(message) = pending.pop_front() {
            Some(Ok(message))
        } else if let Some(ready) = events.next().now_or_never() {
            ready
        } else {
            if !unit_state::stats_is_online() {
                unit_state::stats_online(true);
                wake_services_worker();
            }
            events.next().await
        };
        let message = match item { Some(Ok(m)) => m, Some(Err(e)) => return Err(e.to_string()), None => return Err("stats-unit-stream-closed".into()) };
        if owner_changed(&message) { return Err("systemd-owner-changed".into()); }
        if !relevant(&message,&owner) { continue; }
        let changed = match message.header().member().map(|m| m.as_str()) {
            Some("Reloading") => {
                let (active,): (bool,) = message.body().deserialize().map_err(|e|e.to_string())?;
                if !active { resnapshot = true; refiles = true; }
                false
            },
            Some("UnitFilesChanged") => { refiles = true; false },
            Some("UnitNew" | "UnitRemoved") => {
                let removed = message.header().member().is_some_and(|m|m.as_str()=="UnitRemoved");
                let (unit,path): (String,OwnedObjectPath) = message.body().deserialize().map_err(|e|e.to_string())?;
                if removed {
                    loaded.remove(path.as_str());
                    unit_state::stats_failed_update(&unit, false);
                } else {
                    loaded.insert(path.as_str().to_owned(), unit.clone());
                }
                if !names.contains(&unit) { false }
                else if removed { unit_state::update("stats",&unit,Some(Some("inactive".into())),Some(Some("dead".into())),Some(Some("unloaded".into()))) }
                else { unit_state::update("stats",&unit,None,None,Some(Some("loaded".into()))) }
            },
            Some("PropertiesChanged") => {
                let header = message.header();
                let path = header.path().ok_or("stats-unit-path-missing")?.as_str();
                let watched = paths.get(path);
                let (_,mut changed,invalid): (String,HashMap<String,OwnedValue>,Vec<String>) = message.body().deserialize().map_err(|e|e.to_string())?;
                if invalid.iter().any(|v| v == "ActiveState" || (watched.is_some() && v == "SubState")) {
                    resnapshot = true;
                    continue;
                }
                let active = changed.remove("ActiveState").map(|v| String::try_from(v).map(Some).map_err(|e|e.to_string())).transpose()?;
                if let (Some(unit), Some(Some(active))) = (loaded.get(path), &active) {
                    unit_state::stats_failed_update(unit, active == "failed");
                }
                if let Some(unit) = watched {
                    let sub = changed.remove("SubState").map(|v| String::try_from(v).map(Some).map_err(|e|e.to_string())).transpose()?;
                    unit_state::update("stats",unit,active,sub,None)
                } else { false }
            },
            _ => false,
        };
        // While a snapshot is settling, its online transition carries these updates.
        if changed && unit_state::stats_is_online() {
            wake_services_worker();
        }
    }
}
