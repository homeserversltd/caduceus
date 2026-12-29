//! Calendar registrations and bounded fire deeds in the PID-2 database.
use chrono::{Local, LocalResult, NaiveDate, NaiveTime, TimeZone};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

mod conductor;
#[cfg(all(leaf_storage_backup_pair, leaf_ruyi))]
pub(crate) use conductor::{install_conductor, ConductorPair, ConductorPorts};

use super::Pid2Error;

const SCHEMA: &str = "caduceus.pid2.schedule.v1";
const UPDATE_NOW_BAND: &str =
    "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now";
const APPLIANCE_UPDATE_SCHEDULE: &str = "appliance-harmonia-update";

pub(crate) enum ApplianceUpdateRequest {
    Started(String),
    Coalesced,
}

fn request_appliance_update_typed() -> Result<ApplianceUpdateRequest, Pid2Error> {
    use crate::gate::harmonia::{live_harmonia_engine_pid, EngineLockObservation};
    if matches!(
        live_harmonia_engine_pid().map_err(Pid2Error::runtime)?,
        EngineLockObservation::Live(_)
    ) {
        return Ok(ApplianceUpdateRequest::Coalesced);
    }
    let mut db = super::initialized_db()?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(Pid2Error::from)?;
    let active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pid2_fires WHERE schedule_id=?1 AND state IN ('Waiting','Queued','Running'))",
        [APPLIANCE_UPDATE_SCHEDULE], |row| row.get(0),
    ).map_err(Pid2Error::from)?;
    if active {
        return Ok(ApplianceUpdateRequest::Coalesced);
    }
    let now = super::now();
    let envelope = json!({"schema":SCHEMA,"intent_id":APPLIANCE_UPDATE_SCHEDULE,"transition":"register",
        "version":"1.0.0","timestamp":chrono::Utc::now().to_rfc3339(),
        "schedule":{"schedule_id":APPLIANCE_UPDATE_SCHEDULE,"enabled":true,"calendar":null,"needs":[],
            "job":{"band":UPDATE_NOW_BAND,"action":"update-now","max_seconds":21600}}}).to_string();
    tx.execute("INSERT OR IGNORE INTO pid2_schedules(schedule_id,enabled,envelope,frequency,time,weekday,band,action,max_seconds,registered_at,updated_at,last_fired_slot)
        VALUES(?1,1,?2,'','',NULL,?3,'update-now',21600,?4,?4,NULL)",
        params![APPLIANCE_UPDATE_SCHEDULE,envelope.as_bytes(),UPDATE_NOW_BAND,now]).map_err(Pid2Error::from)?;
    let suitable: bool = tx
        .query_row(
            "SELECT enabled=1 AND frequency='' AND time='' AND weekday IS NULL
        AND band=?2 AND action='update-now' AND max_seconds=21600
        AND json_extract(CAST(envelope AS TEXT), '$.schedule.schedule_id')=?1
        AND json_extract(CAST(envelope AS TEXT), '$.schedule.job.band')=?2
        AND json_extract(CAST(envelope AS TEXT), '$.schedule.job.action')='update-now'
        AND json_extract(CAST(envelope AS TEXT), '$.schedule.job.max_seconds')=21600
        AND json_extract(CAST(envelope AS TEXT), '$.schedule.calendar') IS NULL
        AND NOT EXISTS(SELECT 1 FROM json_each(CAST(envelope AS TEXT), '$.schedule.needs'))
        FROM pid2_schedules WHERE schedule_id=?1",
            params![APPLIANCE_UPDATE_SCHEDULE, UPDATE_NOW_BAND],
            |row| row.get(0),
        )
        .map_err(Pid2Error::from)?;
    if !suitable {
        return Err(Pid2Error::hold("pid2-appliance-update-schedule-conflict"));
    }
    let fire = uuid::Uuid::new_v4().simple().to_string();
    let order: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(queue_order),0)+1 FROM pid2_fires",
            [],
            |row| row.get(0),
        )
        .map_err(Pid2Error::from)?;
    tx.execute("INSERT INTO pid2_fires(schedule_id,fire_id,trigger,state,queued_at,queue_order,reheld)
        VALUES(?1,?2,'owner','Queued',?3,?4,0)
        ON CONFLICT(schedule_id) DO UPDATE SET fire_id=excluded.fire_id,trigger=excluded.trigger,state=excluded.state,
        queued_at=excluded.queued_at,started_at=NULL,finished_at=NULL,duration_ms=NULL,first_missing_signal=NULL,
        rsync_exit_code=NULL,final_file_count=NULL,final_total_bytes=NULL,slot=NULL,queue_order=excluded.queue_order,reheld=0",
        params![APPLIANCE_UPDATE_SCHEDULE,fire,now,order]).map_err(Pid2Error::from)?;
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if let Err(error) = super::events::notify_schedule() {
        eprintln!("pid2-schedule-wake-after-queue: {error}");
    }
    Ok(ApplianceUpdateRequest::Started(fire))
}

pub(super) fn fire_deed(
    id: &str,
    fire: &str,
    outcome: &str,
    duration_ms: i64,
    signal: Option<&str>,
) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(
        json!({"organ":"pid2","kind":"schedule-fire","level":"info","ok":signal.is_none(),"message":"schedule fire","correlation_id":fire,"attributes_redacted":{"who":"caduceus","verb":"schedule-fire","target":id,"outcome":outcome,"duration_ms":duration_ms,"fire_id":fire,"firstMissingSignal":signal}}),
    );
}

#[derive(Clone)]
struct Calendar {
    frequency: String,
    time: String,
    weekday: Option<String>,
}

fn calendar(value: &Value) -> Result<Calendar, Pid2Error> {
    let frequency = value.get("frequency").and_then(Value::as_str).unwrap_or("");
    if frequency != "daily" && frequency != "weekly" {
        return Err(Pid2Error::hold("pid2-schedule-frequency-unusable"));
    }
    let time = value
        .get("time")
        .or_else(|| value.get("at"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if time.len() != 5 || NaiveTime::parse_from_str(time, "%H:%M").is_err() {
        return Err(Pid2Error::hold("pid2-schedule-time-unusable"));
    }
    let weekday = value
        .get("weekday")
        .or_else(|| value.get("day"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if frequency == "weekly"
        && !weekday
            .as_deref()
            .is_some_and(|v| ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(&v))
    {
        return Err(Pid2Error::hold("pid2-schedule-weekday-unusable"));
    }
    Ok(Calendar {
        frequency: frequency.into(),
        time: time.into(),
        weekday: if frequency == "daily" { None } else { weekday },
    })
}

fn slot_for(day: NaiveDate, cal: &Calendar) -> Option<i64> {
    if cal.frequency == "weekly" && Some(day.format("%a").to_string()) != cal.weekday {
        return None;
    }
    let time = NaiveTime::parse_from_str(&cal.time, "%H:%M").ok()?;
    let local = day.and_time(time);
    match Local.from_local_datetime(&local) {
        LocalResult::Single(v) => Some(v.timestamp()),
        LocalResult::Ambiguous(first, _) => Some(first.timestamp()),
        LocalResult::None => None,
    }
}
fn previous_slot(cal: &Calendar, now: i64) -> Option<i64> {
    let today = Local.timestamp_opt(now, 0).single()?.date_naive();
    (0..=14)
        .filter_map(|n| today.checked_sub_signed(chrono::Duration::days(n)))
        .filter_map(|d| slot_for(d, cal))
        .filter(|s| *s <= now)
        .max()
}
pub(super) fn slot_at(
    frequency: &str,
    time: &str,
    weekday: Option<String>,
    at: i64,
) -> Option<i64> {
    previous_slot(
        &Calendar {
            frequency: frequency.into(),
            time: time.into(),
            weekday,
        },
        at,
    )
}
fn next_slot(cal: &Calendar, now: i64) -> Option<i64> {
    let today = Local.timestamp_opt(now, 0).single()?.date_naive();
    (0..=14)
        .filter_map(|n| today.checked_add_signed(chrono::Duration::days(n)))
        .filter_map(|d| slot_for(d, cal))
        .filter(|s| *s > now)
        .min()
}
fn cal_from_row(frequency: String, time: String, weekday: Option<String>) -> Calendar {
    Calendar {
        frequency,
        time,
        weekday,
    }
}
// A malformed present flag is preserved in the envelope, but must never
// silently arm a schedule. Missing/null retains the primitive behavior.
fn enabled_value(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => Some(false),
    }
}
fn fire_json(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(
        json!({"fire_id":row.get::<_,String>(0)?,"trigger":row.get::<_,String>(1)?,"state":row.get::<_,String>(2)?,
        "queued_at":row.get::<_,i64>(3)?,"started_at":row.get::<_,Option<i64>>(4)?,"finished_at":row.get::<_,Option<i64>>(5)?,
        "duration_ms":row.get::<_,Option<i64>>(6)?,"firstMissingSignal":row.get::<_,Option<String>>(7)?,
        "rsync_exit_code":row.get::<_,Option<i64>>(8)?,"final_file_count":row.get::<_,Option<i64>>(9)?,"final_total_bytes":row.get::<_,Option<i64>>(10)?}),
    )
}

// One abstract datagram address per fire. The waiter binds before queueing;
// the worker signals only after its terminal transaction commits. The kernel
// removes the address when the waiter exits, without touching the fire.
fn fire_address(fire: &str) -> Result<std::os::unix::net::SocketAddr, Pid2Error> {
    use std::{
        hash::{Hash, Hasher},
        os::linux::net::SocketAddrExt,
    };
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    crate::stats::db_path().hash(&mut hash);
    std::os::unix::net::SocketAddr::from_abstract_name(format!(
        "caduceus-fire-{:016x}-{fire}",
        hash.finish()
    ))
    .map_err(Pid2Error::from)
}
fn fire_row(db: &rusqlite::Connection, id: &str, fire: &str) -> Result<Option<Value>, Pid2Error> {
    db.query_row("SELECT fire_id,trigger,state,queued_at,started_at,finished_at,duration_ms,first_missing_signal,rsync_exit_code,final_file_count,final_total_bytes FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2",params![id,fire],fire_json).optional().map_err(Pid2Error::from)
}
fn signal_fire(fire: &str, row: &Value) {
    if let (Ok(address), Ok(socket)) = (
        fire_address(fire),
        std::os::unix::net::UnixDatagram::unbound(),
    ) {
        if let Ok(bytes) = serde_json::to_vec(row) {
            let _ = socket.send_to_addr(&bytes, &address);
        }
    }
}
fn disarm_after_terminal(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    changed: usize,
) -> Result<bool, Pid2Error> {
    if changed != 0 && id == super::STILLNESS_SCHEDULE {
        super::disable_idle_stillness(tx)
    } else {
        Ok(false)
    }
}
fn notify_stillness_disabled(disarmed: bool) {
    if disarmed {
        if let Err(error) = super::events::notify_routine(super::STILLNESS_ROUTINE) {
            eprintln!("pid2-stillness-disable-wake: {error}");
        }
    }
}
fn commit_terminal(
    tx: rusqlite::Transaction<'_>,
    id: &str,
    fire: &str,
    changed: usize,
) -> Result<bool, Pid2Error> {
    let disarmed = disarm_after_terminal(&tx, id, changed)?;
    let row = if changed != 0 {
        fire_row(&tx, id, fire)?
    } else {
        None
    };
    tx.commit().map_err(Pid2Error::from)?;
    if let Some(row) = row {
        signal_fire(fire, &row);
    }
    Ok(disarmed)
}
pub(super) fn wake_interrupted() -> Result<(), Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(());
    };
    if !super::table_exists(&db, "pid2_fires")? {
        return Ok(());
    }
    let mut q=db.prepare("SELECT fire_id,trigger,state,queued_at,started_at,finished_at,duration_ms,first_missing_signal,rsync_exit_code,final_file_count,final_total_bytes FROM pid2_fires WHERE state='Interrupted'").map_err(Pid2Error::from)?;
    let rows = q.query_map([], fire_json).map_err(Pid2Error::from)?;
    for row in rows {
        let row = row.map_err(Pid2Error::from)?;
        if let Some(fire) = row["fire_id"].as_str() {
            signal_fire(fire, &row);
        }
    }
    Ok(())
}

pub(crate) fn status_typed(id: &str) -> Result<Value, Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(json!({"schedule":null,"next_fire":null,"last_fire":null,"baseline":null}));
    };
    if !super::table_exists(&db, "pid2_schedules")? {
        return Ok(json!({"schedule":null,"next_fire":null,"last_fire":null,"baseline":null}));
    }
    let row:Option<(bool,Vec<u8>,String,String,Option<String>,String,String,i64,i64,i64,Option<i64>)>=db.query_row(
        "SELECT enabled,envelope,frequency,time,weekday,band,action,max_seconds,registered_at,updated_at,last_fired_slot FROM pid2_schedules WHERE schedule_id=?1",[id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?))).optional().map_err(Pid2Error::from)?;
    let Some((
        enabled,
        raw,
        frequency,
        time,
        weekday,
        band,
        action,
        max_seconds,
        registered_at,
        updated_at,
        last_fired_slot,
    )) = row
    else {
        return Ok(json!({"schedule":null,"next_fire":null,"last_fire":null,"baseline":null}));
    };
    let (envelope, raw_envelope) =
        super::declared::echo_for(&raw, super::declared::schedule_seat(SCHEMA).map_err(Pid2Error::runtime)?).map_err(Pid2Error::storage)?;
    let cal = if frequency.is_empty() {
        None
    } else {
        Some(cal_from_row(
            frequency.clone(),
            time.clone(),
            weekday.clone(),
        ))
    };
    let next = if enabled {
        cal.as_ref()
            .and_then(|cal| next_slot(cal, super::now()))
            .and_then(|v| chrono::DateTime::from_timestamp(v, 0))
            .map(|v| v.with_timezone(&Local).to_rfc3339())
    } else {
        None
    };
    let fire = if super::table_exists(&db, "pid2_fires")? {
        db.query_row("SELECT fire_id,trigger,state,queued_at,started_at,finished_at,duration_ms,first_missing_signal,rsync_exit_code,final_file_count,final_total_bytes FROM pid2_fires WHERE schedule_id=?1",[id],fire_json).optional().map_err(Pid2Error::from)?
    } else {
        None
    };
    let baseline = if band == "storage/backup/mirror/pull" {
        if super::table_exists(&db, "mirror_pull_baselines")? {
            db.query_row("SELECT file_count,total_bytes,written_at FROM mirror_pull_baselines WHERE schedule_id=?1",[id],|r|Ok(json!({"fileCount":r.get::<_,i64>(0)?,"totalBytes":r.get::<_,i64>(1)?,"updated_at":r.get::<_,i64>(2)?,"fire_id":null}))).optional().map_err(Pid2Error::from)?
        } else {
            None
        }
    } else if super::table_exists(&db, "pid2_sync_baselines")? {
        db.query_row("SELECT file_count,total_bytes,updated_at,fire_id FROM pid2_sync_baselines WHERE schedule_id=?1",[id],|r|Ok(json!({"fileCount":r.get::<_,i64>(0)?,"totalBytes":r.get::<_,i64>(1)?,"updated_at":r.get::<_,i64>(2)?,"fire_id":r.get::<_,String>(3)?}))).optional().map_err(Pid2Error::from)?
    } else {
        None
    };
    Ok(
        json!({"schedule":{"schedule_id":id,"enabled":enabled,"calendar":cal.as_ref().map(|_|json!({"frequency":frequency,"time":time,"weekday":weekday})),"frequency":cal.as_ref().map(|_|frequency),"time":cal.as_ref().map(|_|time),"weekday":weekday,"band":band,"action":action,"max_seconds":max_seconds,"registered_at":registered_at,"updated_at":updated_at,"last_fired_slot":last_fired_slot,"envelope":envelope,"raw_envelope":raw_envelope},"next_fire":next,"last_fire":fire,"baseline":baseline}),
    )
}
pub fn list() -> Result<Value, Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(json!({"schedules":[]}));
    };
    if !super::table_exists(&db, "pid2_schedules")? {
        return Ok(json!({"schedules":[]}));
    }
    let mut q = db
        .prepare("SELECT schedule_id FROM pid2_schedules ORDER BY schedule_id")
        .map_err(Pid2Error::from)?;
    let ids = q
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(Pid2Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Pid2Error::from)?;
    drop(q);
    drop(db);
    let rows = ids
        .iter()
        .map(|id| status_typed(id))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"schedules":rows}))
}

pub(crate) fn register_typed(raw: &[u8]) -> Result<Value, Pid2Error> {
    let mut envelope: Value =
        serde_json::from_slice(raw).map_err(|e| Pid2Error::hold(format!("pid2-schedule-json-invalid: {e}")))?;
    clear_pause(&mut envelope);
    if envelope.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(Pid2Error::hold("pid2-schedule-schema-desync"));
    }
    let seat = super::declared::schedule_seat(SCHEMA).map_err(Pid2Error::runtime)?;
    for key in seat
        .get("required")
        .and_then(Value::as_array)
        .ok_or_else(|| Pid2Error::hold("pid2-schedule-schema-kernel-missing"))?
    {
        let name = key.as_str().ok_or_else(|| Pid2Error::hold("pid2-schedule-schema-kernel-invalid"))?;
        if envelope
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(Pid2Error::hold(format!("pid2-schedule-kernel-unusable: {name}")));
        }
    }
    let spec = envelope.get("schedule").ok_or_else(|| Pid2Error::hold("pid2-schedule-unusable"))?;
    let id = spec
        .get("schedule_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Pid2Error::hold("pid2-schedule-id-unusable"))?
        .to_owned();
    let enabled = enabled_value(spec.get("enabled"));
    // Empty frequency/time are an internal marker, compatible with existing
    // NOT NULL databases and impossible for a valid calendar.
    let cal = match spec.get("calendar") {
        None | Some(Value::Null) => None,
        Some(value) => Some(calendar(value)?),
    };
    let job = spec.get("job").unwrap_or(&Value::Null);
    let band = job
        .get("band")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Pid2Error::hold("pid2-schedule-band-unusable"))?
        .to_owned();
    let action = job
        .get("action")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Pid2Error::hold("pid2-schedule-action-unusable"))?
        .to_owned();
    let max = match job.get("max_seconds") {
        None | Some(Value::Null) => 21600,
        Some(value) => value.as_u64().ok_or_else(|| Pid2Error::hold("pid2-schedule-deadline-unusable"))?,
    };
    if !(1..=86400).contains(&max) {
        return Err(Pid2Error::hold("pid2-schedule-deadline-unusable"));
    }
    let now = super::now();
    let slot = cal.as_ref().and_then(|cal| previous_slot(cal, now));
    let cal = cal.unwrap_or(Calendar {
        frequency: String::new(),
        time: String::new(),
        weekday: None,
    });
    let envelope = super::declared::project(envelope, seat);
    let encoded = envelope.to_string();
    let mut db = super::initialized_db()?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(Pid2Error::from)?;
    let previous: Option<Vec<u8>> = tx
        .query_row(
            "SELECT envelope FROM pid2_schedules WHERE schedule_id=?1",
            [&id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Pid2Error::from)?;
    let prior = previous
        .as_deref()
        .map(|raw| super::declared::stored(raw, seat).map_err(Pid2Error::storage))
        .transpose()?;
    let declared_changed = prior.as_ref().is_some_and(|prior| prior != &envelope);
    let changed=tx.execute("INSERT INTO pid2_schedules(schedule_id,enabled,envelope,frequency,time,weekday,band,action,max_seconds,registered_at,updated_at,last_fired_slot)
        VALUES(?1,COALESCE(?11,1),?2,?3,?4,?5,?6,?7,?8,?9,?9,?10)
        ON CONFLICT(schedule_id) DO UPDATE SET enabled=COALESCE(?11,pid2_schedules.enabled),envelope=excluded.envelope,frequency=excluded.frequency,time=excluded.time,weekday=excluded.weekday,band=excluded.band,action=excluded.action,max_seconds=excluded.max_seconds,updated_at=excluded.updated_at
        WHERE ?12 OR pid2_schedules.frequency IS NOT excluded.frequency OR pid2_schedules.time IS NOT excluded.time OR pid2_schedules.weekday IS NOT excluded.weekday OR pid2_schedules.band IS NOT excluded.band OR pid2_schedules.action IS NOT excluded.action OR pid2_schedules.max_seconds IS NOT excluded.max_seconds OR (?11 IS NOT NULL AND pid2_schedules.enabled IS NOT ?11)",params![id,encoded.as_bytes(),cal.frequency,cal.time,cal.weekday,band,action,max as i64,now,slot,enabled,declared_changed]).map_err(Pid2Error::from)?;
    // Re-registering unchanged declared content may only normalize the bytes.
    if changed == 0
        && previous
            .as_deref()
            .is_some_and(|raw| raw != encoded.as_bytes())
    {
        tx.execute(
            "UPDATE pid2_schedules SET envelope=?2 WHERE schedule_id=?1",
            params![id, encoded.as_bytes()],
        )
        .map_err(Pid2Error::from)?;
    }
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        super::events::notify_schedule()?;
        super::solver::deed("schedule-register", &id, "success", None);
    }
    Ok(json!({"ok":true,"readback":status_typed(&id)?}))
}

fn clear_pause(envelope: &mut Value) -> bool {
    envelope
        .get_mut("schedule")
        .and_then(Value::as_object_mut)
        .is_some_and(|schedule| schedule.remove("paused").is_some())
}
pub fn set_enabled(id: &str, enabled: bool, missing_noop: bool) -> Result<Value, Pid2Error> {
    let mut db = super::initialized_db()?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(Pid2Error::from)?;
    let row: Option<(bool, Vec<u8>)> = tx
        .query_row(
            "SELECT enabled,envelope FROM pid2_schedules WHERE schedule_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(Pid2Error::from)?;
    if row.is_none() && !missing_noop {
        return Err(Pid2Error::hold("pid2-schedule-not-found"));
    }
    let mut changed = 0;
    if let Some((old, raw)) = row {
        let mut envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        let paused = clear_pause(&mut envelope);
        if old != enabled || paused {
            let encoded = if paused {
                envelope.to_string().into_bytes()
            } else {
                raw
            };
            changed=tx.execute("UPDATE pid2_schedules SET enabled=?2,envelope=?3,updated_at=?4 WHERE schedule_id=?1",params![id,enabled,encoded,super::now()]).map_err(Pid2Error::from)?;
        }
    }
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        super::events::notify_schedule()?;
        super::solver::deed(
            if enabled {
                "schedule-enable"
            } else {
                "schedule-disable"
            },
            id,
            "success",
            None,
        );
    }
    Ok(json!({"ok":true,"changed":changed!=0,"readback":status_typed(id)?}))
}
fn pause_for_swap_typed(id: &str) -> Result<Value, Pid2Error> {
    let mut db = super::initialized_db()?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(Pid2Error::from)?;
    let raw: Option<Vec<u8>> = tx
        .query_row(
            "SELECT envelope FROM pid2_schedules WHERE schedule_id=?1 AND enabled=1",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Pid2Error::from)?;
    let mut changed = 0;
    if let Some(raw) = raw {
        let mut envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        let schedule = envelope
            .get_mut("schedule")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-unusable"))?;
        let now = super::now();
        schedule.insert("paused".into(), json!({"reason":"drive-swap","at":now}));
        changed=tx.execute("UPDATE pid2_schedules SET enabled=0,envelope=?2,updated_at=?3 WHERE schedule_id=?1",params![id,envelope.to_string().as_bytes(),now]).map_err(Pid2Error::from)?;
    }
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        super::events::notify_schedule()?;
        super::solver::deed("schedule-disable", id, "success", None);
    }
    Ok(json!({"ok":true,"changed":changed!=0,"readback":status_typed(id)?}))
}
pub fn update(id: &str, patch: &Value) -> Result<Value, Pid2Error> {
    let seat = super::declared::schedule_seat(SCHEMA).map_err(Pid2Error::runtime)?;
    let mut db = super::initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let row:Option<(Vec<u8>,String,String,Option<String>,bool)>=tx.query_row("SELECT envelope,frequency,time,weekday,enabled FROM pid2_schedules WHERE schedule_id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(Pid2Error::from)?;
    let (raw, frequency, time, weekday, old_enabled) = row.ok_or_else(|| Pid2Error::hold("pid2-schedule-not-found"))?;
    let mut input = json!({"frequency":frequency,"time":time,"weekday":weekday});
    let calendar_patch = patch
        .get("calendar")
        .filter(|v| v.is_object())
        .unwrap_or(patch);
    for key in ["frequency", "time", "weekday", "at", "day"] {
        if let Some(v) = calendar_patch.get(key) {
            input[key] = v.clone();
        }
    }
    if calendar_patch.get("time").is_none() {
        if let Some(v) = calendar_patch.get("at") {
            input["time"] = v.clone();
        }
    }
    if calendar_patch.get("weekday").is_none() {
        if let Some(v) = calendar_patch.get("day") {
            input["weekday"] = v.clone();
        }
    }
    let has_calendar_patch = ["frequency", "time", "weekday", "at", "day"]
        .iter()
        .any(|key| calendar_patch.get(*key).is_some());
    let cal = if frequency.is_empty() && !has_calendar_patch {
        Calendar {
            frequency: String::new(),
            time: String::new(),
            weekday: None,
        }
    } else {
        calendar(&input)?
    };
    let enabled = enabled_value(
        patch
            .get("enabled")
            .or_else(|| calendar_patch.get("enabled")),
    )
    .unwrap_or(old_enabled);
    let mut envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
    let paused = clear_pause(&mut envelope);
    if !cal.frequency.is_empty() {
        let schedule = envelope
            .get_mut("schedule")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-unusable"))?;
        let target = schedule.entry("calendar").or_insert_with(|| json!({}));
        if target.is_null() {
            *target = json!({});
        }
        let target = target
            .as_object_mut()
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-calendar-unusable"))?;
        target.insert("frequency".into(), json!(cal.frequency));
        target.insert("time".into(), json!(cal.time));
        target.insert("weekday".into(), json!(cal.weekday));
    }
    let encoded = super::declared::project(envelope, seat).to_string();
    let first_slot = if frequency.is_empty() && !cal.frequency.is_empty() {
        previous_slot(&cal, super::now())
    } else {
        None
    };
    let mut changed=tx.execute("UPDATE pid2_schedules SET envelope=?2,frequency=?3,time=?4,weekday=?5,enabled=?6,updated_at=?7,last_fired_slot=CASE WHEN frequency='' AND ?3<>'' THEN ?8 ELSE last_fired_slot END WHERE schedule_id=?1 AND (frequency IS NOT ?3 OR time IS NOT ?4 OR weekday IS NOT ?5 OR enabled IS NOT ?6)",params![id,encoded.as_bytes(),cal.frequency,cal.time,cal.weekday,enabled,super::now(),first_slot]).map_err(Pid2Error::from)?;
    if changed == 0 {
        // A no-op calendar patch leaves the declared values as they were.
        let mut stored = super::declared::stored(&raw, seat).map_err(Pid2Error::storage)?;
        clear_pause(&mut stored);
        let stored = stored.to_string();
        if paused {
            changed = tx
                .execute(
                    "UPDATE pid2_schedules SET envelope=?2,updated_at=?3 WHERE schedule_id=?1",
                    params![id, stored.as_bytes(), super::now()],
                )
                .map_err(Pid2Error::from)?;
        } else if raw != stored.as_bytes() {
            tx.execute(
                "UPDATE pid2_schedules SET envelope=?2 WHERE schedule_id=?1",
                params![id, stored.as_bytes()],
            )
            .map_err(Pid2Error::from)?;
        }
    }
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        super::events::notify_schedule()?;
        super::solver::deed("schedule-update", id, "success", None);
    }
    Ok(json!({"ok":true,"readback":status_typed(id)?}))
}

enum Readiness {
    Ready,
    Waiting,
    Refused(String),
}

fn waits_for_needs(env: &Value) -> bool {
    env.pointer("/schedule/on_unmet_need")
        .and_then(Value::as_str)
        == Some("wait")
}

fn needs(env: &Value) -> impl Iterator<Item = Option<(&str, &str)>> {
    env.pointer("/schedule/needs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|need| {
            let routine = need.get("routine_id")?.as_str().filter(|v| !v.is_empty())?;
            let line = need.get("line")?.as_str().filter(|v| !v.is_empty())?;
            Some((routine, line))
        })
}

fn readiness(tx: &rusqlite::Transaction<'_>, env: &Value) -> Result<Readiness, Pid2Error> {
    let wait = waits_for_needs(env);
    let mut waiting = false;
    for need in needs(env) {
        let Some((routine, line)) = need else {
            return Ok(Readiness::Refused("pid2-schedule-need-unusable".into()));
        };
        let held: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",
                [routine],
                |r| r.get(0),
            )
            .map_err(Pid2Error::from)?;
        if held && !wait {
            return Ok(Readiness::Refused("pid2-routine-held".into()));
        }
        let done:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Done')",params![routine,line],|r|r.get(0)).map_err(Pid2Error::from)?;
        if wait {
            // A declared line need not have a runtime row yet. An absent
            // declaration, unlike an unwalked line, cannot ever wake a fire.
            let declared: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pid2_registrations AS r,
                  json_each(CAST(r.envelope AS TEXT), '$.routine.stages') AS stage
                  WHERE r.routine_id=?1 AND
                  json_extract(CAST(r.envelope AS TEXT), stage.fullkey || '.line')=?2)",
                    params![routine, line],
                    |r| r.get(0),
                )
                .map_err(Pid2Error::from)?;
            if declared {
                waiting |= held || !done;
                continue;
            }
        } else if done {
            continue;
        }
        return Ok(Readiness::Refused(if held {
            "pid2-routine-held".into()
        } else {
            format!("pid2-schedule-needs-unmet: {routine}/{line}")
        }));
    }
    Ok(if waiting {
        Readiness::Waiting
    } else {
        Readiness::Ready
    })
}

const WAITING_ROWS: &str = "SELECT f.schedule_id,f.fire_id,s.envelope FROM pid2_fires f
    JOIN pid2_schedules s USING(schedule_id) WHERE f.state='Waiting'
    ORDER BY f.queued_at,f.queue_order,f.rowid";

fn waiting_rows(db: &rusqlite::Connection) -> Result<Vec<(String, String, Vec<u8>)>, Pid2Error> {
    let mut query = db.prepare(WAITING_ROWS).map_err(Pid2Error::from)?;
    let rows = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(Pid2Error::from)?
        .collect::<Result<_, _>>()
        .map_err(Pid2Error::from)?;
    Ok(rows)
}

pub(super) fn waiting_lines() -> Result<Vec<super::events::DirtyKey>, Pid2Error> {
    use super::events::DirtyKey;
    let Some(db) = super::read_db()? else {
        return Ok(Vec::new());
    };
    let mut lines = std::collections::HashSet::new();
    for (_, _, raw) in waiting_rows(&db)? {
        let env: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        lines.extend(
            needs(&env)
                .flatten()
                .map(|(routine, line)| DirtyKey::Line(routine.into(), line.into())),
        );
    }
    Ok(lines.into_iter().collect())
}

// Called before a Done write under the same DB guard. A Done-to-Done value
// change is not an edge, and an unrelated line never wakes the schedule loop.
pub(super) fn awaits_done(
    db: &rusqlite::Connection,
    routine: &str,
    line: &str,
) -> Result<bool, Pid2Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pid2_fires f JOIN pid2_schedules s USING(schedule_id),
          json_each(CAST(s.envelope AS TEXT), '$.schedule.needs') AS need
          WHERE f.state='Waiting' AND
          json_extract(CAST(s.envelope AS TEXT), need.fullkey || '.routine_id')=?1 AND
          json_extract(CAST(s.envelope AS TEXT), need.fullkey || '.line')=?2)
          AND NOT EXISTS(SELECT 1 FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Done')",
        params![routine, line], |r| r.get(0),
    ).map_err(Pid2Error::from)
}

// Read the existing rows, not the world. A promotion joins the tail of the
// Queued FIFO. Refusals can occur if a registration changed while waiting.
pub(super) fn recheck_waiting() -> Result<bool, Pid2Error> {
    let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let mut still_waiting = false;
    let mut disarmed = false;
    let mut transitions = Vec::new();
    for (id, fire, raw) in waiting_rows(&tx)? {
        let env: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        let signal = match readiness(&tx, &env)? {
            Readiness::Waiting => {
                still_waiting = true;
                continue;
            }
            Readiness::Ready => None,
            Readiness::Refused(signal) => Some(signal),
        };
        let now = super::now();
        let row = if let Some(signal) = &signal {
            let changed = tx
                .execute(
                    "UPDATE pid2_fires SET state='Refused',finished_at=?3,first_missing_signal=?4
                        WHERE schedule_id=?1 AND fire_id=?2 AND state='Waiting'",
                    params![id, fire, now, signal],
                )
                .map_err(Pid2Error::from)?;
            advance_slot(&tx, &id, &fire)?;
            disarmed |= disarm_after_terminal(&tx, &id, changed)?;
            fire_row(&tx, &id, &fire)?
        } else {
            tx.execute(
                "UPDATE pid2_fires SET state='Queued',queued_at=?3,
                        queue_order=(SELECT COALESCE(MAX(queue_order),0)+1 FROM pid2_fires)
                        WHERE schedule_id=?1 AND fire_id=?2 AND state='Waiting'",
                params![id, fire, now],
            )
            .map_err(Pid2Error::from)?;
            None
        };
        transitions.push((id, fire, signal, row));
    }
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    notify_stillness_disabled(disarmed);
    for (id, fire, signal, row) in transitions {
        if let Some(row) = row {
            signal_fire(&fire, &row);
        }
        fire_deed(
            &id,
            &fire,
            if signal.is_some() {
                "Refused"
            } else {
                "Queued"
            },
            0,
            signal.as_deref(),
        );
    }
    Ok(still_waiting)
}
fn advance_slot(tx: &rusqlite::Transaction<'_>, id: &str, fire: &str) -> Result<(), Pid2Error> {
    tx.execute("UPDATE pid2_schedules SET last_fired_slot=CASE WHEN last_fired_slot IS NULL OR last_fired_slot<(SELECT slot FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2) THEN (SELECT slot FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2) ELSE last_fired_slot END,retry_slot=CASE WHEN retry_slot=(SELECT slot FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2) THEN NULL ELSE retry_slot END,retry_queued_at=CASE WHEN retry_slot=(SELECT slot FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2) THEN NULL ELSE retry_queued_at END,retry_order=CASE WHEN retry_slot=(SELECT slot FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2) THEN NULL ELSE retry_order END WHERE schedule_id=?1 AND EXISTS(SELECT 1 FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2 AND slot IS NOT NULL AND (last_fired_slot IS NULL OR slot>last_fired_slot OR slot=retry_slot))",params![id,fire]).map_err(Pid2Error::from)?;
    Ok(())
}
pub(crate) fn queue_typed(id: &str, trigger: &str, slot: Option<i64>) -> Result<Value, Pid2Error> {
    let mut result = queue_with_id(
        id,
        trigger,
        slot,
        &uuid::Uuid::new_v4().simple().to_string(),
        false,
    )?;
    if let Some(object) = result.as_object_mut() {
        object.remove("max_seconds");
    }
    Ok(result)
}
fn queue_with_id(
    id: &str,
    trigger: &str,
    slot: Option<i64>,
    fire_id: &str,
    waiter: bool,
) -> Result<Value, Pid2Error> {
    let mut db = super::initialized_db()?;
    let tx = db.transaction().map_err(Pid2Error::from)?;
    let (raw, enabled, max): (Vec<u8>, bool, u64) = tx
        .query_row(
            "SELECT envelope,enabled,max_seconds FROM pid2_schedules WHERE schedule_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(Pid2Error::from)?
        .ok_or_else(|| Pid2Error::hold("pid2-schedule-not-found"))?;
    if matches!(trigger, "round" | "road") && !enabled {
        drop(tx);
        drop(db);
        fire_deed(
            id,
            &uuid::Uuid::new_v4().simple().to_string(),
            "Refused",
            0,
            Some("pid2-schedule-disabled"),
        );
        return Err(Pid2Error::hold("pid2-schedule-disabled"));
    }
    let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM pid2_fires WHERE schedule_id=?1 AND state IN ('Waiting','Queued','Running'))",[id],|r|r.get(0)).map_err(Pid2Error::from)?;
    if active {
        drop(tx);
        drop(db);
        fire_deed(
            id,
            &uuid::Uuid::new_v4().simple().to_string(),
            "Refused",
            0,
            Some("pid2-schedule-fire-running"),
        );
        return Err(Pid2Error::hold("pid2-schedule-fire-running"));
    }
    let env: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
    let (state, signal) = match readiness(&tx, &env)? {
        Readiness::Ready => ("Queued", None),
        Readiness::Waiting => ("Waiting", None),
        Readiness::Refused(signal) => ("Refused", Some(signal)),
    };
    let now = super::now();
    let order: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(queue_order),0)+1 FROM pid2_fires",
            [],
            |r| r.get(0),
        )
        .map_err(Pid2Error::from)?;
    let changed=tx.execute("INSERT INTO pid2_fires(schedule_id,fire_id,trigger,state,queued_at,finished_at,first_missing_signal,slot,queue_order,reheld) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0) ON CONFLICT(schedule_id) DO UPDATE SET fire_id=excluded.fire_id,trigger=excluded.trigger,state=excluded.state,queued_at=excluded.queued_at,started_at=NULL,finished_at=excluded.finished_at,duration_ms=NULL,first_missing_signal=excluded.first_missing_signal,rsync_exit_code=NULL,final_file_count=NULL,final_total_bytes=NULL,slot=excluded.slot,queue_order=excluded.queue_order,reheld=0",params![id,fire_id,trigger,state,now,if signal.is_some(){Some(now)}else{None},signal,slot,order]).map_err(Pid2Error::from)?;
    let disarmed = if signal.is_some() {
        advance_slot(&tx, id, &fire_id)?;
        disarm_after_terminal(&tx, id, changed)?
    } else {
        false
    };
    tx.commit().map_err(Pid2Error::from)?;
    drop(db);
    notify_stillness_disabled(disarmed);
    if let Some(signal) = signal {
        fire_deed(id, &fire_id, "Refused", 0, Some(&signal));
        return Err(Pid2Error::hold(signal));
    }
    if state == "Waiting" {
        fire_deed(id, fire_id, "Waiting", 0, None);
    }
    if let Err(signal) = super::events::notify_schedule() {
        if state != "Waiting" && !waiter && trigger != "road" {
            return Err(signal);
        }
        // A waiting fire, road caller or waiter needs the committed fire ID
        // even if the nudge fails. The next loop wake still sees that row.
        eprintln!("pid2-schedule-wake-after-queue: {signal}");
    }
    Ok(json!({"ok":true,"fire_id":fire_id,"state":state,"max_seconds":max}))
}

/// Return the next clock delay and queue any missed slots. No periodic polling.
pub fn clock(catchup: bool) -> Result<Duration, Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(Duration::from_secs(86400 * 365));
    };
    if !super::table_exists(&db, "pid2_schedules")? {
        return Ok(Duration::from_secs(86400 * 365));
    }
    let mut q=db.prepare("SELECT schedule_id,frequency,time,weekday,last_fired_slot,retry_slot,interrupted_slot FROM pid2_schedules WHERE enabled=1 ORDER BY retry_queued_at IS NULL,retry_queued_at,retry_order,schedule_id").map_err(Pid2Error::from)?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })
        .map_err(Pid2Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Pid2Error::from)?;
    drop(q);
    drop(db);
    let now = super::now();
    let mut earliest = None;
    for (id, frequency, time, weekday, last, retry, interrupted) in rows {
        if frequency.is_empty() {
            continue;
        }
        let cal = cal_from_row(frequency, time, weekday);
        let current = || {
            previous_slot(&cal, now).filter(|slot| {
                last.is_some_and(|last| *slot > last)
                    && interrupted.is_none_or(|blocked| *slot > blocked)
            })
        };
        if let Some(slot) = retry
            .filter(|slot| interrupted.is_none_or(|blocked| *slot > blocked))
            .or_else(current)
        {
            let already_held = {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.query_row("SELECT EXISTS(SELECT 1 FROM pid2_fires WHERE schedule_id=?1 AND (state IN ('Waiting','Queued','Running') OR (state='Interrupted' AND slot=?2)))",params![id,slot],|r|r.get::<_,bool>(0)).map_err(Pid2Error::from)?
            };
            if !already_held {
                let _ = queue_typed(
                    &id,
                    if catchup || retry == Some(slot) {
                        "catch-up"
                    } else {
                        "calendar"
                    },
                    Some(slot),
                );
            }
        }
        if let Some(next) = next_slot(&cal, now) {
            earliest = Some(earliest.map_or(next, |old: i64| old.min(next)));
        }
    }
    Ok(Duration::from_secs(
        earliest
            .map(|v| (v - now).max(0) as u64)
            .unwrap_or(86400 * 365),
    ))
}

pub fn queued() -> Result<Vec<String>, Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(vec![]);
    };
    if !super::table_exists(&db, "pid2_fires")? {
        return Ok(vec![]);
    }
    let mut q=db.prepare("SELECT schedule_id FROM pid2_fires WHERE state='Queued' ORDER BY queued_at, queue_order, rowid").map_err(Pid2Error::from)?;
    let rows = q
        .query_map([], |r| r.get(0))
        .map_err(Pid2Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(Pid2Error::from)?;
    Ok(rows)
}

fn mark_running_reheld_typed(id: &str) -> Result<bool, Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    db.execute(
        "UPDATE pid2_fires SET reheld=1 WHERE schedule_id=?1 AND state='Running'",
        [id],
    )
    .map(|changed| changed != 0)
    .map_err(Pid2Error::from)
}

fn return_to_waiting(tx: &rusqlite::Transaction<'_>, id: &str, fire: &str) -> Result<bool, Pid2Error> {
    tx.execute(
        "UPDATE pid2_fires SET state='Waiting',started_at=NULL,reheld=0
                WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",
        params![id, fire],
    )
    .map(|changed| changed != 0)
    .map_err(Pid2Error::from)
}

enum UpdateStep<'a> {
    BeforePress(&'a Value),
    Completed,
    Failed(String),
}

// None authorizes the press; Some has settled this claim (or found it gone).
// Both checks serialize with the door's mark on the same Running row.
fn settle_update_step(
    id: &str,
    fire: &str,
    started: Instant,
    step: UpdateStep<'_>,
) -> Result<Option<bool>, Pid2Error> {
    let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(Pid2Error::from)?;
    let reheld: Option<i64> = tx.query_row(
        "SELECT COALESCE(reheld,0) FROM pid2_fires WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",
        params![id, fire], |r| r.get(0),
    ).optional().map_err(Pid2Error::from)?;
    let Some(reheld) = reheld else {
        return Ok(Some(false));
    };
    let (state, signal) = match step {
        UpdateStep::BeforePress(env) => match readiness(&tx, env)? {
            Readiness::Refused(signal) => ("Refused", Some(signal)),
            Readiness::Ready if reheld == 0 => {
                tx.commit().map_err(Pid2Error::from)?;
                return Ok(None);
            }
            Readiness::Ready | Readiness::Waiting => ("Waiting", None),
        },
        UpdateStep::Completed if reheld != 0 => ("Waiting", None),
        UpdateStep::Completed => ("Done", None),
        UpdateStep::Failed(signal) => ("Failed", Some(signal)),
    };
    let elapsed = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
    let (changed, disarmed) = if state == "Waiting" {
        let changed = return_to_waiting(&tx, id, fire)?;
        tx.commit().map_err(Pid2Error::from)?;
        (changed, false)
    } else {
        let changed = tx.execute(
            "UPDATE pid2_fires SET state=?3,finished_at=?4,duration_ms=?5,first_missing_signal=?6
             WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",
            params![id, fire, state, super::now(), elapsed, signal],
        ).map_err(Pid2Error::from)?;
        if changed != 0 {
            advance_slot(&tx, id, fire)?;
        }
        (changed != 0, commit_terminal(tx, id, fire, changed)?)
    };
    drop(db);
    notify_stillness_disabled(disarmed);
    if changed {
        fire_deed(id, fire, state, elapsed, signal.as_deref());
    }
    // execute's caller releases its worker permit before notifying the schedule.
    Ok(Some(changed))
}

fn execute_update_now(
    id: &str,
    fire: &str,
    env: &Value,
    started: Instant,
    deadline: Instant,
) -> Result<bool, Pid2Error> {
    use crate::gate::harmonia::{self, UpdateWait, UPDATE_WAIT_TIMED_OUT};

    let transition = loop {
        match harmonia::wait_for_live_update(deadline) {
            Ok(UpdateWait::Idle | UpdateWait::Exited) => {}
            Ok(UpdateWait::TimedOut) => break UpdateStep::Failed(UPDATE_WAIT_TIMED_OUT.into()),
            Err(signal) => break UpdateStep::Failed(signal.into()),
        }
        // This transaction is taken after the wait and never spans a launch or
        // a pidfd wait; the door can mark the Running row throughout both.
        if let Some(changed) = settle_update_step(id, fire, started, UpdateStep::BeforePress(env))?
        {
            return Ok(changed);
        }
        let (receipt, pid) = match harmonia::start_update_now_for_fire(deadline) {
            Ok(launch) => launch,
            Err(signal) => break UpdateStep::Failed(signal.into()),
        };
        if receipt["ok"].as_bool() == Some(true) {
            break match pid {
                Some(pid) => match harmonia::wait_for_update_pid(pid, deadline) {
                    Ok(true) => UpdateStep::Completed,
                    Ok(false) => UpdateStep::Failed(UPDATE_WAIT_TIMED_OUT.into()),
                    Err(signal) => UpdateStep::Failed(signal.into()),
                },
                None if Instant::now() >= deadline => {
                    UpdateStep::Failed(UPDATE_WAIT_TIMED_OUT.into())
                }
                // A short-lived update may be gone before launch confirmation.
                None => UpdateStep::Completed,
            };
        }
        let signal = receipt["firstMissingSignal"]
            .as_str()
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-update-now-signal-missing"))?;
        if signal != "harmonia-update-busy" {
            break UpdateStep::Failed(signal.to_owned());
        }
        // Lost the press race to a live engine. Observe it again and wait on
        // its process before considering another press, under the same budget.
    };
    Ok(settle_update_step(id, fire, started, transition)?.unwrap_or(false))
}

pub fn execute(id: &str) -> Result<bool, Pid2Error> {
    // Claim the specific queued fire before the NAS lease or any crossing.
    // Duplicate wakeups may dispatch this worker more than once.
    let (fire, envelope, band, action, max) = {
        let mut db = super::initialized_db()?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(Pid2Error::from)?;
        let row:Option<(String,Vec<u8>,String,String,i64)>=tx.query_row("SELECT f.fire_id,s.envelope,s.band,s.action,s.max_seconds FROM pid2_fires f JOIN pid2_schedules s ON s.schedule_id=f.schedule_id WHERE f.schedule_id=?1 AND f.state='Queued'",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(Pid2Error::from)?;
        let Some((fire, raw, band, action, max)) = row else {
            return Ok(false);
        };
        let changed=tx.execute("UPDATE pid2_fires SET state='Running',started_at=?2,reheld=0 WHERE schedule_id=?1 AND fire_id=?3 AND state='Queued' AND NOT EXISTS(SELECT 1 FROM pid2_fires WHERE state='Running') AND schedule_id=(SELECT schedule_id FROM pid2_fires WHERE state='Queued' ORDER BY queued_at,queue_order,rowid LIMIT 1)",params![id,super::now(),fire]).map_err(Pid2Error::from)?;
        if changed != 1 {
            return Ok(false);
        }
        // An opt-in fire whose need lapsed cannot lose to the NAS lease or
        // expose a Running row before its needs are checked at the claim.
        let envelope = serde_json::from_slice::<Value>(&raw);
        if let Ok(env) = &envelope {
            if waits_for_needs(env) && matches!(readiness(&tx, env)?, Readiness::Waiting) {
                let changed = return_to_waiting(&tx, id, &fire)?;
                tx.commit().map_err(Pid2Error::from)?;
                drop(db);
                if changed {
                    fire_deed(id, &fire, "Waiting", 0, None);
                }
                return Ok(changed);
            }
        }
        tx.commit().map_err(Pid2Error::from)?;
        (fire, envelope, band, action, max)
    };
    let result = (|| -> Result<bool, Pid2Error> {
        // A NAS fire and a NAS role swap must never cross the staff concurrently.
        // The shared nonblocking lease is held until the crossing has ended.
        // Existing registrations keep their parent band and raw envelope.  Resolve
        // that legacy name only at the fire boundary, without rewriting the row.
        let nas_sync = matches!(
            band.as_str(),
            "storage/backup/nas-sync" | "storage/backup/nas-sync/sync"
        );
        let conduct = nas_sync && id == "nas-sync";
        let forgejo = matches!(
            band.as_str(),
            "storage/backup/forgejo/backup-b2" | "storage/backup/forgejo/backup-b2/run"
        );
        let _nas_lease = if nas_sync {
            match super::swap_lease_typed() {
                Ok(lease) => Some(lease),
                Err(signal) if matches!(&signal, Pid2Error::QuietHold(reason) if reason == "pid2-swap-busy") => {
                    let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                        .lock()
                        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                    let tx = db.transaction().map_err(Pid2Error::from)?;
                    let changed=tx.execute("UPDATE pid2_fires SET state='Refused',finished_at=?3,first_missing_signal='pid2-routine-held' WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",params![id,fire,super::now()]).map_err(Pid2Error::from)?;
                    if changed != 0 {
                        advance_slot(&tx, id, &fire)?;
                    }
                    let disarmed = commit_terminal(tx, id, &fire, changed)?;
                    drop(db);
                    notify_stillness_disabled(disarmed);
                    if changed != 0 {
                        fire_deed(id, &fire, "Refused", 0, Some("pid2-routine-held"));
                    }
                    return Ok(changed != 0);
                }
                Err(signal) => return Err(signal),
            }
        } else {
            None
        };
        let started = Instant::now();
        let envelope = envelope.map_err(|e| Pid2Error::storage(e.to_string()))?;
        if band == UPDATE_NOW_BAND {
            return execute_update_now(
                id,
                &fire,
                &envelope,
                started,
                started + Duration::from_secs(max as u64),
            );
        }
        let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        match readiness(&tx, &envelope)? {
            Readiness::Ready => {}
            Readiness::Waiting => {
                let changed = return_to_waiting(&tx, id, &fire)?;
                tx.commit().map_err(Pid2Error::from)?;
                drop(db);
                if changed {
                    fire_deed(id, &fire, "Waiting", 0, None);
                }
                return Ok(changed);
            }
            Readiness::Refused(signal) => {
                let changed=tx.execute("UPDATE pid2_fires SET state='Refused',finished_at=?3,first_missing_signal=?4 WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",params![id,fire,super::now(),signal.as_str()]).map_err(Pid2Error::from)?;
                if changed != 0 {
                    advance_slot(&tx, id, &fire)?;
                }
                let disarmed = commit_terminal(tx, id, &fire, changed)?;
                drop(db);
                notify_stillness_disabled(disarmed);
                if changed != 0 {
                    fire_deed(id, &fire, "Refused", 0, Some(&signal));
                }
                return Ok(changed != 0);
            }
        }
        let baseline_query = if band == "storage/backup/mirror/pull" {
            "SELECT file_count,total_bytes FROM mirror_pull_baselines WHERE schedule_id=?1"
        } else {
            "SELECT file_count,total_bytes FROM pid2_sync_baselines WHERE schedule_id=?1"
        };
        let baseline: Option<(i64, i64)> = tx
            .query_row(baseline_query, [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(Pid2Error::from)?;
        tx.commit().map_err(Pid2Error::from)?;
        drop(db);
        let baseline = baseline.map(|(f, b)| json!({"fileCount":f,"totalBytes":b}));

        // Match the run stop's bucket grammar before crossing, without changing the row.
        let bucket = envelope
            .pointer("/schedule/job/payload/bucket")
            .and_then(Value::as_str)
            .filter(|value| {
                (6..=63).contains(&value.len())
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !value
                        .get(..3)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("b2-"))
            });
        let mut input = if forgejo {
            json!({"bucket":bucket})
        } else if nas_sync {
            json!({"baseline":baseline,"accept-shrink":false})
        } else {
            json!({"action":action,"baseline":baseline,"acceptShrink":false,"dryRun":false})
        };
        if !forgejo {
            if let Some(payload) = envelope
                .pointer("/schedule/job/payload")
                .and_then(Value::as_object)
            {
                let target = input
                    .as_object_mut()
                    .ok_or_else(|| Pid2Error::hold("pid2-schedule-input-unusable"))?;
                for (key, value) in payload {
                    if !matches!(
                        key.as_str(),
                        "action" | "baseline" | "acceptShrink" | "dryRun"
                    ) && !(nas_sync && key == "accept-shrink")
                    {
                        target.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        let budget = Duration::from_secs(max as u64);
        if conduct {
            // Leave headroom in the existing --wait cushion; collection is a
            // best-effort pre-stage, not part of the legacy stages' budget.
            let pre_stage_deadline =
                std::time::Instant::now() + budget.min(conductor::COLLECT_LIMIT);
            conductor::collect(pre_stage_deadline);
        }
        let deadline = std::time::Instant::now() + budget;
        let export_signal = if conduct {
            conductor::export(deadline)
        } else {
            None
        };
        let crossing_band = if nas_sync {
            "storage/backup/nas-sync/sync"
        } else if forgejo {
            "storage/backup/forgejo/backup-b2/run"
        } else {
            &band
        };
        let skip_local = if conduct {
            let mounts = std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|e| Pid2Error::runtime(format!("pid2-mountinfo-unavailable: {e}")))?;
            !mounts
                .lines()
                .filter_map(|line| line.split_whitespace().nth(4))
                .any(|mount| mount == "/mnt/nas_backup")
        } else {
            false
        };
        let (mut state, mut signal, exit, counts) = if forgejo && bucket.is_none() {
            (
                "Refused",
                Some("pid2-schedule-forgejo-bucket-invalid".to_owned()),
                None,
                None,
            )
        } else if skip_local {
            if conductor::has_backup_drive_pairs().map_err(Pid2Error::runtime)? {
                ("Done", None, None, None)
            } else {
                (
                    "Refused",
                    Some("backup-target-absent".to_owned()),
                    None,
                    None,
                )
            }
        } else {
            match crate::gate::snake::schedule_crossing(
                crossing_band,
                &input,
                if conduct {
                    deadline.saturating_duration_since(std::time::Instant::now())
                } else {
                    budget
                },
            ) {
                Err(signal) => ("Failed", Some(signal.into()), None, None),
                Ok(result) => {
                    let r = result.get("receiptPayload").unwrap_or(&Value::Null);
                    let seat_ok = !nas_sync
                        || (crate::protocol::schema::bound(r, crossing_band)
                            && r.get("action").and_then(Value::as_str) == Some("sync"));
                    let pull = band == "storage/backup/mirror/pull";
                    let outcome_ok = !(nas_sync || pull)
                        || r.get("outcome").and_then(Value::as_str) == Some("ok");
                    let converged_ok = if pull {
                        r.get("converged").and_then(Value::as_bool) == Some(true)
                    } else {
                        r.get("converged").and_then(Value::as_bool) != Some(false)
                    };
                    let ok = seat_ok
                        && outcome_ok
                        && result.get("ok").and_then(Value::as_bool) == Some(true)
                        && r.get("ok").and_then(Value::as_bool) == Some(true)
                        && converged_ok;
                    let state = if ok {
                        "Done"
                    } else if !pull && r.get("outcome").and_then(Value::as_str) == Some("refused") {
                        "Refused"
                    } else {
                        "Failed"
                    };
                    let signal = if ok {
                        None
                    } else if !seat_ok {
                        Some("pid2-schedule-receipt-schema-desync".to_owned())
                    } else {
                        Some(
                            r.get("firstMissingSignal")
                                .or_else(|| result.get("firstMissingSignal"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty() && *s != "none")
                                .unwrap_or("pid2-schedule-crossing-failed")
                                .to_owned(),
                        )
                    };
                    let baseline_ok = band != "storage/backup/mirror/pull"
                        || (r.get("outcome").and_then(Value::as_str) == Some("ok")
                            && r.get("converged").and_then(Value::as_bool) == Some(true));
                    let counts = match (
                        r.get("finalFileCount").and_then(Value::as_i64),
                        r.get("finalTotalBytes").and_then(Value::as_i64),
                    ) {
                        (Some(f), Some(b)) if ok && baseline_ok && f >= 0 && b >= 0 => Some((f, b)),
                        _ => None,
                    };
                    (
                        state,
                        signal,
                        r.get("rsyncExitCode").and_then(Value::as_i64),
                        counts,
                    )
                }
            }
        };
        if conduct {
            let boxes = conductor::boxes(deadline);
            let first = match boxes {
                Ok(Some(ref mac)) => Some(format!("backup-box-missed:{mac}")),
                _ => None,
            }
            .or(export_signal)
            .or_else(|| {
                if state != "Done" {
                    signal.clone()
                } else {
                    None
                }
            })
            .or_else(|| match boxes {
                Err(ref s) => Some(s.clone()),
                _ => None,
            });
            if let Some(first) = first {
                state = if state == "Refused" && first == "backup-target-absent" {
                    "Refused"
                } else {
                    "Failed"
                };
                signal = Some(first);
            } else {
                state = "Done";
                signal = None;
            }
        }
        let elapsed = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        let changed=tx.execute("UPDATE pid2_fires SET state=?3,finished_at=?4,duration_ms=?5,first_missing_signal=?6,rsync_exit_code=?7,final_file_count=?8,final_total_bytes=?9 WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",params![id,fire,state,super::now(),elapsed,signal,exit,counts.map(|v|v.0),counts.map(|v|v.1)]).map_err(Pid2Error::from)?;
        if changed != 0 {
            advance_slot(&tx, id, &fire)?;
        }
        if changed != 0 {
            if let Some((f, b)) = counts {
                if band == "storage/backup/mirror/pull" {
                    tx.execute("INSERT INTO mirror_pull_baselines(schedule_id,file_count,total_bytes,written_at) VALUES(?1,?2,?3,?4) ON CONFLICT(schedule_id) DO UPDATE SET file_count=excluded.file_count,total_bytes=excluded.total_bytes,written_at=excluded.written_at",params![id,f,b,super::now()]).map_err(Pid2Error::from)?;
                } else {
                    tx.execute("INSERT INTO pid2_sync_baselines(schedule_id,file_count,total_bytes,updated_at,fire_id) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(schedule_id) DO UPDATE SET file_count=excluded.file_count,total_bytes=excluded.total_bytes,updated_at=excluded.updated_at,fire_id=excluded.fire_id",params![id,f,b,super::now(),fire]).map_err(Pid2Error::from)?;
                }
            }
        }
        let disarmed = commit_terminal(tx, id, &fire, changed)?;
        drop(db);
        notify_stillness_disabled(disarmed);
        if changed != 0 {
            fire_deed(id, &fire, state, elapsed, signal.as_deref());
        }
        Ok(changed != 0)
    })();
    if let Err(signal) = &result {
        // The cached connection or its mutex may itself be the failure.  Use
        // a fresh write connection and touch only the claimed running fire.
        let recovery = (|| -> Result<(usize, bool), Pid2Error> {
            let mut db = rusqlite::Connection::open_with_flags(
                crate::stats::db_path(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            )
            .map_err(Pid2Error::from)?;
            db.busy_timeout(Duration::from_secs(5))
                .map_err(Pid2Error::from)?;
            let tx = db.transaction().map_err(Pid2Error::from)?;
            let changed=tx.execute("UPDATE pid2_fires SET state='Failed',finished_at=?3,first_missing_signal=?4 WHERE schedule_id=?1 AND fire_id=?2 AND state='Running'",params![id,fire,super::now(),signal.as_str()]).map_err(Pid2Error::from)?;
            if changed != 0 {
                advance_slot(&tx, id, &fire)?;
            }
            let disarmed = commit_terminal(tx, id, &fire, changed)?;
            Ok((changed, disarmed))
        })();
        match recovery {
            Ok((changed, disarmed)) if changed != 0 => {
                notify_stillness_disabled(disarmed);
                fire_deed(id, &fire, "Failed", 0, Some(signal.as_str()));
                return Ok(true);
            }
            Ok(_) => {}
            Err(error) => eprintln!("pid2-fire-failure-record-unavailable: {error}"),
        }
    }
    result
}

#[derive(Clone, Copy)]
enum CliCommand {
    List,
    Register,
    Status,
    Enable,
    Disable,
    Update,
    Run,
}

#[derive(Clone, Copy)]
enum CliShape {
    NoArguments,
    ScheduleId,
    ScheduleIdAndStdin,
    ScheduleIdAndRunOptions,
}

struct CliCommandSpec {
    command: CliCommand,
    name: &'static str,
    usage: &'static str,
    description: &'static str,
    shape: CliShape,
}

const CLI_COMMANDS: &[CliCommandSpec] = &[
    CliCommandSpec {
        command: CliCommand::List,
        name: "list",
        usage: "caduceus schedule list",
        description: "List registered schedules.",
        shape: CliShape::NoArguments,
    },
    CliCommandSpec {
        command: CliCommand::Register,
        name: "register",
        usage: "caduceus schedule register",
        description: "Register a schedule from a JSON envelope on stdin.",
        shape: CliShape::NoArguments,
    },
    CliCommandSpec {
        command: CliCommand::Status,
        name: "status",
        usage: "caduceus schedule status <schedule-id>",
        description: "Read one schedule and its fire status.",
        shape: CliShape::ScheduleId,
    },
    CliCommandSpec {
        command: CliCommand::Enable,
        name: "enable",
        usage: "caduceus schedule enable <schedule-id>",
        description: "Enable one schedule.",
        shape: CliShape::ScheduleId,
    },
    CliCommandSpec {
        command: CliCommand::Disable,
        name: "disable",
        usage: "caduceus schedule disable <schedule-id>",
        description: "Disable one schedule.",
        shape: CliShape::ScheduleId,
    },
    CliCommandSpec {
        command: CliCommand::Update,
        name: "update",
        usage: "caduceus schedule update <schedule-id>",
        description: "Update a schedule from a JSON value on stdin.",
        shape: CliShape::ScheduleIdAndStdin,
    },
    CliCommandSpec {
        command: CliCommand::Run,
        name: "run",
        usage: "caduceus schedule run <schedule-id> [--round] [--wait] [--deadline-seconds <positive-seconds>]",
        description: "Queue a fire; run options may be combined in any order without duplicates.",
        shape: CliShape::ScheduleIdAndRunOptions,
    },
];

#[derive(Clone, Copy)]
enum RunOption {
    Round,
    Wait,
    DeadlineSeconds,
}

struct RunOptionSpec {
    option: RunOption,
    flag: &'static str,
    value_name: Option<&'static str>,
    description: &'static str,
}

const RUN_OPTION_SPECS: &[RunOptionSpec] = &[
    RunOptionSpec {
        option: RunOption::Round,
        flag: "--round",
        value_name: None,
        description: "Use the round trigger instead of owner.",
    },
    RunOptionSpec {
        option: RunOption::Wait,
        flag: "--wait",
        value_name: None,
        description: "Wait for the fire to reach a terminal state.",
    },
    RunOptionSpec {
        option: RunOption::DeadlineSeconds,
        flag: "--deadline-seconds",
        value_name: Some("positive-seconds"),
        description: "Set the wait deadline; requires --wait.",
    },
];

#[derive(Clone, Copy)]
struct RunOptions {
    round: bool,
    wait: bool,
    deadline: Option<u64>,
}

fn parse_run_options(options: &[String]) -> Result<RunOptions, &'static str> {
    let mut parsed = RunOptions {
        round: false,
        wait: false,
        deadline: None,
    };
    let mut index = 0;
    while index < options.len() {
        let Some(spec) = RUN_OPTION_SPECS
            .iter()
            .find(|spec| spec.flag == options[index].as_str())
        else {
            return Err("unknown-run-option");
        };
        match spec.option {
            RunOption::Round => {
                if parsed.round {
                    return Err("duplicate-run-option");
                }
                parsed.round = true;
            }
            RunOption::Wait => {
                if parsed.wait {
                    return Err("duplicate-run-option");
                }
                parsed.wait = true;
            }
            RunOption::DeadlineSeconds => {
                if parsed.deadline.is_some() {
                    return Err("duplicate-run-option");
                }
                index += 1;
                let Some(value) = options
                    .get(index)
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value > 0)
                else {
                    return Err("invalid-deadline-seconds");
                };
                parsed.deadline = Some(value);
            }
        }
        index += 1;
    }
    if parsed.deadline.is_some() && !parsed.wait {
        return Err("deadline-requires-wait");
    }
    Ok(parsed)
}

fn cli_valid_commands() -> Vec<&'static str> {
    CLI_COMMANDS.iter().map(|spec| spec.usage).collect()
}

fn cli_help() -> i32 {
    println!("Manage and inspect appliance schedules.");
    println!("Register and update read JSON from stdin.");
    for spec in CLI_COMMANDS {
        println!("  {} — {}", spec.usage, spec.description);
    }
    for spec in RUN_OPTION_SPECS {
        println!(
            "  {}{} — {}",
            spec.flag,
            spec.value_name
                .map(|value| format!(" <{value}>"))
                .unwrap_or_default(),
            spec.description
        );
    }
    println!("Example: caduceus schedule list");
    0
}

fn command_spec(name: &str) -> Option<&'static CliCommandSpec> {
    CLI_COMMANDS.iter().find(|spec| spec.name == name)
}

fn edit_distance(left: &str, right: &str) -> usize {
    let mut row: Vec<usize> = (0..=right.chars().count()).collect();
    for (left_index, left_char) in left.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = left_index + 1;
        for (right_index, right_char) in right.chars().enumerate() {
            let above = row[right_index + 1];
            row[right_index + 1] = (row[right_index + 1] + 1)
                .min(row[right_index] + 1)
                .min(diagonal + if left_char == right_char { 0 } else { 1 });
            diagonal = above;
        }
    }
    *row.last().unwrap_or(&0)
}

fn nearest_command(args: &[String]) -> &'static str {
    if let Some(spec) = args.first().and_then(|name| command_spec(name)) {
        return spec.usage;
    }
    let Some(name) = args.first() else {
        return CLI_COMMANDS[0].usage;
    };
    CLI_COMMANDS
        .iter()
        .min_by_key(|spec| edit_distance(name, spec.name))
        .map(|spec| spec.usage)
        .unwrap_or(CLI_COMMANDS[0].usage)
}

fn cli_refusal(args: &[String], reason: &str) -> i32 {
    let signal = "pid2-schedule-arguments-invalid";
    let valid_commands = cli_valid_commands();
    let nearest = nearest_command(args);
    let next_commands = ["caduceus schedule --help", "caduceus schedule list"];
    let command = args
        .first()
        .and_then(|name| command_spec(name))
        .map(|spec| spec.name)
        .unwrap_or("<unknown-command>");
    println!(
        "{}",
        json!({
            "schema": "caduceus.staff.receipt.v1",
            "ok": false,
            "firstMissingSignal": signal,
            "doorSignal": signal,
            "mutationPerformed": false,
            "stop": {"noun": "schedule", "verb": "cli"},
            "observed": {"command": command, "argument_count": args.len(), "reason": reason},
            "could_change_to": {
                "valid_commands": valid_commands,
                "nearest": nearest,
                "next_commands": next_commands,
            },
            "attempt": {"attempted": false, "step": "argument-walk"},
            "final_receipt": {"ok": false, "firstMissingSignal": signal},
        })
    );
    2
}

fn run_cli(id: &str, options: RunOptions) -> i32 {
    let round = options.round;
    let wait = options.wait;
    let deadline = options.deadline;
    let trigger = if round { "round" } else { "owner" };
    if !wait {
        return match queue_typed(id, trigger, None) {
            Ok(value) => {
                println!("{value}");
                0
            }
            Err(signal) => {
                if round {
                    println!("{}", json!({"ok":false,"signal":signal.as_str(),"fire":null}));
                } else {
                    eprintln!("{signal}");
                }
                1
            }
        };
    }
    let mut committed_fire = None;
    let result = (|| -> Result<(Value, i32), Pid2Error> {
        let begin = std::time::Instant::now();
        if deadline.is_some_and(|seconds| begin.checked_add(Duration::from_secs(seconds)).is_none())
        {
            return Err(Pid2Error::hold("pid2-schedule-deadline-unusable"));
        }
        let fire = uuid::Uuid::new_v4().simple().to_string();
        let address = fire_address(&fire)?;
        let socket = std::os::unix::net::UnixDatagram::bind_addr(&address)
            .map_err(|e| Pid2Error::runtime(format!("pid2-schedule-wait-socket: {e}")))?;
        let queued = queue_with_id(id, trigger, None, &fire, true)?;
        committed_fire = Some(fire.clone());
        let max = queued
            .get("max_seconds")
            .and_then(Value::as_u64)
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-deadline-unusable"))?;
        let seconds = deadline.unwrap_or(max.saturating_add(300));
        let end = begin
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| Pid2Error::hold("pid2-schedule-deadline-unusable"))?;
        let mut terminal_notice: Option<Value> = None;
        loop {
            let db = super::read_db()?.ok_or_else(|| Pid2Error::storage("pid2-schedule-database-unavailable"))?;
            let current = fire_row(&db, id, &fire)?;
            drop(db);
            let row = terminal_notice.take().or(current);
            let state = row
                .as_ref()
                .and_then(|row| row.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let remaining = end.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok((
                    json!({"ok":false,"signal":"pid2-schedule-wait-deadline","fire":row}),
                    1,
                ));
            }
            if matches!(state, "Done" | "Refused" | "Failed" | "Interrupted") {
                let ok = state == "Done";
                return Ok((json!({"ok":ok,"fire":row}), if ok { 0 } else { 1 }));
            }
            socket
                .set_read_timeout(Some(remaining))
                .map_err(Pid2Error::from)?;
            let mut buffer = [0u8; 65536];
            match socket.recv(&mut buffer) {
                Ok(count) => {
                    if let Ok(value) = serde_json::from_slice::<Value>(&buffer[..count]) {
                        if value.get("fire_id").and_then(Value::as_str) == Some(fire.as_str())
                            && matches!(
                                value.get("state").and_then(Value::as_str),
                                Some("Done" | "Refused" | "Failed" | "Interrupted")
                            )
                        {
                            terminal_notice = Some(value);
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(Pid2Error::runtime(format!("pid2-schedule-wait-socket: {error}"))),
            }
        }
    })();
    match result {
        Ok((value, code)) => {
            println!("{value}");
            code
        }
        Err(signal) => {
            println!(
                "{}",
                json!({"ok":false,"signal":signal.as_str(),"fire":committed_fire.map(|fire_id|json!({"fire_id":fire_id}))})
            );
            1
        }
    }
}

pub fn cli(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return cli_help();
    }
    let Some(spec) = args.first().and_then(|name| command_spec(name)) else {
        return cli_refusal(
            args,
            if args.is_empty() {
                "command-missing"
            } else {
                "unknown-command"
            },
        );
    };
    let shape_matches = match spec.shape {
        CliShape::NoArguments => args.len() == 1,
        CliShape::ScheduleId | CliShape::ScheduleIdAndStdin => args.len() == 2,
        CliShape::ScheduleIdAndRunOptions => args.len() >= 2,
    };
    if !shape_matches {
        return cli_refusal(args, "command-shape-invalid");
    }
    let run_options = if matches!(spec.shape, CliShape::ScheduleIdAndRunOptions) {
        match parse_run_options(&args[2..]) {
            Ok(options) => Some(options),
            Err(reason) => return cli_refusal(args, reason),
        }
    } else {
        None
    };
    if matches!(spec.command, CliCommand::Run) {
        let Some(run_options) = run_options else { return cli_refusal(args, "command-shape-invalid"); };
        return run_cli(&args[1], run_options);
    }

    use std::io::Read;
    let mut raw = Vec::new();
    let result = match spec.command {
        CliCommand::List => list(),
        CliCommand::Register => std::io::stdin()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(Pid2Error::from)
            .and_then(|_| {
                if raw.len() > 1024 * 1024 {
                    Err(Pid2Error::hold("pid2-envelope-too-large"))
                } else {
                    register_typed(&raw)
                }
            }),
        CliCommand::Status => status_typed(&args[1]),
        CliCommand::Enable => set_enabled(&args[1], true, false),
        CliCommand::Disable => set_enabled(&args[1], false, false),
        CliCommand::Update => std::io::stdin()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(Pid2Error::from)
            .and_then(|_| {
                if raw.len() > 1024 * 1024 {
                    Err(Pid2Error::hold("pid2-envelope-too-large"))
                } else {
                    serde_json::from_slice::<Value>(&raw)
                        .map_err(|e| Pid2Error::hold(e.to_string()))
                        .and_then(|value| update(&args[1], &value))
                }
            }),
        CliCommand::Run => unreachable!("run returned before non-run command dispatch"),
    };
    match result {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(signal) => {
            eprintln!("{signal}");
            1
        }
    }
}

fn face_receipt(
    mut answer: Value,
    observed: Value,
    could_change_to: Value,
    attempt: Value,
) -> Value {
    let ok = answer["ok"].clone();
    let signal = answer["firstMissingSignal"].clone();
    if let Some(object) = answer.as_object_mut() {
        object.insert("schema".into(), json!("caduceus.staff.receipt.v1"));
        object.insert(
            "stop".into(),
            json!({"noun":"pid2/schedule","verb":"actuator"}),
        );
        object.insert("observed".into(), observed);
        object.insert("could_change_to".into(), could_change_to);
        object.insert("attempt".into(), attempt);
        object.insert(
            "final_receipt".into(),
            json!({"ok":ok,"firstMissingSignal":signal}),
        );
    }
    answer
}

pub fn face(metadata: &Value) -> Result<Value, Pid2Error> {
    let action = metadata.get("action").and_then(Value::as_str).unwrap_or("");
    let id = "nas-sync";
    match action {
        "sync-now" => {
            let fired = queue_typed(id, "owner", None)?;
            Ok(face_receipt(
                json!({"schema":"caduceus.staff.receipt.v1","ok":true,"action":action,"jobHandle":fired["fire_id"],"status":"queued","progress":0,"firstMissingSignal":null}),
                json!({"schedule_id":id,"rows":["pid2_schedules","pid2_fires"]}),
                json!({"action":action,"pid2_fires":"one queued fire"}),
                json!({"attempted":true,"steps":[{"step":"queue","ok":true}]}),
            ))
        }
        "sync-job-status" => {
            let handle = metadata
                .get("jobHandle")
                .or_else(|| metadata.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let view = status_typed(id)?;
            let fire = &view["last_fire"];
            if fire.get("fire_id").and_then(Value::as_str) != Some(handle) {
                return Err(Pid2Error::hold("agathodaimon-nas-job-not-found"));
            }
            let state = fire["state"].as_str().unwrap_or("Failed");
            let s = match state {
                "Queued" => "queued",
                "Running" => "running",
                "Done" => "completed",
                "Refused" => "refused",
                _ => "failed",
            };
            Ok(face_receipt(
                json!({"schema":"caduceus.staff.receipt.v1","ok":true,"action":action,"jobHandle":handle,"status":s,"progress":if ["completed","failed","refused"].contains(&s){100}else{0},"exitCode":fire["rsync_exit_code"],"runOutcome":state,"reason":fire["firstMissingSignal"],"runReceipt":null,"firstMissingSignal":null}),
                json!({"schedule_id":id,"rows":["pid2_schedules","pid2_fires","pid2_sync_baselines"],"fire_id":handle,"state":state}),
                Value::Null,
                json!({"attempted":false}),
            ))
        }
        "sync-schedule" | "sync-schedule-update" => {
            if action == "sync-schedule-update" {
                update(id, metadata.get("schedule").unwrap_or(&Value::Null))?;
            }
            let view = status_typed(id)?;
            let schedule = &view["schedule"];
            if schedule.is_null() {
                return Err(Pid2Error::hold("pid2-schedule-not-found"));
            }
            let updating = action == "sync-schedule-update";
            Ok(face_receipt(
                json!({"schema":"caduceus.staff.receipt.v1","ok":true,"action":action,"schedule":{"frequency":schedule["frequency"],"time":schedule["time"],"weekday":schedule["weekday"],"enabled":schedule["enabled"]},"timerState":{"enabled":schedule["enabled"],"active":schedule["enabled"],"nextFire":view["next_fire"]},"unitPaths":null,"unitContents":null,"firstMissingSignal":null}),
                json!({"schedule_id":id,"rows":["pid2_schedules","pid2_fires","pid2_sync_baselines"]}),
                if updating {
                    json!({"pid2_schedules":metadata.get("schedule")})
                } else {
                    Value::Null
                },
                if updating {
                    json!({"attempted":true,"steps":[{"step":"update","ok":true}]})
                } else {
                    json!({"attempted":false})
                },
            ))
        }
        _ => Err(Pid2Error::hold("pid2-schedule-action-unknown")),
    }
}

// Preserve the legacy String-error API at the module boundary.
pub fn status(id: &str) -> Result<Value, String> {
    status_typed(id).map_err(String::from)
}

pub fn register(raw: &[u8]) -> Result<Value, String> {
    register_typed(raw).map_err(String::from)
}

pub fn pause_for_swap(id: &str) -> Result<Value, String> {
    pause_for_swap_typed(id).map_err(String::from)
}

pub fn queue(id: &str, trigger: &str, slot: Option<i64>) -> Result<Value, String> {
    queue_typed(id, trigger, slot).map_err(String::from)
}

pub fn mark_running_reheld(id: &str) -> Result<bool, String> {
    mark_running_reheld_typed(id).map_err(String::from)
}

pub(crate) fn request_appliance_update() -> Result<ApplianceUpdateRequest, String> {
    request_appliance_update_typed().map_err(String::from)
}
