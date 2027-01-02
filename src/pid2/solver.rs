//! Level-triggered reconciliation: events are hints, current observations are truth.
use crate::protocol::receipt_fields::ReceiptFields;
use super::Pid2Error;
use super::events::kernel_senses::{valid_dir_path, DirExtensions, FileFields};
use super::{initialized_db, now};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
static REVISION: AtomicU64 = AtomicU64::new(0);
pub(super) const UNEXPECTED_STOP: &str = "pid2-unit-stopped-unexpectedly";

fn line(routine: &str, name: &str) -> Result<Option<(Option<String>, String)>, Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    db.query_row(
        "SELECT value,state FROM pid2_lines WHERE routine_id=?1 AND line=?2",
        params![routine, name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(Pid2Error::from)
}

fn held(routine: &str) -> Result<bool, Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",
        [routine],
        |r| r.get(0),
    )
    .map_err(Pid2Error::from)
}

fn write_line_changed(
    routine: &str,
    name: &str,
    value: Option<&str>,
    state: &str,
    reason: Option<&str>,
) -> Result<bool, Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    let wake_schedule = if state == "Done" {
        super::schedule::awaits_done(&db, routine, name)
    } else {
        Ok(false)
    };
    // An observation is a boot-scoped election: no wake may replace it.
    let changed = db.execute("INSERT INTO pid2_lines(routine_id,line,value,state,observed_at,reason) SELECT ?1,?2,?3,?4,?5,?6 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1) ON CONFLICT(routine_id,line) DO UPDATE SET value=excluded.value,state=excluded.state,observed_at=excluded.observed_at,reason=excluded.reason WHERE pid2_lines.state <> 'Observed' AND (pid2_lines.value IS NOT excluded.value OR pid2_lines.state IS NOT excluded.state OR pid2_lines.reason IS NOT excluded.reason)",params![routine,name,value,state,now(),reason]).map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        REVISION.fetch_add(1, Ordering::Relaxed);
        if let Err(error) = wake_schedule.and_then(|wake| {
            if wake {
                super::events::notify_schedule()
            } else {
                Ok(())
            }
        }) {
            eprintln!("pid2-schedule-line-wake: {error}");
        }
        deed("line", &format!("{routine}/{name}"), state, reason);
    }
    Ok(changed != 0)
}

fn write_line(
    routine: &str,
    name: &str,
    value: Option<&str>,
    state: &str,
    reason: Option<&str>,
) -> Result<(), Pid2Error> {
    write_line_changed(routine, name, value, state, reason).map(|_| ())
}

pub(super) fn deed(verb: &str, target: &str, outcome: &str, signal: Option<&str>) {
    let ok = signal.is_none()
        || (outcome == "Waiting"
            && matches!(
                signal,
                Some(
                    "pid2-await-ready"
                        | "pid2-systemd-sense-unavailable"
                        | "pid2-await-until"
                        | "pid2-await-action-wake"
                )
            ));
    write_deed(verb, target, outcome, signal, ok);
}

fn write_deed(verb: &str, target: &str, outcome: &str, detail: Option<&str>, ok: bool) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
        "organ":"pid2", "kind":verb, "level":"info", "ok":ok,
        "message":"pid2 state changed", "attributes_redacted":{"who":"caduceus","verb":verb,"target":target,"outcome":outcome,"signal":detail,"duration_ms":0}
    }));
}

fn unit_entry(unit: &str) -> Result<&'static Value, Pid2Error> {
    let seat =
        crate::protocol::schema::declaration(super::SCHEMA).ok_or_else(|| Pid2Error::runtime("pid2-schema-seat-missing"))?;
    if let Some(entry) = seat
        .get("unit_enum")
        .and_then(Value::as_array)
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["unit"].as_str() == Some(unit))
        })
    {
        return Ok(entry);
    }
    #[cfg(any(
        leaf_xenia_validate,
        leaf_xenia_admit,
        leaf_xenia__colon_id_observe,
        leaf_xenia__colon_id_run,
        leaf_xenia_remove,
        leaf_xenia_status,
        leaf_xenia_status__colon_id
    ))]
    if unit
        .strip_suffix(".service")
        .is_some_and(super::xenia_reads::has_blob_guest)
    {
        static BLOB_GUEST: std::sync::LazyLock<Value> =
            std::sync::LazyLock::new(|| json!({"scope": "system", "observe_only": false}));
        return Ok(&BLOB_GUEST);
    }
    Err(Pid2Error::hold("pid2-unit-not-declared"))
}
pub(super) fn unit_scope(unit: &str) -> Result<String, Pid2Error> {
    unit_entry(unit)?
        .get("scope")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Pid2Error::hold("pid2-unit-scope-missing"))
}

fn unit_call(action: &str, unit: &str, scope: &str) -> Result<Value, Pid2Error> {
    unit_call_timeout(action, unit, scope, std::time::Duration::from_secs(300))
}
fn unit_call_timeout(
    action: &str,
    unit: &str,
    scope: &str,
    timeout: std::time::Duration,
) -> Result<Value, Pid2Error> {
    if unit_scope(unit)? != scope {
        return Err(Pid2Error::hold("pid2-unit-scope-mismatch"));
    }
    if action == "status" {
        return Err(Pid2Error::hold("pid2-status-must-use-cache"));
    }
    if unit_entry(unit)?
        .get("observe_only")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(Pid2Error::hold("pid2-unit-observe-only"));
    }
    let result = (|| {
        let band = match action {
            "start" => "unit/start",
            "stop" => "unit/stop",
            "restart" => "unit/restart",
            "enable" => "unit/enable",
            "disable" => "unit/disable",
            _ => return Err(Pid2Error::hold("pid2-action-unknown")),
        };
        let reply = crate::gate::snake::crossing_path_with_timeout(
            band,
            &json!({"unit":unit,"scope":scope}),
            timeout,
        ).map_err(|error| Pid2Error::runtime(String::from(error)))?;
        let receipt = reply.get("receiptPayload").cloned().unwrap_or(Value::Null);
        if reply.get("ok").and_then(Value::as_bool) != Some(true)
            || receipt.get("ok").and_then(Value::as_bool) != Some(true)
            || reply.get("converged").and_then(Value::as_bool) == Some(false)
            || receipt.get("converged").and_then(Value::as_bool) == Some(false)
        {
            return Err(Pid2Error::runtime(receipt.receipt_signal()
                .or_else(|| reply.receipt_signal())
                .unwrap_or("pid2-unit-control-refused").to_owned()));
        }
        Ok(receipt)
    })();
    deed(
        action,
        unit,
        if result.is_ok() { "attempted" } else { "held" },
        result.as_ref().err().map(Pid2Error::as_str),
    );
    result
}

pub(super) fn unit_status(unit: &str, scope: &str) -> Result<Value, Pid2Error> {
    if unit_scope(unit)? != scope {
        return Err(Pid2Error::hold("pid2-unit-scope-mismatch"));
    }
    let state = crate::stats::indicators::unit_state::observed(scope, unit)
        .ok_or_else(|| Pid2Error::hold("pid2-unit-state-unobserved"))?;
    Ok(
        json!({"ok":true,"readback":{"active_state":state.active_state,"sub_state":state.sub_state,"load_state":state.load_state,"unit_file_state":null}}),
    )
}

fn running(unit: &str, scope: &str) -> Result<bool, Pid2Error> {
    if !super::events::unit_watch_ready(scope, unit) {
        return Err(Pid2Error::hold("pid2-unit-state-unobserved"));
    }
    let response = unit_status(unit, scope)?;
    if !super::events::unit_watch_ready(scope, unit) {
        return Err(Pid2Error::hold("pid2-unit-state-unobserved"));
    }
    match response
        .pointer("/readback/active_state")
        .and_then(Value::as_str)
    {
        Some("active") => Ok(true),
        Some("inactive" | "failed") => Ok(false),
        Some(_) => Err(Pid2Error::hold("pid2-unit-transitioning")),
        None => Err(Pid2Error::hold("pid2-unit-state-unobserved")),
    }
}

fn program(
    routine: &str,
    unit: &str,
    scope: &str,
) -> Result<(String, String, Option<String>), Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    let changed=db.execute("INSERT OR IGNORE INTO pid2_programs(unit,scope,routine_id,desired,life,updated_at) VALUES(?1,?2,?3,'Run','Waiting',?4)",params![unit,scope,routine,now()]).map_err(Pid2Error::from)?;
    let result=db.query_row("SELECT desired,life,last_receipt FROM pid2_programs WHERE unit=?1 AND scope=?2 AND routine_id=?3",params![unit,scope,routine],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        REVISION.fetch_add(1, Ordering::Relaxed);
        deed("program", unit, "Waiting", None);
    }
    Ok(result)
}

fn program_state(
    routine: &str,
    unit: &str,
    scope: &str,
    life: &str,
    receipt: Option<&str>,
) -> Result<(), Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    let changed=db.execute("UPDATE pid2_programs SET life=?1,last_receipt=?2,updated_at=?3 WHERE unit=?4 AND scope=?5 AND routine_id=?6 AND (life IS NOT ?1 OR last_receipt IS NOT ?2)",params![life,receipt,now(),unit,scope,routine]).map_err(Pid2Error::from)?;
    drop(db);
    if changed != 0 {
        REVISION.fetch_add(1, Ordering::Relaxed);
        // The receipt text is useful for both successful and failed transitions.
        let ok = life != "Failed" && !(life == "Held" && receipt.is_some());
        write_deed("program", unit, life, receipt, ok);
    }
    Ok(())
}

fn require_current_stage(routine: &str, expected_stage: &Value) -> Result<(), Pid2Error> {
    let raw: Option<Vec<u8>> = {
        let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        db.query_row(
            "SELECT envelope FROM pid2_registrations WHERE routine_id=?1 AND enabled=1",
            [routine],
            |r| r.get(0),
        )
        .optional()
        .map_err(Pid2Error::from)?
    };
    let raw = raw.ok_or_else(|| Pid2Error::hold("pid2-routine-disabled"))?;
    let current: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
    if !current
        .pointer("/routine/stages")
        .and_then(Value::as_array)
        .is_some_and(|stages| stages.contains(expected_stage))
    {
        return Err(Pid2Error::hold("pid2-routine-changed"));
    }
    Ok(())
}
fn needs_token(line: &str, trace: &[Value]) -> String {
    format!(
        "{}\0{:x}",
        line,
        md5::compute(serde_json::to_vec(trace).unwrap_or_default())
    )
}

#[cfg(leaf_transmission_status_look)]
pub(crate) fn queue_vpn_look() -> Result<(Option<i64>, bool), &'static str> {
    const ROUTINE: &str = "vpn";
    const LINE: &str = "vpn-observed";
    // Only the SQLite guard, which route_stage drops before calling the route.
    let (recorded_at, queued) = {
        let db = crate::stats::open_db().map_err(|_| "pid2-vpn-look-seat-unavailable")?;
        let db = db.lock().map_err(|_| "pid2-vpn-look-seat-unavailable")?;
        let state = db.query_row(
            "SELECT r.enabled, h.held_at IS NOT NULL, s.recorded_at
             FROM pid2_registrations r
             LEFT JOIN pid2_holds h USING (routine_id)
             LEFT JOIN pid2_route_steps s ON s.routine_id=r.routine_id AND s.line=?2 AND s.step_index=0
             WHERE r.routine_id=?1",
            params![ROUTINE, LINE],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?, r.get::<_, Option<i64>>(2)?)),
        ).optional().map_err(|_| "pid2-vpn-look-seat-unavailable")?;
        let (enabled, held, recorded_at) = state.ok_or("pid2-vpn-routine-not-registered")?;
        if !enabled {
            return Err("pid2-vpn-routine-disabled");
        }
        if held {
            return Err("pid2-vpn-routine-held");
        }
        let now = now();
        let updated = db
            .execute(
                "UPDATE pid2_route_steps SET deadline=?3
             WHERE routine_id=?1 AND line=?2 AND step_index=0 AND recorded_at<=?3-30
             AND (deadline IS NULL OR deadline>?3)",
                params![ROUTINE, LINE, now],
            )
            .map_err(|_| "pid2-vpn-look-deadline-unavailable")?;
        (recorded_at, updated != 0)
    };
    // A missing row (e.g. at boot) is already due to the solver; wake it too.
    super::events::notify_line(ROUTINE, LINE).map_err(|_| "pid2-vpn-look-wake-failed")?;
    Ok((recorded_at, queued))
}

fn route_stage(
    routine: &str,
    name: &str,
    stage: &Value,
    steps: &[Value],
    token: &str,
    observed: Option<&str>,
    visiting: &mut Visiting,
) -> Result<(), Pid2Error> {
    let key = (routine.to_owned(), name.to_owned());
    if visiting.attempted.contains(&key) {
        return Ok(());
    }
    let _action = super::ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let _process = super::process_action_lock()?;
    if held(routine)? {
        return Ok(());
    }
    require_current_stage(routine, stage)?;
    visiting.attempted.insert(key);
    let mut line_signal = None;
    for (index, step) in steps.iter().enumerate() {
        let route = step
            .get("route")
            .and_then(Value::as_str)
            .ok_or_else(|| Pid2Error::hold("pid2-route-name-missing"))?;
        let backstop_seconds = step
            .get("backstop_seconds")
            .map(|value| {
                value
                    .as_i64()
                    .filter(|seconds| (1..=21600).contains(seconds))
                    .ok_or_else(|| Pid2Error::hold("pid2-route-backstop-invalid"))
            })
            .transpose()?;
        let mut seen = std::collections::HashSet::new();
        let Some(keep) = step.get("keep").and_then(Value::as_array).filter(|values| {
            !values.is_empty()
                && values.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| s.len() <= 64 && seen.insert(s.to_owned()))
                })
        }) else {
            return write_line(routine, name, None, "Held", Some("pid2-route-keep-invalid"));
        };
        let previous: Option<(String, Option<i64>, Option<bool>, Option<String>)> = {
            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            db.query_row("SELECT needs_token,deadline,ok,first_missing_signal FROM pid2_route_steps WHERE routine_id=?1 AND line=?2 AND step_index=?3",params![routine,name,index as i64],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(Pid2Error::from)?
        };
        let due = previous.as_ref().is_none_or(|(old, deadline, _, _)| {
            old != token || deadline.is_some_and(|d| d <= now())
        });
        if !due {
            if let Some((_, _, Some(false), signal)) = previous {
                line_signal = Some(signal.unwrap_or_else(|| "pid2-route-refused".into()));
                break;
            }
            continue;
        }
        let keep: Vec<String> = keep
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let seconds = step
            .get("deadline_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(180);
        let reply = crate::gate::pid2_route::call(route, step.get("payload"), &keep, seconds);
        let recorded = now();
        let (status, ok, signal, kept, fresh_until) = match reply {
            Ok(value) => (
                Some(value.status),
                value.ok,
                value.signal,
                value.kept,
                value.fresh_until,
            ),
            Err(signal) => (None, Some(false), Some(signal), "{}".to_owned(), None),
        };
        let deadline = backstop_seconds
            .map(|seconds| recorded + seconds)
            .or_else(|| {
                fresh_until
                    .filter(|v| v.is_finite() && *v > recorded as f64 && *v <= i64::MAX as f64)
                    .map(|v| v.ceil() as i64)
            });
        {
            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            db.execute("INSERT INTO pid2_route_steps(routine_id,line,step_index,route,response_status,ok,first_missing_signal,kept,needs_token,deadline,recorded_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(routine_id,line,step_index) DO UPDATE SET route=excluded.route,response_status=excluded.response_status,ok=excluded.ok,first_missing_signal=excluded.first_missing_signal,kept=excluded.kept,needs_token=excluded.needs_token,deadline=excluded.deadline,recorded_at=excluded.recorded_at",params![routine,name,index as i64,route,status,ok,signal,kept,token,deadline,recorded]).map_err(Pid2Error::from)?;
        }
        deed(
            "route",
            &format!("{routine}/{name}/{index}"),
            if ok == Some(false) { "Held" } else { "Done" },
            signal.as_deref(),
        );
        if route == "transmission/status" {
            let _ = crate::stats::poke(crate::stats::IndicatorBlock::Vpn);
        }
        super::events::notify_schedule()?;
        if ok == Some(false) {
            line_signal = Some(signal.unwrap_or_else(|| "pid2-route-refused".into()));
            break;
        }
    }
    match line_signal {
        Some(signal) => write_line(routine, name, observed, "Held", Some(&signal)),
        None => write_line(
            routine,
            name,
            Some(observed.unwrap_or("true")),
            "Done",
            None,
        ),
    }
}

fn attempt_receipt(kind: &str, mark: &(String, u64)) -> String {
    json!({"kind":kind,"sense":mark.0,"sequence":mark.1}).to_string()
}
fn receipt_mark(receipt: Option<&str>) -> Option<(String, u64)> {
    let value: Value = serde_json::from_str(receipt?).ok()?;
    Some((
        value.get("sense")?.as_str()?.to_owned(),
        value.get("sequence")?.as_u64()?,
    ))
}
fn failed_receipt(cause: &str, needs: &str, mark: Option<&(String, u64)>) -> String {
    json!({"cause":cause,"needs":needs,"sense":mark.map(|m|&m.0),"sequence":mark.map(|m|m.1)})
        .to_string()
}

fn failed_cause(receipt: Option<&str>) -> String {
    let Some(receipt) = receipt else {
        return "pid2-unit-failed".into();
    };
    serde_json::from_str::<Value>(receipt)
        .ok()
        .and_then(|v| v.get("cause").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| receipt.to_owned())
}

pub(super) fn latching_units(envelope: &Value) -> impl Iterator<Item = &str> {
    envelope
        .pointer("/routine/stages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|stage| {
            stage
                .get("actions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|action| action.get("latch_on_fall").and_then(Value::as_bool) == Some(true))
        .filter_map(|action| action.get("unit").and_then(Value::as_str))
}

fn unexpected_fall(life: &str, receipt: Option<&str>) -> bool {
    life == "Failed" && failed_cause(receipt) == UNEXPECTED_STOP
}

fn rearm_changed_needs(
    routine: &str,
    stage: &Value,
    token: &str,
    visiting: &Visiting,
) -> Result<(), Pid2Error> {
    let opted_in = visiting.latching_units.get(routine);
    for action in stage
        .get("actions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(unit) = action.get("unit").and_then(Value::as_str) else {
            continue;
        };
        let Ok(scope) = unit_scope(unit) else {
            continue;
        };
        let (_, life, receipt) = program(routine, unit, &scope)?;
        if life != "Failed" {
            continue;
        }
        if opted_in.is_some_and(|units| units.contains(unit))
            && unexpected_fall(&life, receipt.as_deref())
        {
            continue;
        }
        let old = receipt
            .as_deref()
            .and_then(|r| serde_json::from_str::<Value>(r).ok());
        if old
            .as_ref()
            .and_then(|v| v.get("needs"))
            .and_then(Value::as_str)
            .is_some_and(|n| n != token && n.split('\0').next() == token.split('\0').next())
        {
            program_state(routine, unit, &scope, "Waiting", None)?;
        }
    }
    Ok(())
}

fn ensure_running(
    routine: &str,
    unit: &str,
    scope: &str,
    expected_stage: &Value,
    needs: &str,
) -> Result<bool, Pid2Error> {
    // The caller holds the cross-process walk lock for the entire walk;
    // unit commands and hold/release acquire it before changing intent.
    if held(routine)? {
        return Err(Pid2Error::hold("pid2-routine-held"));
    }
    require_current_stage(routine, expected_stage)?;
    let (desired, mut life, receipt) = program(routine, unit, scope)?;
    if life == "Failed" {
        let cause = failed_cause(receipt.as_deref());
        if cause.starts_with("pid2-stop") || desired != "Run" {
            return Err(Pid2Error::runtime(cause));
        }
        let mark = receipt_mark(receipt.as_deref());
        let current = super::events::transition_mark();
        let (active, inactive) = super::events::unit_transitions(scope, unit);
        let floor = mark
            .as_ref()
            .filter(|m| m.0 == current.0)
            .map(|m| m.1)
            .unwrap_or(0);
        return match running(unit, scope) {
            Ok(true)
                if mark.is_some()
                    && active > inactive
                    && active > floor
                    && (mark.as_ref().is_some_and(|m| m.0 == current.0) || inactive > floor) =>
            {
                let observed = (current.0, inactive);
                program_state(
                    routine,
                    unit,
                    scope,
                    "Running",
                    Some(&attempt_receipt("pid2-started", &observed)),
                )?;
                Ok(true)
            }
            _ => Err(Pid2Error::runtime(cause)),
        };
    }
    if desired != "Run" {
        return Err(Pid2Error::hold("pid2-program-stopped-by-owner"));
    }
    if life == "Stopping" {
        if receipt.as_deref() != Some("stop-accepted") {
            match unit_call("stop", unit, scope) {
                Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                    program_state(routine, unit, scope, "Stopping", Some("stop-accepted"))?;
                    return Ok(false);
                }
                Ok(_) => {
                    program_state(
                        routine,
                        unit,
                        scope,
                        "Failed",
                        Some(&failed_receipt("pid2-stop-refused", needs, None)),
                    )?;
                    return Err(Pid2Error::runtime("pid2-stop-refused"));
                }
                Err(error) => {
                    let cause = format!("pid2-stop: {error}");
                    program_state(
                        routine,
                        unit,
                        scope,
                        "Failed",
                        Some(&failed_receipt(&cause, needs, None)),
                    )?;
                    return Err(Pid2Error::runtime(cause));
                }
            }
        }
        if running(unit, scope)? {
            return Ok(false);
        }
        life = "Queued".into();
    }
    match running(unit, scope) {
        Ok(true) => {
            let mark = if life == "Starting" || life == "Running" {
                receipt_mark(receipt.as_deref())
            } else {
                None
            };
            if let Some(mark) = mark {
                program_state(
                    routine,
                    unit,
                    scope,
                    "Running",
                    Some(&attempt_receipt("pid2-started", &mark)),
                )?;
            } else {
                program_state(routine, unit, scope, "Running", Some("active"))?;
            }
            Ok(true)
        }
        Ok(false) => {
            // A reconnect can publish a synthesized inactive row for a unit
            // absent from ListUnits. That alone cannot stop a Running program.
            if life == "Running" && !super::events::unit_stop_confirmed(scope, unit) {
                return Ok(false);
            }
            let mark = receipt_mark(receipt.as_deref());
            let current = super::events::transition_mark();
            let (_, inactive) = super::events::unit_transitions(scope, unit);
            let settled = mark
                .as_ref()
                .is_some_and(|m| inactive > if m.0 == current.0 { m.1 } else { 0 });
            if (life == "Starting" && settled) || life == "Running" {
                let error = if life == "Starting" {
                    "pid2-start-unit-not-active"
                } else {
                    UNEXPECTED_STOP
                };
                let failed_mark = super::events::transition_mark();
                program_state(
                    routine,
                    unit,
                    scope,
                    "Failed",
                    Some(&failed_receipt(error, needs, Some(&failed_mark))),
                )?;
                return Err(Pid2Error::runtime(error));
            }
            if life != "Starting" {
                let mark = super::events::transition_mark();
                program_state(
                    routine,
                    unit,
                    scope,
                    "Starting",
                    Some(&attempt_receipt("start-ordered", &mark)),
                )?;
                match unit_call("start", unit, scope) {
                    Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                        program_state(
                            routine,
                            unit,
                            scope,
                            "Starting",
                            Some(&attempt_receipt("start-accepted", &mark)),
                        )?
                    }
                    Ok(_) => {
                        let failed_mark = super::events::transition_mark();
                        program_state(
                            routine,
                            unit,
                            scope,
                            "Failed",
                            Some(&failed_receipt(
                                "pid2-start-refused",
                                needs,
                                Some(&failed_mark),
                            )),
                        )?;
                        return Err(Pid2Error::runtime("pid2-start-refused"));
                    }
                    Err(error) => {
                        let failed_mark = super::events::transition_mark();
                        program_state(
                            routine,
                            unit,
                            scope,
                            "Failed",
                            Some(&failed_receipt(error.as_str(), needs, Some(&failed_mark))),
                        )?;
                        return Err(error);
                    }
                }
            }
            Ok(false)
        }
        Err(error) if matches!(&error, Pid2Error::QuietHold(signal) if signal == "pid2-unit-transitioning") && life == "Starting" => Ok(false),
        Err(error) if life == "Starting" || life == "Running" => Err(error),
        Err(error) => {
            program_state(routine, unit, scope, "Held", Some(error.as_str()))?;
            Err(error)
        }
    }
}

fn glob(pattern: &str, value: &str) -> bool {
    // The declared connector pattern uses '*' as the only wildcard.
    let parts: Vec<_> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    if !value.starts_with(parts[0]) || !value.ends_with(parts[parts.len() - 1]) {
        return false;
    }
    let mut remaining = &value[parts[0].len()..];
    for part in &parts[1..parts.len() - 1] {
        let Some(pos) = remaining.find(part) else {
            return false;
        };
        remaining = &remaining[pos + part.len()..];
    }
    remaining.len() >= parts[parts.len() - 1].len()
}

pub fn observe_drm(pattern: &str) -> Result<String, Pid2Error> {
    observe_connector(pattern).map(|value| {
        if value == "connected" {
            "present".into()
        } else {
            "absent".into()
        }
    })
}

pub fn observe_connector(pattern: &str) -> Result<String, Pid2Error> {
    let dir =
        std::fs::read_dir("/sys/class/drm").map_err(|e| Pid2Error::runtime(format!("pid2-drm-unavailable: {e}")))?;
    let mut enumerated = false;
    let mut unknown = false;
    for entry in dir {
        let entry = entry.map_err(|e| Pid2Error::hold(format!("pid2-drm-read-failed: {e}")))?;
        let path = entry.path().join("status");
        if !path.exists() {
            continue;
        }
        enumerated = true;
        let name = entry.file_name();
        if !glob(pattern, &name.to_string_lossy()) {
            continue;
        }
        let status = std::fs::read_to_string(path)
            .map_err(|e| Pid2Error::runtime(format!("pid2-drm-status-unavailable: {e}")))?;
        match status.trim() {
            "connected" => return Ok("connected".into()),
            "disconnected" => {}
            _ => unknown = true,
        }
    }
    if !enumerated {
        return Err(Pid2Error::hold("pid2-drm-connectors-not-enumerated"));
    }
    if unknown {
        return Err(Pid2Error::hold("pid2-drm-connector-state-unknown"));
    }
    Ok("disconnected".into())
}

pub(super) fn watched_mounts() -> Result<HashSet<std::path::PathBuf>, Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(HashSet::new());
    };
    if !super::table_exists(&db, "pid2_registrations")? {
        return Ok(HashSet::new());
    }
    let mut result = HashSet::new();
    let mut query = db
        .prepare("SELECT envelope FROM pid2_registrations WHERE enabled=1")
        .map_err(Pid2Error::from)?;
    let mut rows = query.query([]).map_err(Pid2Error::from)?;
    while let Some(row) = rows.next().map_err(Pid2Error::from)? {
        let raw: Vec<u8> = row.get(0).map_err(Pid2Error::from)?;
        let envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        for stage in envelope
            .pointer("/routine/stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for key in ["needs", "until"] {
                for need in stage
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if need.get("kind").and_then(Value::as_str) == Some("await-mount") {
                        if let Some(path) = need.get("path").and_then(Value::as_str) {
                            result.insert(std::path::PathBuf::from(path));
                        }
                    }
                }
            }
        }
    }
    Ok(result)
}

fn file_fields(need: &Value) -> Result<FileFields, Pid2Error> {
    let Some(fields) = need.get("fields").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let mut fields = fields
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| Pid2Error::hold("pid2-file-fields-invalid"))?;
    fields.sort_unstable();
    fields.dedup();
    Ok(Some(fields))
}

fn dir_extensions(need: &Value) -> Result<DirExtensions, Pid2Error> {
    let Some(value) = need.get("extensions").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let mut extensions = value
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| Pid2Error::hold("pid2-dir-extensions-invalid"))?;
    extensions.sort_unstable();
    extensions.dedup();
    Ok(extensions)
}

const HERMES_STILLNESS: &str = super::events::hermes_sense::KIND;

fn stage_needs(stage: &Value) -> impl Iterator<Item = &Value> {
    ["needs", "until"].into_iter().flat_map(|field| {
        stage
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    })
}

fn is_hermes_need(need: &Value) -> bool {
    need.get("kind").and_then(Value::as_str) == Some(HERMES_STILLNESS)
}

fn has_hermes_need(stage: &Value) -> bool {
    stage_needs(stage).any(is_hermes_need)
}

fn hermes_stillness(senses: &super::events::Senses) -> Result<Option<String>, Pid2Error> {
    match senses.hermes.last_answer() {
        Some(true) => Ok(None),
        Some(false) => Err(Pid2Error::hold("pid2-await-hermes-stillness")),
        None => Err(Pid2Error::runtime("pid2-hermes-sense-unavailable")),
    }
}

// Install only facts named by enabled routine needs, including until needs.
fn visit_enabled_needs(mut visit: impl FnMut(&str, &Value, &Value)) -> Result<(), Pid2Error> {
    let Some(db) = super::read_db()? else {
        return Ok(());
    };
    if !super::table_exists(&db, "pid2_registrations")? {
        return Ok(());
    }
    let mut query = db
        .prepare("SELECT routine_id,envelope FROM pid2_registrations WHERE enabled=1")
        .map_err(Pid2Error::from)?;
    let mut rows = query.query([]).map_err(Pid2Error::from)?;
    while let Some(row) = rows.next().map_err(Pid2Error::from)? {
        let routine: String = row.get(0).map_err(Pid2Error::from)?;
        let raw: Vec<u8> = row.get(1).map_err(Pid2Error::from)?;
        let envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        for stage in envelope
            .pointer("/routine/stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for need in stage_needs(stage) {
                visit(&routine, stage, need);
            }
        }
    }
    Ok(())
}

pub(super) fn watched_kernel() -> Result<super::events::kernel_senses::Watched, Pid2Error> {
    let mut watched = super::events::kernel_senses::Watched::default();
    visit_enabled_needs(
        |routine, stage, need| match need.get("kind").and_then(Value::as_str) {
            Some("await-netns") => {
                if let Some(name) = need.get("name").and_then(Value::as_str) {
                    watched.names.insert(name.to_owned());
                }
            }
            Some("observe-link") => {
                if let (Some(ns), Some(link)) = (
                    need.get("netns").and_then(Value::as_str),
                    need.get("link").and_then(Value::as_str),
                ) {
                    watched.names.insert(ns.to_owned());
                    watched.links.insert((ns.to_owned(), link.to_owned()));
                }
            }
            Some("observe-file") => {
                if let (Some(path), Ok(fields), Some(line)) = (
                    need.get("path").and_then(Value::as_str),
                    file_fields(need),
                    stage.get("line").and_then(Value::as_str),
                ) {
                    watched
                        .files
                        .entry(path.into())
                        .or_default()
                        .entry(fields)
                        .or_default()
                        .insert((routine.to_owned(), line.to_owned()));
                }
            }
            Some("observe-dir") => {
                if let (Some(path), Ok(extensions)) = (
                    need.get("path")
                        .and_then(Value::as_str)
                        .map(Path::new)
                        .filter(|p| valid_dir_path(p)),
                    dir_extensions(need),
                ) {
                    watched
                        .dirs
                        .entry(path.to_owned())
                        .or_default()
                        .insert(extensions);
                }
            }
            Some("observe-kanban") => {
                if let Some(home) = need.get("home").and_then(Value::as_str) {
                    watched.kanban.insert(home.into());
                }
            }
            _ => {}
        },
    )?;
    Ok(watched)
}

pub(super) fn watched_hermes() -> Result<bool, Pid2Error> {
    let mut watched = false;
    visit_enabled_needs(|_, _, need| watched |= is_hermes_need(need))?;
    Ok(watched)
}

fn mount_point(path: &str) -> Result<bool, Pid2Error> {
    let content = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| Pid2Error::runtime(format!("pid2-mountinfo-unavailable: {e}")))?;
    let target = Path::new(path);
    Ok(content
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .any(|mount| {
            let decoded = mount
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            Path::new(&decoded) == target
        }))
}

fn device_facts(
    path: &Path,
    name: &str,
    subsystem: &str,
    prefix: &str,
) -> std::collections::BTreeMap<String, String> {
    let mut actual = std::collections::BTreeMap::<String, String>::new();
    actual.insert("SUBSYSTEM".into(), subsystem.into());
    actual.insert("SYSNAME".into(), name.into());
    if let Ok(path) = path.canonicalize() {
        if let Ok(relative) = path.strip_prefix("/sys") {
            actual.insert("DEVPATH".into(), format!("/{}", relative.display()));
        }
    }
    if let Ok(uevent) = std::fs::read_to_string(path.join("uevent")) {
        for line in uevent.lines() {
            if let Some((k, v)) = line.split_once('=') {
                actual.insert(k.into(), v.into());
            }
        }
    }
    if let Ok(dev) = std::fs::read_to_string(path.join("dev")) {
        if let Ok(data) = std::fs::read_to_string(format!("/run/udev/data/{prefix}{}", dev.trim()))
        {
            for line in data.lines().filter_map(|line| line.strip_prefix("E:")) {
                if let Some((k, v)) = line.split_once('=') {
                    actual.insert(k.into(), v.into());
                }
            }
        }
    }
    actual
}

// Read only the device named by an event.  A missing class entry, a parent
// event or an oversized observation is unknown, never a negative match.
pub(super) fn event_device_facts(subsystem: &str, device: &str) -> super::events::DeviceState {
    use super::events::DeviceState;
    let (class, prefix) = match subsystem {
        "block" => ("/sys/class/block", "b"),
        "drm" => ("/sys/class/drm", "c"),
        _ => return DeviceState::Unknown,
    };
    let Some(name) = Path::new(device).file_name().and_then(|n| n.to_str()) else {
        return DeviceState::Unknown;
    };
    let path = Path::new(class).join(name);
    let expected = Path::new("/sys").join(device.trim_start_matches('/'));
    if path
        .canonicalize()
        .ok()
        .zip(expected.canonicalize().ok())
        .is_none_or(|(a, b)| a != b)
    {
        return DeviceState::Unknown;
    }
    let connector = if subsystem == "drm" && path.join("status").exists() {
        Some(name.to_owned())
    } else {
        None
    };
    let facts: Vec<_> = device_facts(&path, name, subsystem, prefix)
        .into_iter()
        .collect();
    if facts.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384 {
        return DeviceState::Unknown;
    }
    DeviceState::Known { facts, connector }
}

fn device_present(properties: &Value) -> Result<bool, Pid2Error> {
    let wanted = properties
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| Pid2Error::hold("pid2-device-properties-missing"))?;
    let mut observed_directory = false;
    for (class, subsystem, prefix) in [
        ("/sys/class/block", "block", "b"),
        ("/sys/class/drm", "drm", "c"),
    ] {
        if wanted
            .get("SUBSYSTEM")
            .and_then(Value::as_str)
            .is_some_and(|v| v != subsystem)
        {
            continue;
        }
        let entries = match std::fs::read_dir(class) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Pid2Error::runtime(format!("pid2-device-observation-failed: {e}"))),
        };
        observed_directory = true;
        for entry in entries {
            let entry = entry.map_err(|e| Pid2Error::runtime(format!("pid2-device-observation-failed: {e}")))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let actual = device_facts(
                &path,
                &entry.file_name().to_string_lossy(),
                subsystem,
                prefix,
            );
            if wanted.iter().all(|(key, value)| {
                value
                    .as_str()
                    .is_some_and(|v| actual.get(key).is_some_and(|observed| observed == v))
            }) {
                return Ok(true);
            }
        }
    }
    if !observed_directory {
        return Err(Pid2Error::runtime("pid2-device-sense-unavailable"));
    }
    Ok(false)
}

fn real_device_number(number: &str) -> bool {
    number.split_once(':').is_some_and(|(major, minor)| {
        [major, minor].into_iter().all(|part| {
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
    })
}

#[derive(Clone, Copy)]
struct MountBacking<'a> {
    mountinfo: &'a Path,
    sys_dev_block: &'a Path,
}

impl MountBacking<'_> {
    fn mount_dm_backing_dead_for_device(self, mountpoint: &str, event_major_minor: &str) -> bool {
        // The event identifies the new partition. Either a matching or a
        // foreign live slave vetoes repair; a different number is not death.
        real_device_number(event_major_minor) && self.mount_dm_backing_is_dead(mountpoint)
    }

    fn mount_dm_backing_is_dead(self, mountpoint: &str) -> bool {
        let Ok(mountinfo) = std::fs::read_to_string(self.mountinfo) else {
            return false;
        };
        let at_target: Vec<_> = mountinfo
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_ascii_whitespace();
                let id = fields.next()?;
                let parent = fields.next()?;
                let dev = fields.next()?;
                let path = fields.nth(1)?;
                let path = path.replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\");
                (path == mountpoint).then_some((id, parent, dev))
            })
            .collect();
        // Ignore hidden lower mounts and fail closed on an ambiguous stack.
        let mut visible = at_target.iter().filter(|(id, _, _)| {
            !at_target.iter().any(|(_, parent, _)| parent == id)
        });
        let Some((_, _, dev)) = visible.next() else {
            return false;
        };
        if visible.next().is_some() || !real_device_number(dev) {
            return false;
        }
        let mapper = self.sys_dev_block.join(dev);
        if !mapper.join("dm").is_dir() {
            return false;
        }
        let Ok(mut slaves) = std::fs::read_dir(mapper.join("slaves")) else {
            return false;
        };
        slaves.all(|entry| {
            let Ok(entry) = entry else {
                return false;
            };
            let path = entry.path();
            if std::fs::metadata(&path).is_err() {
                return true;
            }
            let Ok(dev) = std::fs::read_to_string(path.join("dev")) else {
                // A statable entry with unreadable identity isn't proven dead.
                return false;
            };
            let dev = dev.trim();
            real_device_number(dev) && std::fs::metadata(self.sys_dev_block.join(dev)).is_err()
        })
    }
}

fn staff_mount_targets(stage: &Value) -> impl Iterator<Item = &str> {
    let staff = stage.get("do").and_then(Value::as_array).is_some_and(|steps| {
        !steps.is_empty()
            && steps.iter().all(|step| {
                step.get("staff").and_then(Value::as_str).is_some() && step.get("route").is_none()
            })
    });
    stage.get("until").and_then(Value::as_array).into_iter().flatten()
        .filter_map(move |need| {
            if staff && need.get("kind").and_then(Value::as_str) == Some("await-mount") {
                need.get("path").and_then(Value::as_str)
            } else {
                None
            }
        })
}

const NAS_ATTACH: &str = "storage/nas/attach";
const NAS_KEY_REJECTED: &str = "agathodaimon-nas-key-rejected";

fn has_nas_attach(stage: &Value) -> bool {
    stage.get("do").and_then(Value::as_array).into_iter().flatten().any(|step| {
        step.get("staff").and_then(Value::as_str)
            .and_then(|band| crate::gate::snake::safe_band_path(band).ok())
            .is_some_and(|band| band == NAS_ATTACH)
    })
}

use super::events::vault_mount_identity;

// Only follow producers in the attach's declared prerequisite chain.
fn nas_device_needs<'a>(
    stages: &'a BTreeMap<LineKey, Value>, routine: &str, stage: &'a Value,
) -> Vec<&'a Value> {
    let mut needs = Vec::new();
    let mut seen = HashSet::new();
    let mut pending = vec![(routine.to_owned(), stage)];
    while let Some((routine, producer)) = pending.pop() {
        for need in producer.get("needs").and_then(Value::as_array).into_iter().flatten() {
            match need.get("kind").and_then(Value::as_str) {
                Some("await-device") => needs.push(need),
                Some("await-line") => {
                    let r = need.get("routine_id").and_then(Value::as_str).unwrap_or(&routine);
                    if let Some(line) = need.get("line").and_then(Value::as_str) {
                        let key = (r.to_owned(), line.to_owned());
                        if seen.insert(key.clone()) {
                            if let Some(parent) = stages.get(&key) {
                                pending.push((key.0, parent));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    needs
}

fn block_identity(facts: &[(String, String)]) -> Option<String> {
    let get = |name| facts.iter().find(|(k, _)| k == name).map(|(_, value)| value.as_str());
    let number = format!("{}:{}", get("MAJOR")?, get("MINOR")?);
    if !real_device_number(&number) {
        return None;
    }
    Some(format!("{number} {}", get("ID_PART_ENTRY_UUID").or_else(|| get("DISKSEQ")).unwrap_or("")))
}

fn nas_device(needs: &[&Value]) -> Option<(String, String)> {
    if needs.is_empty() {
        return None;
    }
    let mut matches = HashSet::new();
    for entry in std::fs::read_dir("/sys/class/block").ok()?.flatten() {
        let facts: Vec<_> = device_facts(&entry.path(), &entry.file_name().to_string_lossy(), "block", "b")
            .into_iter().collect();
        if needs.iter().any(|need| positive_device_match(need, &facts)) {
            if let (Some((_, path)), Some(identity)) = (facts.iter().find(|(k, _)| k == "DEVPATH"), block_identity(&facts)) {
                matches.insert((path.clone(), identity));
            }
        }
    }
    // A boolean await may match multiple devices. Don't pretend we know which.
    if matches.len() == 1 { matches.into_iter().next() } else { None }
}

fn record_nas_rejection(
    routine: &str, line: &str, role: &str, device: Option<(String, String)>,
    vault: Option<String>, before: (usize, u64),
) -> Result<(), Pid2Error> {
    use crate::gate::keyman::{nas_key_generation_for_role, NasKeyGeneration};
    let mut state = super::nas_key_writes();
    let overlaps = |state: &super::NasKeyWriteState| before.0 != 0 || state.in_flight != 0 || state.epoch != before.1;
    if !overlaps(&state) {
        drop(state);
        let generation = nas_key_generation_for_role(role);
        state = super::nas_key_writes();
        if !overlaps(&state) {
            let (known, generation) = match generation {
                NasKeyGeneration::Observed(value) => (true, value),
                NasKeyGeneration::Unavailable => (false, None),
            };
            let (devpath, identity) = device.unwrap_or_default();
            let vault = vault.as_deref().unwrap_or("unavailable");
            initialized_db()?.execute(
                "INSERT INTO pid2_nas_key_latches(routine_id,line,role,devpath,device_identity,key_generation_known,key_generation,vault_mount_identity,latched_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(routine_id,line) DO UPDATE SET
                 role=excluded.role,devpath=excluded.devpath,device_identity=excluded.device_identity,
                 key_generation_known=excluded.key_generation_known,key_generation=excluded.key_generation,
                 vault_mount_identity=excluded.vault_mount_identity,latched_at=excluded.latched_at",
                params![routine,line,role,devpath,identity,known,generation,vault,now()],
            ).map_err(Pid2Error::from)?;
            return Ok(());
        }
    }
    // Commit the exact clear before the last writer can acquire the handoff.
    {
        let mut db = initialized_db()?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        super::clear_nas_retry_line(&tx, routine, line)?;
        tx.commit().map_err(Pid2Error::from)?;
    }
    if state.in_flight != 0 {
        state.pending_retries.insert((routine.to_owned(), line.to_owned()));
        return Ok(());
    }
    drop(state);
    super::events::notify_nas_retry(routine, line)
}

fn staff_completed(routine: &str, name: &str) -> Result<bool, Pid2Error> {
    let db = initialized_db()?;
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pid2_completed WHERE routine_id=?1 AND line=?2)",
        params![routine, name],
        |r| r.get(0),
    ).map_err(Pid2Error::from)
}

struct Visiting<'a> {
    active: HashSet<(String, String)>,
    attempted: HashSet<(String, String)>,
    retry: HashSet<(String, String)>,
    latching_units: HashMap<String, HashSet<String>>,
    block_add: HashMap<LineKey, String>,
    mounts: MountBacking<'a>,
    stages: &'a BTreeMap<LineKey, Value>,
    nas_parked: HashSet<LineKey>,
}
fn resolve_line(
    routine: &str,
    name: &str,
    _senses: &super::events::Senses,
    _visiting: &mut Visiting,
) -> Result<(), Pid2Error> {
    let raw: Option<Vec<u8>> = {
        let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        db.query_row(
            "SELECT envelope FROM pid2_registrations WHERE routine_id=?1 AND enabled=1",
            [routine],
            |r| r.get(0),
        )
        .optional()
        .map_err(Pid2Error::from)?
    };
    let raw = raw.ok_or_else(|| Pid2Error::hold("pid2-required-routine-unavailable"))?;
    let value: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
    let found = value
        .pointer("/routine/stages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|stage| stage.get("line").and_then(Value::as_str) == Some(name));
    if found.is_some() && !held(routine)? {
        Ok(())
    } else {
        Err(Pid2Error::hold("pid2-required-line-unavailable"))
    }
}

fn needs(
    routine: &str,
    stage_line: &str,
    need_index: Option<usize>,
    need: &Value,
    senses: &super::events::Senses,
    visiting: &mut Visiting,
    separate_election: bool,
) -> Result<Option<String>, Pid2Error> {
    let kind = need
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| Pid2Error::hold("pid2-need-kind-missing"))?;
    match kind {
        "observe-unit" => {
            let unit = need
                .get("unit")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-unit-missing"))?;
            let scope = need
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("system");
            if !matches!(scope, "system" | "owner") {
                return Err(Pid2Error::hold("pid2-unit-scope-invalid"));
            }
            if !senses.online(scope) {
                return Err(Pid2Error::runtime("pid2-systemd-sense-unavailable"));
            }
            if !super::events::unit_watch_ready(scope, unit) {
                return Err(Pid2Error::runtime("pid2-systemd-sense-unavailable"));
            }
            let state = crate::stats::indicators::unit_state::observed(scope, unit);
            Ok(Some(
                state
                    .and_then(|s| s.active_state)
                    .ok_or_else(|| Pid2Error::runtime("pid2-systemd-sense-unavailable"))?,
            ))
        }
        "await-netns" => {
            let name = need
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-netns-name-missing"))?;
            match senses.kernel.netns(name) {
                Some(true) => Ok(None),
                Some(false) => Err(Pid2Error::hold("pid2-await-netns")),
                None => Err(Pid2Error::runtime("pid2-netns-sense-unavailable")),
            }
        }
        "observe-link" => {
            let ns = need
                .get("netns")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-netns-name-missing"))?;
            let link = need
                .get("link")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-link-name-missing"))?;
            if !super::events::kernel_senses::valid_link(link) {
                return Err(Pid2Error::hold("pid2-link-name-invalid"));
            }
            let value = senses
                .kernel
                .link(ns, link)
                .ok_or_else(|| Pid2Error::runtime("pid2-link-sense-unavailable"))?;
            if need
                .get("value")
                .filter(|v| !v.is_null())
                .is_some_and(|expected| expected.as_str() != Some(&value))
            {
                return Err(Pid2Error::hold("pid2-await-link-value"));
            }
            Ok(Some(value))
        }
        "observe-kanban" => {
            let home = need
                .get("home")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-kanban-home-missing"))?;
            if !Path::new(home).is_absolute() {
                return Err(Pid2Error::hold("pid2-kanban-home-invalid"));
            }
            Ok(Some(
                senses
                    .kernel
                    .kanban(Path::new(home))
                    .ok_or_else(|| Pid2Error::runtime("pid2-kanban-sense-unavailable"))?,
            ))
        }
        HERMES_STILLNESS => hermes_stillness(senses),
        "observe-file" => {
            let path = need
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-file-path-missing"))?;
            let fields = file_fields(need)?;
            let value = senses
                .kernel
                .file(Path::new(path), &fields)
                .ok_or_else(|| Pid2Error::runtime("pid2-file-sense-unavailable"))?;
            if need
                .get("value")
                .filter(|v| !v.is_null())
                .is_some_and(|expected| expected.as_str() != Some(&value))
            {
                return Err(Pid2Error::hold("pid2-await-file-value"));
            }
            Ok(Some(value))
        }
        "observe-dir" => {
            let path = Path::new(
                need.get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Pid2Error::hold("pid2-dir-path-missing"))?,
            );
            if !valid_dir_path(path) {
                return Err(Pid2Error::hold("pid2-dir-path-invalid"));
            }
            let extensions = dir_extensions(need)?;
            let non_empty = match need.get("non_empty").filter(|v| !v.is_null()) {
                Some(v) => v.as_bool().ok_or_else(|| Pid2Error::hold("pid2-dir-non-empty-invalid"))?,
                None => false,
            };
            let value = senses
                .kernel
                .dir(path, &extensions)
                .ok_or_else(|| Pid2Error::runtime("pid2-dir-sense-unavailable"))?;
            if non_empty && matches!(value.as_str(), "empty" | "absent") {
                return Err(Pid2Error::hold("pid2-await-dir-non-empty"));
            }
            if need
                .get("value")
                .filter(|v| !v.is_null())
                .is_some_and(|expected| expected.as_str() != Some(&value))
            {
                return Err(Pid2Error::hold("pid2-await-dir-value"));
            }
            Ok(Some(value))
        }
        "observe-connector" => {
            if !senses.online("udev") {
                return Err(Pid2Error::runtime("pid2-udev-sense-unavailable"));
            }
            let pattern = need
                .get("pattern")
                .and_then(Value::as_str)
                .unwrap_or("*-HDMI-*");
            Ok(Some(observe_connector(pattern)?))
        }
        "observe" => {
            if separate_election {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                let existing: Option<String> = db
                    .query_row(
                        "SELECT value FROM pid2_elections WHERE routine_id=?1 AND line=?2",
                        params![routine, stage_line],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(Pid2Error::from)?;
                if let Some(value) = existing {
                    return Ok(Some(value));
                }
            } else if let Some((Some(value), state)) = line(routine, stage_line)? {
                if state == "Observed" {
                    return Ok(Some(value));
                }
            }
            if !senses.online("udev") {
                return Err(Pid2Error::runtime("pid2-udev-sense-unavailable"));
            }
            if need.get("observer").and_then(Value::as_str) != Some("drm-connector") {
                return Err(Pid2Error::hold("pid2-observer-unknown"));
            }
            let pattern = need
                .get("pattern")
                .and_then(Value::as_str)
                .unwrap_or("*-HDMI-*");
            let value = observe_drm(pattern)?;
            if separate_election {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.execute("INSERT OR IGNORE INTO pid2_elections(routine_id,line,value) SELECT ?1,?2,?3 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,stage_line,value]).map_err(Pid2Error::from)?;
            } else {
                write_line(routine, stage_line, Some(&value), "Observed", None)?;
            }
            Ok(Some(value))
        }
        "await-mount" => {
            let path = need
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-mount-path-missing"))?;
            let cached = senses
                .mounts
                .read()
                .map_err(|_| Pid2Error::runtime("pid2-mount-cache-lock-poisoned"))?;
            let present = match cached.as_ref() {
                Some(mounts) => mounts.contains(Path::new(path)),
                None => mount_point(path)
                    .map_err(|error| Pid2Error::hold(format!("pid2-await-mount-unsensed: {error}")))?,
            };
            if present {
                Ok(None)
            } else if cached.is_some() {
                Err(Pid2Error::hold("pid2-await-mount"))
            } else {
                Err(Pid2Error::hold("pid2-await-mount-unsensed"))
            }
        }
        "await-line" => {
            let other = need
                .get("routine_id")
                .and_then(Value::as_str)
                .unwrap_or(routine);
            let name = need
                .get("line")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-line-name-missing"))?;
            let expected = need.get("value").and_then(Value::as_str).unwrap_or("true");
            resolve_line(other, name, senses, visiting)?;
            if line(other, name)?.and_then(|x| x.0).as_deref() == Some(expected) {
                Ok(None)
            } else {
                Err(Pid2Error::hold("pid2-await-line"))
            }
        }
        "await-ready" => {
            let unit = need
                .get("unit")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-unit-missing"))?;
            let scope = unit_scope(unit)?;
            if !senses.online(&scope) {
                return Err(Pid2Error::runtime("pid2-systemd-sense-unavailable"));
            }
            let status = unit_status(unit, &scope)?;
            if let Some(seat) = need.get("seat").and_then(Value::as_str) {
                if status.pointer("/readback/seat").and_then(Value::as_str) != Some(seat) {
                    return Err(Pid2Error::hold("pid2-await-seat-readiness"));
                }
            }
            let active = status
                .pointer("/readback/active_state")
                .and_then(Value::as_str)
                == Some("active");
            let rule = need
                .get("readiness")
                .or_else(|| {
                    unit_entry(unit)
                        .ok()
                        .and_then(|entry| entry.get("readiness"))
                })
                .and_then(Value::as_str);
            let signal = match rule {
                None | Some("sway-session-target") => active,
                Some("ready") => {
                    active
                        && status.pointer("/readback/ready").and_then(Value::as_bool) == Some(true)
                }
                Some(_) => return Err(Pid2Error::hold("pid2-readiness-rule-unknown")),
            };
            if signal {
                Ok(None)
            } else {
                Err(Pid2Error::hold("pid2-await-ready"))
            }
        }
        "await-owner" => {
            let answer_line = need
                .get("line")
                .and_then(Value::as_str)
                .unwrap_or(stage_line);
            let expected = need.get("value").and_then(Value::as_str).unwrap_or("true");
            if line(routine, answer_line)?.and_then(|x| x.0).as_deref() == Some(expected) {
                Ok(None)
            } else {
                Err(Pid2Error::hold("pid2-await-owner"))
            }
        }
        "await-device" => {
            if !senses.online("udev") {
                return Err(Pid2Error::runtime("pid2-udev-sense-unavailable"));
            }
            let properties = need.get("properties").unwrap_or(&Value::Null);
            if device_present(properties)? {
                Ok(None)
            } else {
                Err(Pid2Error::hold("pid2-await-device"))
            }
        }
        "observe-block-removed" => {
            let index = need_index.ok_or_else(|| Pid2Error::hold("pid2-observe-block-removed-pending"))?;
            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            let seq:Option<i64>=db.query_row("SELECT removal_seq FROM pid2_block_removals WHERE routine_id=?1 AND line=?2 AND need_index=?3",params![routine,stage_line,index as i64],|r|r.get(0)).optional().map_err(Pid2Error::from)?;
            match seq {
                Some(removal_seq) => Ok(Some(removal_seq.to_string())),
                None => Err(Pid2Error::hold("pid2-observe-block-removed-pending")),
            }
        }
        _ => Err(Pid2Error::hold("pid2-need-kind-unknown")),
    }
}

fn stage(
    routine: &str,
    stage: &Value,
    senses: &super::events::Senses,
    visiting: &mut Visiting,
    observe_only: bool,
) -> Result<(), Pid2Error> {
    if held(routine)? {
        return Ok(());
    }
    let name = stage
        .get("line")
        .and_then(Value::as_str)
        .ok_or_else(|| Pid2Error::hold("pid2-line-name-missing"))?;
    if visiting.active.len() >= 128 {
        return Err(Pid2Error::hold("pid2-dependency-depth-exceeded"));
    }
    let key = (routine.to_owned(), name.to_owned());
    if visiting.nas_parked.contains(&key)
        || (has_nas_attach(stage) && super::nas_key_writes().pending_retries.contains(&key))
    {
        return Ok(());
    }
    if !visiting.active.insert(key.clone()) {
        return Err(Pid2Error::hold("pid2-dependency-cycle"));
    }
    let result = stage_inner(routine, stage, senses, visiting, observe_only);
    visiting.active.remove(&key);
    result
}
fn stage_inner(
    routine: &str,
    stage: &Value,
    senses: &super::events::Senses,
    visiting: &mut Visiting,
    observe_only: bool,
) -> Result<(), Pid2Error> {
    let name = stage
        .get("line")
        .and_then(Value::as_str)
        .ok_or_else(|| Pid2Error::hold("pid2-line-name-missing"))?;
    if stage
        .get("do")
        .is_some_and(|value| !value.is_null() && !value.is_array())
    {
        return Err(Pid2Error::hold("pid2-do-not-array"));
    }
    if stage
        .get("until")
        .is_some_and(|value| !value.is_null() && !value.is_array())
    {
        return Err(Pid2Error::hold("pid2-until-not-array"));
    }
    let crossings = stage.get("do").and_then(Value::as_array);
    let actions = stage.get("actions").and_then(Value::as_array);
    let until = stage.get("until").and_then(Value::as_array);
    let key = (routine.to_owned(), name.to_owned());
    let mounts = visiting.mounts;
    let staff_mount = staff_mount_targets(stage).next().is_some();
    let rearm_device = visiting.block_add
        .get(&key)
        .filter(|_| !observe_only && !visiting.attempted.contains(&key))
        .cloned();
    let hermes = has_hermes_need(stage);
    if hermes {
        senses.hermes.look();
    }
    let defer_actions = observe_only
        && crossings
            .into_iter()
            .chain(actions)
            .any(|steps| !steps.is_empty());
    let dynamic = hermes
        || stage_needs(stage)
            .filter_map(|n| n.get("kind").and_then(Value::as_str))
            .any(|kind| {
                matches!(
                    kind,
                    "await-netns"
                        | "observe-link"
                        | "observe-file"
                        | "observe-dir"
                        | "observe-kanban"
                        | "observe-unit"
                        | "observe-block-removed"
                        | "observe-connector"
                )
            });
    // Migrate a retained boot election before replacing its old line row;
    // a repurposed line without an election must not keep the old value.
    if dynamic {
        let election = stage.get("select").is_some_and(|v| !v.is_null())
            || ["needs", "until"]
                .into_iter()
                .flat_map(|key| {
                    stage
                        .get(key)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                })
                .any(|n| n.get("kind").and_then(Value::as_str) == Some("observe"));
        let reset_needed = {
            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM pid2_lines
                 WHERE routine_id=?1 AND line=?2 AND state='Observed'
                   AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)
                 LIMIT 1)",
                params![routine, name],
                |row| row.get::<_, bool>(0),
            )
            .map_err(Pid2Error::from)?
        };
        if reset_needed {
            let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            let tx = db.transaction().map_err(Pid2Error::from)?;
            if election {
                tx.execute("INSERT OR IGNORE INTO pid2_elections(routine_id,line,value) SELECT routine_id,line,value FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Observed' AND value IS NOT NULL AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
            }
            let removed=tx.execute("DELETE FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Observed' AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
            tx.commit().map_err(Pid2Error::from)?;
            drop(db);
            if removed != 0 {
                REVISION.fetch_add(1, Ordering::Relaxed);
                deed("line", &format!("{routine}/{name}"), "Reevaluate", None);
            }
        }
    }
    let separate_election =
        dynamic || crossings.is_some() || until.is_some() || actions.is_some_and(|a| !a.is_empty());
    // Neither a conditional branch nor the until shortcut can bypass this
    // fieldless gate. Regress a previous Done even on an observation-only wake.
    if hermes {
        if let Err(reason) = hermes_stillness(senses) {
            return write_line(routine, name, None, "Waiting", Some(reason.as_str()));
        }
    }
    let check_until = |visiting: &mut Visiting| -> Result<(), Pid2Error> {
        if let Some(conditions) = until {
            for condition in conditions {
                needs(
                    routine,
                    name,
                    None,
                    condition,
                    senses,
                    visiting,
                    separate_election,
                )?;
            }
        }
        Ok(())
    };
    if rearm_device.is_none()
        && !defer_actions
        && !crossings.is_some_and(|steps| steps.iter().any(|step| step.get("route").is_some()))
        && until.is_some()
        && check_until(visiting).is_ok()
    {
        if staff_mount {
            if staff_completed(routine, name)? {
                return write_line(routine, name, Some("true"), "Done", None);
            }
            // A stale mount does not establish completion after a refusal.
            if staff_mount_targets(stage).any(|path| mounts.mount_dm_backing_is_dead(path)) {
                return Ok(());
            }
        }
        let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        tx.execute("INSERT OR IGNORE INTO pid2_completed(routine_id,line) SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
        tx.execute(
            "DELETE FROM pid2_crossings WHERE routine_id=?1 AND line=?2",
            params![routine, name],
        )
        .map_err(Pid2Error::from)?;
        tx.commit().map_err(Pid2Error::from)?;
        drop(db);
        return write_line(routine, name, Some("true"), "Done", None);
    }
    let mut value = None;
    let mut need_trace = Vec::new();
    for (need_index, need) in stage
        .get("needs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(branch) = need
            .get("when_line")
            .and_then(Value::as_str)
            .filter(|_| !is_hermes_need(need))
        {
            resolve_line(routine, branch, senses, visiting)?;
            let selected = line(routine, branch)?
                .and_then(|x| x.0)
                .ok_or_else(|| Pid2Error::hold("pid2-need-branch-unobserved"))?;
            let expected = need
                .get("when_value")
                .and_then(Value::as_str)
                .unwrap_or("true");
            need_trace.push(json!({"branch":branch,"selected":selected,"expected":expected}));
            if selected != expected {
                continue;
            }
        }
        let observed = needs(
            routine,
            name,
            Some(need_index),
            need,
            senses,
            visiting,
            separate_election,
        );
        let mut declared = serde_json::Map::new();
        for key in [
            "kind",
            "properties",
            "path",
            "home",
            "name",
            "netns",
            "link",
            "routine_id",
            "line",
            "value",
            "unit",
            "scope",
            "observer",
            "pattern",
            "seat",
            "readiness",
            "extensions",
            "non_empty",
        ] {
            if let Some(v) = need.get(key) {
                declared.insert(key.into(), v.clone());
            }
        }
        if need.get("kind").and_then(Value::as_str) == Some("observe-file") {
            if let Ok(Some(fields)) = file_fields(need) {
                declared.insert("fields".into(), json!(fields));
            }
        }
        need_trace.push(json!({"need":declared,"observation":match &observed {
            Ok(Some(value)) if need.get("kind").and_then(Value::as_str)==Some("observe-kanban") => json!({"value":serde_json::from_str::<Value>(value).unwrap_or(Value::Null)}),
            Ok(value)=>json!({"value":value}),Err(reason)=>json!({"reason":reason.as_str()})
        }}));
        match observed {
            Ok(Some(v)) => value = Some(v),
            Ok(None) => {}
            Err(reason) => {
                if !defer_actions {
                    rearm_changed_needs(routine, stage, &needs_token(name, &need_trace), visiting)?;
                }
                return write_line(routine, name, None, "Waiting", Some(reason.as_str()));
            }
        }
    }
    if defer_actions {
        // An observation can report readiness, not manufacture completion of
        // a route, staff step or unit action. Keep an already completed line.
        if line(routine, name)?.is_some_and(|(_, state)| state == "Done") {
            return Ok(());
        }
        return write_line(
            routine,
            name,
            None,
            "Waiting",
            Some("pid2-await-action-wake"),
        );
    }
    let needs_fingerprint = needs_token(name, &need_trace);
    rearm_changed_needs(routine, stage, &needs_fingerprint, visiting)?;
    if let Some(steps) = crossings {
        if steps.iter().any(|step| step.get("route").is_some()) {
            if !steps.iter().all(|step| {
                step.get("route").and_then(Value::as_str).is_some() && step.get("staff").is_none()
            }) {
                return Err(Pid2Error::hold("pid2-route-mixed-steps"));
            }
            let kanban = stage
                .get("needs")
                .and_then(Value::as_array)
                .is_some_and(|needs| {
                    needs.len() == 1
                        && needs[0].get("kind").and_then(Value::as_str) == Some("observe-kanban")
                });
            return route_stage(
                routine,
                name,
                stage,
                steps,
                &needs_fingerprint,
                if kanban { value.as_deref() } else { None },
                visiting,
            );
        }
    }
    if crossings.is_some() || until.is_some() {
        if rearm_device.is_none() && staff_completed(routine, name)? {
            if until.is_none() {
                return write_line(routine, name, Some("true"), "Done", None);
            }
            let reason = check_until(visiting)
                .err()
                .unwrap_or_else(|| Pid2Error::hold("pid2-await-until"));
            return write_line(routine, name, None, "Waiting", Some(reason.as_str()));
        }
        if let Some(steps) = crossings {
            let previous: Option<i64> = {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.query_row(
                    "SELECT attempted_at FROM pid2_attempts WHERE routine_id=?1 AND line=?2",
                    params![routine, name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(Pid2Error::from)?
            };
            if visiting.attempted.contains(&key)
                || (rearm_device.is_none() && previous.is_some() && !visiting.retry.contains(&key))
            {
                return Ok(());
            }
            let _action = super::ACTION_LOCK
                .lock()
                .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
            let _process = super::process_action_lock()?;
            if held(routine)? {
                return Ok(());
            }
            require_current_stage(routine, stage)?;
            if let Some(dev) = rearm_device {
                if !staff_mount_targets(stage)
                    .any(|path| mounts.mount_dm_backing_dead_for_device(path, &dev))
                {
                    return Ok(());
                }
                let removed = initialized_db()?.execute(
                    "DELETE FROM pid2_completed WHERE routine_id=?1 AND line=?2 AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",
                    params![routine, name],
                ).map_err(Pid2Error::from)?;
                if removed == 0 {
                    return Ok(());
                }
                deed("pid2-block-reenumeration-rearm", &format!("{routine}/{name}"), "Rearm", None);
            }
            visiting.attempted.insert(key);
            {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.execute("INSERT INTO pid2_attempts(routine_id,line,attempted_at) VALUES(?1,?2,?3) ON CONFLICT(routine_id,line) DO UPDATE SET attempted_at=excluded.attempted_at",params![routine,name,now()]).map_err(Pid2Error::from)?;
            }
            for (index, step) in steps.iter().enumerate() {
                let completed: bool = {
                    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                        .lock()
                        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                    db.query_row("SELECT EXISTS(SELECT 1 FROM pid2_crossings WHERE routine_id=?1 AND line=?2 AND step_index=?3)",params![routine,name,index as i64],|r|r.get(0)).map_err(Pid2Error::from)?
                };
                if completed {
                    continue;
                }
                let band = step
                    .get("staff")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Pid2Error::hold("pid2-staff-path-missing"))?;
                let payload = step
                    .get("payload")
                    .filter(|v| v.is_object())
                    .ok_or_else(|| Pid2Error::hold("pid2-staff-payload-invalid"))?;
                let safe_band = crate::gate::snake::safe_band_path(band).map_err(|error| Pid2Error::hold(String::from(error)))?;
                let unit_verb = safe_band.strip_prefix("unit/").filter(|verb| {
                    matches!(*verb, "start" | "stop" | "restart" | "enable" | "disable" | "status")
                });
                let mut status_read = None;
                if unit_verb.is_some() {
                    let unit = payload
                        .get("unit")
                        .and_then(Value::as_str)
                        .ok_or_else(|| Pid2Error::hold("pid2-action-unit-missing"))?;
                    let scope = unit_scope(unit)?;
                    if payload.get("scope").and_then(Value::as_str) != Some(scope.as_str()) {
                        return Err(Pid2Error::hold("pid2-unit-scope-mismatch"));
                    }
                    if unit_verb == Some("status") {
                        status_read = Some(unit_status(unit, &scope));
                    } else if unit_entry(unit)?
                        .get("observe_only")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        return Err(Pid2Error::hold("pid2-unit-observe-only"));
                    }
                } else if crate::protocol::selected::selected_declaration(safe_band.as_str()).is_none() {
                    return Err(Pid2Error::hold("pid2-staff-unselected"));
                }
                let seconds = step
                    .get("deadline_seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(180);
                if !(1..=600).contains(&seconds) {
                    return Err(Pid2Error::hold("pid2-staff-deadline-out-of-range"));
                }
                let nas = (safe_band == NAS_ATTACH).then(|| {
                    let device = nas_device(&nas_device_needs(visiting.stages, routine, stage));
                    let vault = vault_mount_identity(mounts.mountinfo);
                    let state = super::nas_key_writes();
                    (device, vault, (state.in_flight, state.epoch))
                });
                let result = if let Some(status) = status_read {
                    status
                        .map(|receipt| json!({"ok":true,"converged":true,"receiptPayload":receipt}))
                } else {
                    crate::gate::snake::crossing_path_with_timeout(
                        band,
                        payload,
                        std::time::Duration::from_secs(seconds),
                    ).map_err(|error| Pid2Error::runtime(String::from(error)))
                };
                let signal = match result {
                    Err(signal) => Some(String::from(signal)),
                    Ok(reply) => {
                        let receipt = reply.get("receiptPayload").unwrap_or(&Value::Null);
                        if reply.get("ok").and_then(Value::as_bool) == Some(true)
                            && receipt.get("ok").and_then(Value::as_bool) == Some(true)
                            && reply.get("converged").and_then(Value::as_bool) != Some(false)
                            && receipt.get("converged").and_then(Value::as_bool) != Some(false)
                        {
                            None
                        } else {
                            Some(
                                receipt.receipt_signal()
                                    .or_else(|| reply.receipt_signal())
                                    .unwrap_or("pid2-staff-refused")
                                    .to_owned(),
                            )
                        }
                    }
                };
                if let Some(reason) = signal {
                    write_line(routine, name, None, "Held", Some(reason.as_str()))?;
                    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                        .lock()
                        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                    db.execute(
                        "UPDATE pid2_lines SET observed_at=?3 WHERE routine_id=?1 AND line=?2",
                        params![routine, name, now()],
                    )
                    .map_err(Pid2Error::from)?;
                    db.execute(
                        "UPDATE pid2_attempts SET attempted_at=?3 WHERE routine_id=?1 AND line=?2",
                        params![routine, name, now()],
                    )
                    .map_err(Pid2Error::from)?;
                    drop(db);
                    if reason == NAS_KEY_REJECTED {
                        if let Some((device, vault, before)) = nas {
                            let role = payload.get("role").and_then(Value::as_str).unwrap_or("primary");
                            record_nas_rejection(routine, name, role, device, vault, before)?;
                            visiting.nas_parked.insert((routine.to_owned(), name.to_owned()));
                        }
                    }
                    return Ok(());
                }
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.execute("INSERT OR IGNORE INTO pid2_crossings(routine_id,line,step_index) SELECT ?1,?2,?3 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name,index as i64]).map_err(Pid2Error::from)?;
            }
            {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.execute(
                    "UPDATE pid2_attempts SET attempted_at=?3 WHERE routine_id=?1 AND line=?2",
                    params![routine, name, now()],
                )
                .map_err(Pid2Error::from)?;
            }
            drop(_process);
            drop(_action);
        }
        if let Err(reason) = check_until(visiting) {
            return write_line(routine, name, None, "Waiting", Some(reason.as_str()));
        }
        if staff_mount && staff_mount_targets(stage).any(|path| mounts.mount_dm_backing_is_dead(path)) {
            return write_line(routine, name, None, "Waiting", Some("pid2-mount-backing-dead"));
        }
        let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        tx.execute("INSERT OR IGNORE INTO pid2_completed(routine_id,line) SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
        tx.execute("DELETE FROM pid2_nas_key_latches WHERE routine_id=?1 AND line=?2", params![routine, name]).map_err(Pid2Error::from)?;
        tx.execute(
            "DELETE FROM pid2_crossings WHERE routine_id=?1 AND line=?2",
            params![routine, name],
        )
        .map_err(Pid2Error::from)?;
        tx.commit().map_err(Pid2Error::from)?;
        drop(db);
        return write_line(routine, name, Some("true"), "Done", None);
    }
    if let Some(select) = stage.get("select").filter(|v| !v.is_null()) {
        if separate_election {
            let mut db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            let tx = db.transaction().map_err(Pid2Error::from)?;
            tx.execute("INSERT OR IGNORE INTO pid2_elections(routine_id,line,value) SELECT routine_id,line,value FROM pid2_lines WHERE routine_id=?1 AND line=?2 AND state='Observed' AND value IS NOT NULL AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
            let changed=tx.execute("UPDATE pid2_lines SET state='Done' WHERE routine_id=?1 AND line=?2 AND state='Observed' AND EXISTS(SELECT 1 FROM pid2_elections WHERE routine_id=?1 AND line=?2) AND NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name]).map_err(Pid2Error::from)?;
            tx.commit().map_err(Pid2Error::from)?;
            value = db
                .query_row(
                    "SELECT value FROM pid2_elections WHERE routine_id=?1 AND line=?2",
                    params![routine, name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(Pid2Error::from)?;
            drop(db);
            if changed != 0 {
                REVISION.fetch_add(1, Ordering::Relaxed);
            }
        } else if let Some((Some(existing), state)) = line(routine, name)? {
            if state == "Observed" {
                value = Some(existing);
            }
        }
        if value.is_none() {
            let source = select
                .get("line")
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-select-line-missing"))?;
            resolve_line(routine, source, senses, visiting)?;
            let source_value = line(routine, source)?
                .and_then(|v| v.0)
                .ok_or_else(|| Pid2Error::hold("pid2-select-source-not-observed"))?;
            let chosen = select
                .get("map")
                .and_then(|m| m.get(&source_value))
                .and_then(Value::as_str)
                .ok_or_else(|| Pid2Error::hold("pid2-select-value-undefined"))?;
            if separate_election {
                let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                    .lock()
                    .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                db.execute("INSERT OR IGNORE INTO pid2_elections(routine_id,line,value) SELECT ?1,?2,?3 WHERE NOT EXISTS(SELECT 1 FROM pid2_holds WHERE routine_id=?1)",params![routine,name,chosen]).map_err(Pid2Error::from)?;
                value = db
                    .query_row(
                        "SELECT value FROM pid2_elections WHERE routine_id=?1 AND line=?2",
                        params![routine, name],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(Pid2Error::from)?;
            } else {
                write_line(routine, name, Some(chosen), "Observed", None)?;
                value = Some(chosen.to_owned());
            }
        }
    }
    let mut ordered: Vec<Result<usize, (String, String)>> = Vec::new();
    let mut units: Vec<(String, String)> = Vec::new();
    for action in actions.into_iter().flatten() {
        if let Some(branch) = action.get("when_line").and_then(Value::as_str) {
            let expected = action
                .get("when_value")
                .and_then(Value::as_str)
                .unwrap_or("true");
            if let Err(reason) = resolve_line(routine, branch, senses, visiting) {
                ordered.push(Err(("Held".into(), String::from(reason))));
                continue;
            }
            let Some(branch_value) = line(routine, branch)?.and_then(|x| x.0) else {
                ordered.push(Err(("Held".into(), "pid2-action-branch-unobserved".into())));
                continue;
            };
            if branch_value != expected {
                continue;
            }
        }
        let Some(unit) = action.get("unit").and_then(Value::as_str) else {
            ordered.push(Err(("Held".into(), "pid2-action-unit-missing".into())));
            continue;
        };
        let scope = match unit_scope(unit) {
            Ok(scope) => scope,
            Err(reason) => {
                ordered.push(Err(("Held".into(), format!("{unit}: {reason}"))));
                continue;
            }
        };
        if !senses.online(&scope) {
            ordered.push(Err((
                "Held".into(),
                format!("{unit}: pid2-systemd-sense-unavailable"),
            )));
            continue;
        }
        if action
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|declared| declared != scope)
        {
            ordered.push(Err((
                "Held".into(),
                format!("{unit}: pid2-unit-scope-mismatch"),
            )));
            continue;
        }
        // A repeated unit shares one attempt. Independent units in this
        // stage need not wait for each other's starts.
        let index = units
            .iter()
            .position(|(name, existing_scope)| name == unit && existing_scope == &scope)
            .unwrap_or_else(|| {
                units.push((unit.to_owned(), scope));
                units.len() - 1
            });
        ordered.push(Ok(index));
    }
    let outcomes: Vec<Result<bool, Pid2Error>> = if let [(unit, scope)] = units.as_slice() {
        // Preserve the same failure projection as the threaded path.
        vec![std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure_running(routine, unit, scope, stage, &needs_fingerprint)
        })).unwrap_or_else(|_| Err(Pid2Error::runtime("pid2-unit-attempt-panicked")))]
    } else if units.is_empty() {
        Vec::new()
    } else {
        std::thread::scope(|threads| {
            let needs_fingerprint = &needs_fingerprint;
            let jobs: Vec<_> = units
                .iter()
                .map(|(unit, scope)| {
                    threads
                        .spawn(move || ensure_running(routine, unit, scope, stage, needs_fingerprint))
                })
                .collect();
            jobs.into_iter()
                .map(|job| {
                    job.join()
                        .unwrap_or_else(|_| Err(Pid2Error::runtime("pid2-unit-attempt-panicked")))
                })
                .collect()
        })
    };
    let mut waiting = None;
    let mut failure = None;
    for result in ordered {
        let problem = match result {
            Err(problem) => Some(problem),
            Ok(index) => match &outcomes[index] {
                Ok(true) => None,
                Ok(false) => Some((
                    "Waiting".into(),
                    format!("{}: pid2-await-ready", units[index].0),
                )),
                Err(reason) => Some(("Held".into(), format!("{}: {reason}", units[index].0))),
            },
        };
        if let Some(problem) = problem {
            if problem.0 == "Waiting" {
                waiting.get_or_insert(problem);
            } else {
                failure.get_or_insert(problem);
            }
        }
    }
    if let Some((state, reason)) = failure.or(waiting) {
        return write_line(routine, name, None, &state, Some(&reason));
    }
    write_line(
        routine,
        name,
        Some(value.as_deref().unwrap_or("true")),
        if value.is_some() && !separate_election && !dynamic {
            "Observed"
        } else {
            "Done"
        },
        None,
    )
}

pub fn owner_answer(routine: &str, name: &str, answer: &str) -> Result<Value, Pid2Error> {
    if routine.is_empty() || name.is_empty() || !["true", "false", "yes", "no"].contains(&answer) {
        return Err(Pid2Error::hold("pid2-owner-answer-invalid"));
    }
    let _walk = super::walk_lock()?;
    if held(routine)? {
        return Err(Pid2Error::hold("pid2-routine-held"));
    }
    if write_line_changed(routine, name, Some(answer), "Answered", None)? {
        super::events::notify_line(routine, name)?;
    }
    Ok(json!({"ok":true,"routine_id":routine,"line":name,"value":answer}))
}

/// The swap must not advance merely because Stop intent was queued.
pub(crate) fn quiesce_held_typed(routine: &str, deadline: std::time::Instant) -> Result<(), Pid2Error> {
    let _walk = super::walk_lock()?;
    let _guard = super::ACTION_LOCK
        .lock()
        .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
    let _process = super::process_action_lock()?;
    if !held(routine)? {
        return Ok(());
    }
    let rows: Vec<(String, String, String, String, Option<String>)> = {
        let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
            .lock()
            .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
        let mut query=db.prepare("SELECT unit,scope,desired,life,last_receipt FROM pid2_programs WHERE routine_id=?1 ORDER BY unit,scope").map_err(Pid2Error::from)?;
        let result = query
            .query_map([routine], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(Pid2Error::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Pid2Error::from)?;
        result
    };
    let remaining = || -> Result<std::time::Duration, Pid2Error> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            Err(Pid2Error::runtime("pid2-native-stage-timeout"))
        } else {
            Ok(left.min(std::time::Duration::from_secs(300)))
        }
    };
    let active_state = |unit: &str, scope: &str| -> Result<String, Pid2Error> {
        remaining()?;
        let response = unit_status(unit, scope)?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(Pid2Error::runtime("pid2-unit-status-refused"));
        }
        response
            .pointer("/readback/active_state")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Pid2Error::hold("pid2-unit-state-unobserved"))
    };
    for (unit, scope, desired, life, receipt) in rows {
        let state = active_state(&unit, &scope)?;
        // A hold leaves a latched fall Failed under Stop intent. Quiescing an
        // already fallen unit must not erase that receipt before release.
        let preserve =
            desired == "Stop" && unexpected_fall(&life, receipt.as_deref()) && state != "active";
        if !matches!(state.as_str(), "inactive" | "failed") {
            let result = unit_call_timeout("stop", &unit, &scope, remaining()?)?;
            if result.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(Pid2Error::runtime(format!("pid2-stop-refused: {unit}")));
            }
            if !preserve {
                program_state(routine, &unit, &scope, "Stopping", Some("stop-accepted"))?;
            }
            if !matches!(active_state(&unit, &scope)?.as_str(), "inactive" | "failed") {
                return Err(Pid2Error::hold(format!("pid2-stop-not-yet-inactive: {unit}")));
            }
        }
        if !preserve {
            program_state(routine, &unit, &scope, "Held", Some("stopped"))?;
        }
    }
    Ok(())
}

fn reconcile_stops(
    senses: &super::events::Senses,
    keys: &[super::events::DirtyKey],
) -> Result<(), Pid2Error> {
    use super::events::DirtyKey;
    let mut previous = (String::new(), String::new(), String::new());
    loop {
        let item: Option<(String, String, String, String, Option<String>)> = {
            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                .lock()
                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
            db.query_row("SELECT unit,scope,routine_id,life,last_receipt FROM pid2_programs WHERE desired='Stop' AND (unit,scope,routine_id)>(?1,?2,?3) ORDER BY unit,scope,routine_id LIMIT 1",params![previous.0,previous.1,previous.2],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(Pid2Error::from)?
        };
        let Some((unit, scope, routine, _, _)) = item else {
            break;
        };
        previous = (unit.clone(), scope.clone(), routine.clone());
        if !keys.iter().any(|key| match key {
            DirtyKey::All | DirtyKey::Startup => true,
            DirtyKey::Routine(id) => id == &routine,
            DirtyKey::Unit(s, u) | DirtyKey::Job(s, u) => s == &scope && u == &unit,
            DirtyKey::Sense(s) | DirtyKey::Unavailable(s) => s == &scope,
            _ => false,
        }) {
            continue;
        }
        let _guard = super::ACTION_LOCK
            .lock()
            .map_err(|_| Pid2Error::runtime("pid2-action-lock-poisoned"))?;
        let _process_guard = super::process_action_lock()?;
        let (desired, life, receipt) = program(&routine, &unit, &scope)?;
        if desired != "Stop" {
            continue;
        }
        let preserve = unexpected_fall(&life, receipt.as_deref());
        if life == "Failed" && !preserve {
            continue;
        }
        if !senses.online(&scope) {
            if life != "Stopping" && !preserve {
                program_state(
                    &routine,
                    &unit,
                    &scope,
                    "Held",
                    Some("pid2-systemd-sense-unavailable"),
                )?;
            }
            continue;
        }
        match unit_status(&unit, &scope) {
            Ok(status) => match status
                .pointer("/readback/active_state")
                .and_then(Value::as_str)
            {
                state if preserve && state != Some("active") => {}
                Some("inactive" | "failed") => {
                    program_state(&routine, &unit, &scope, "Held", Some("stopped"))?
                }
                Some(_) if life == "Stopping" && receipt.as_deref() == Some("stop-accepted") => {}
                Some(_) => match unit_call("stop", &unit, &scope) {
                    Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                        program_state(&routine, &unit, &scope, "Stopping", Some("stop-accepted"))?
                    }
                    Ok(_) => {
                        program_state(&routine, &unit, &scope, "Failed", Some("pid2-stop-refused"))?
                    }
                    Err(error) => program_state(&routine, &unit, &scope, "Failed", Some(error.as_str()))?,
                },
                None if life == "Stopping" => {}
                None => program_state(
                    &routine,
                    &unit,
                    &scope,
                    "Held",
                    Some("pid2-unit-state-unobserved"),
                )?,
            },
            Err(_) if life == "Stopping" || preserve => {}
            Err(error) => program_state(&routine, &unit, &scope, "Held", Some(error.as_str()))?,
        }
    }
    Ok(())
}

type LineKey = (String, String);

fn stage_dependencies(routine: &str, stage: &Value) -> HashSet<LineKey> {
    let mut out = HashSet::new();
    for key in ["needs", "until"] {
        for need in stage
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if is_hermes_need(need) {
                continue;
            }
            if let Some(line) = need.get("when_line").and_then(Value::as_str) {
                out.insert((routine.to_owned(), line.to_owned()));
            }
            if need.get("kind").and_then(Value::as_str) == Some("await-line") {
                if let Some(line) = need.get("line").and_then(Value::as_str) {
                    out.insert((
                        need.get("routine_id")
                            .and_then(Value::as_str)
                            .unwrap_or(routine)
                            .to_owned(),
                        line.to_owned(),
                    ));
                }
            }
            if need.get("kind").and_then(Value::as_str) == Some("await-owner") {
                if let Some(line) = need.get("line").and_then(Value::as_str) {
                    // An answer stored on this same line is an external input,
                    // not a recursive producer dependency.
                    if stage.get("line").and_then(Value::as_str) != Some(line) {
                        out.insert((routine.to_owned(), line.to_owned()));
                    }
                }
            }
        }
    }
    if let Some(line) = stage.pointer("/select/line").and_then(Value::as_str) {
        out.insert((routine.to_owned(), line.to_owned()));
    }
    for action in stage
        .get("actions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(line) = action.get("when_line").and_then(Value::as_str) {
            out.insert((routine.to_owned(), line.to_owned()));
        }
    }
    out
}

fn device_side_may_match(need: &Value, side: &super::events::DeviceState) -> bool {
    use super::events::DeviceState;
    match side {
        DeviceState::Unknown => true,
        DeviceState::Absent => false,
        DeviceState::Known { facts, connector } => {
            if need.get("kind").and_then(Value::as_str) == Some("observe") {
                let pattern = need
                    .get("pattern")
                    .and_then(Value::as_str)
                    .unwrap_or("*-HDMI-*");
                return connector.as_ref().is_none_or(|name| glob(pattern, name));
            }
            need.get("properties")
                .and_then(Value::as_object)
                .is_none_or(|wanted| {
                    wanted.iter().all(|(key, value)| {
                        match (facts.iter().find(|(name, _)| name == key), value.as_str()) {
                            (Some((_, actual)), Some(expected)) => actual == expected,
                            _ => true,
                        }
                    })
                })
        }
    }
}

fn positive_device_match(need: &Value, facts: &[(String, String)]) -> bool {
    need.get("kind").and_then(Value::as_str) == Some("await-device")
        && need.get("properties").and_then(Value::as_object).is_some_and(|wanted| {
            !wanted.is_empty() && wanted.iter().all(|(name, expected)| {
                expected.as_str().is_some_and(|expected| {
                    facts.iter().any(|(key, actual)| key == name && actual == expected)
                })
            })
        })
}

fn block_add_dependents(
    keys: &[super::events::DirtyKey],
    stages: &BTreeMap<LineKey, Value>,
    reverse: &HashMap<LineKey, HashSet<LineKey>>,
) -> HashMap<LineKey, String> {
    use super::events::{DeviceState, DirtyKey};
    let mut targets = HashMap::new();
    for key in keys {
        let DirtyKey::Device(subsystem, _, _, DeviceState::Known { facts, .. }, true) = key else {
            continue;
        };
        let property = |name: &str| {
            facts.iter().find_map(|(k, value)| (k == name).then_some(value.as_str()))
        };
        if subsystem != "block" || property("DEVTYPE") != Some("partition") {
            continue;
        }
        let (Some(major), Some(minor)) = (property("MAJOR"), property("MINOR")) else {
            continue;
        };
        let dev = format!("{major}:{minor}");
        if !real_device_number(&dev) {
            continue;
        }
        let mut selected = HashSet::new();
        let mut pending = VecDeque::new();
        for (line, stage) in stages {
            if stage.get("needs").and_then(Value::as_array).into_iter().flatten()
                .any(|need| positive_device_match(need, facts))
            {
                pending.push_back(line);
                selected.insert(line);
            }
        }
        // A bounded walk of declared edges; never leave the matching routine.
        while let Some(parent) = pending.pop_front() {
            for child in reverse.get(parent).into_iter().flatten().filter(|child| child.0 == parent.0) {
                if staff_mount_targets(&stages[child]).next().is_some() {
                    targets.entry(child.clone()).or_insert_with(|| dev.clone());
                }
                if selected.insert(child) {
                    pending.push_back(child);
                }
            }
        }
    }
    targets
}

struct NasLatch {
    line: LineKey,
    role: String,
    devpath: String,
    identity: String,
    known: bool,
    generation: Option<String>,
    vault: String,
}

fn select_nas_retries(
    keys: &[super::events::DirtyKey], stages: &BTreeMap<LineKey, Value>, mountinfo: &Path,
) -> Result<(HashSet<LineKey>, HashSet<LineKey>), Pid2Error> {
    use super::events::{DeviceState, DirtyKey};
    use crate::gate::keyman::{nas_key_generation_for_role, NasKeyGeneration};
    let mut retry = keys.iter().filter_map(|key| match key {
        DirtyKey::NasRetry(id, line) => Some((id.clone(), line.clone())),
        _ => None,
    }).filter(|line| stages.get(line).is_some_and(has_nas_attach)).collect::<HashSet<_>>();
    let latches = {
        let db = initialized_db()?;
        let mut query = db.prepare("SELECT routine_id,line,role,devpath,device_identity,key_generation_known,key_generation,vault_mount_identity FROM pid2_nas_key_latches")
            .map_err(Pid2Error::from)?;
        let rows = query.query_map([], |row| Ok(NasLatch {
            line: (row.get(0)?, row.get(1)?), role: row.get(2)?, devpath: row.get(3)?,
            identity: row.get(4)?, known: row.get(5)?, generation: row.get(6)?, vault: row.get(7)?,
        })).map_err(Pid2Error::from)?.collect::<Result<Vec<_>, _>>().map_err(Pid2Error::from)?;
        rows
    };
    let mut parked = HashSet::new();
    let keyman = keys.contains(&DirtyKey::Keyman);
    let vault = keys.iter().any(|key| matches!(key, DirtyKey::Mount(path) if path == Path::new("/vault")))
        .then(|| vault_mount_identity(mountinfo)).flatten();
    for latch in latches {
        let Some(stage) = stages.get(&latch.line).filter(|stage| has_nas_attach(stage)) else { continue };
        let block = keys.iter().any(|key| {
            let DirtyKey::Device(subsystem, path, _, after, added) = key else { return false };
            if subsystem != "block" || matches!(after, DeviceState::Absent) {
                return false;
            }
            let same_path = !latch.devpath.is_empty() && path == &latch.devpath;
            let DeviceState::Known { facts, .. } = after else { return *added && same_path };
            let matches_needs = nas_device_needs(stages, &latch.line.0, stage).iter()
                .any(|need| positive_device_match(need, facts));
            let replaced = block_identity(facts).is_some_and(|identity| identity != latch.identity);
            (same_path || matches_needs) && (*added || replaced)
        });
        let mut release = retry.contains(&latch.line) || block || vault.as_ref().is_some_and(|v| *v != latch.vault);
        if !release && keyman {
            let epoch = {
                let state = super::nas_key_writes();
                (state.in_flight == 0).then_some(state.epoch)
            };
            if let Some(epoch) = epoch {
                let generation = nas_key_generation_for_role(&latch.role);
                let state = super::nas_key_writes();
                release = state.in_flight == 0 && state.epoch == epoch
                    && matches!(generation, NasKeyGeneration::Observed(value) if !latch.known || value != latch.generation);
            }
        }
        if release {
            retry.insert(latch.line);
        } else {
            parked.insert(latch.line);
        }
    }
    if !retry.is_empty() {
        let mut db = initialized_db()?;
        let tx = db.transaction().map_err(Pid2Error::from)?;
        for (routine, line) in &retry {
            super::clear_nas_retry_line(&tx, routine, line)?;
        }
        tx.commit().map_err(Pid2Error::from)?;
    }
    Ok((retry, parked))
}

fn stage_matches(routine: &str, stage: &Value, key: &super::events::DirtyKey) -> bool {
    use super::events::DirtyKey;
    match key {
        DirtyKey::All | DirtyKey::Startup => return true,
        DirtyKey::Routine(id) => {
            return id == routine
                || stage_dependencies(routine, stage)
                    .iter()
                    .any(|(r, _)| r == id)
        }
        DirtyKey::Line(id, line) => {
            return (id == routine && stage.get("line").and_then(Value::as_str) == Some(line))
                || stage_dependencies(routine, stage).contains(&(id.clone(), line.clone()))
        }
        DirtyKey::WaitingLook(lines) => {
            return stage
                .get("line")
                .and_then(Value::as_str)
                .is_some_and(|line| lines.contains(&(routine.to_owned(), line.to_owned())))
                || stage_dependencies(routine, stage)
                    .iter()
                    .any(|line| lines.contains(line))
        }
        DirtyKey::Schedule => return false,
        DirtyKey::Hermes => return has_hermes_need(stage),
        _ => {}
    }
    for need in stage_needs(stage) {
        let kind = need.get("kind").and_then(Value::as_str).unwrap_or("");
        let matches = match key {
            DirtyKey::Netns(name) => {
                kind == "await-netns" && need.get("name").and_then(Value::as_str) == Some(name)
            }
            DirtyKey::Link(ns, link) => {
                kind == "observe-link"
                    && need.get("netns").and_then(Value::as_str) == Some(ns)
                    && need.get("link").and_then(Value::as_str) == Some(link)
            }
            DirtyKey::File(path) => {
                kind == "observe-file"
                    && need.get("fields").is_none_or(Value::is_null)
                    && need
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p) == path)
            }
            DirtyKey::Dir(path) => {
                kind == "observe-dir"
                    && need
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p) == path)
            }
            DirtyKey::Kanban(home) => {
                kind == "observe-kanban"
                    && need
                        .get("home")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p) == home)
            }
            DirtyKey::Mount(path) => {
                kind == "await-mount"
                    && need
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p) == path)
            }
            DirtyKey::Device(subsystem, device, before, after, _) => {
                if kind == "observe-connector" {
                    subsystem == "drm"
                } else if kind == "observe" {
                    subsystem == "drm"
                        && (device_side_may_match(need, before)
                            || device_side_may_match(need, after))
                } else if kind == "await-device" {
                    let properties = need.get("properties");
                    let same = properties
                        .and_then(|p| p.get("SUBSYSTEM"))
                        .and_then(Value::as_str)
                        .is_none_or(|v| v == subsystem);
                    let path = properties
                        .and_then(|p| p.get("DEVPATH"))
                        .and_then(Value::as_str);
                    same && (device.is_empty()
                        || path.is_none_or(|v| {
                            Path::new(v).starts_with(device) || Path::new(device).starts_with(v)
                        }))
                        && (device_side_may_match(need, before)
                            || device_side_may_match(need, after))
                } else if kind == "observe-block-removed" {
                    subsystem == "block"
                        && matches!(after, super::events::DeviceState::Absent)
                        && device_side_may_match(need, before)
                } else {
                    false
                }
            }
            DirtyKey::Unit(scope, unit) => {
                need.get("unit").and_then(Value::as_str) == Some(unit)
                    && ((kind == "await-ready" && unit_scope(unit).is_ok_and(|s| s == *scope))
                        || (kind == "observe-unit"
                            && need
                                .get("scope")
                                .and_then(Value::as_str)
                                .unwrap_or("system")
                                == scope))
            }
            DirtyKey::Sense(scope) | DirtyKey::Offline(scope) | DirtyKey::Unavailable(scope) => {
                match scope.as_str() {
                    "mount" => kind == "await-mount",
                    "udev" => {
                        kind == "await-device"
                            || kind == "observe"
                            || kind == "observe-block-removed"
                            || kind == "observe-connector"
                    }
                    "netns" => kind == "await-netns",
                    "link" => kind == "observe-link",
                    "file" => kind == "observe-file",
                    "dir" => kind == "observe-dir",
                    "system" | "owner" => {
                        (kind == "await-ready"
                            && need
                                .get("unit")
                                .and_then(Value::as_str)
                                .is_some_and(|u| unit_scope(u).is_ok_and(|s| s == *scope)))
                            || (kind == "observe-unit"
                                && need
                                    .get("scope")
                                    .and_then(Value::as_str)
                                    .unwrap_or("system")
                                    == scope)
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        if matches {
            return true;
        }
    }
    for action in stage
        .get("actions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = action.get("unit").and_then(Value::as_str) {
            if match key {
                DirtyKey::Unit(scope, unit) | DirtyKey::Job(scope, unit) => {
                    unit == name && unit_scope(name).is_ok_and(|s| s == *scope)
                }
                DirtyKey::Sense(scope) | DirtyKey::Unavailable(scope) => {
                    unit_scope(name).is_ok_and(|s| s == *scope)
                }
                _ => false,
            } {
                return true;
            }
        }
    }
    false
}

fn line_snapshot(
    routine: &str,
    name: &str,
) -> Result<Option<(Option<String>, String, Option<String>)>, Pid2Error> {
    let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
        .lock()
        .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
    db.query_row(
        "SELECT value,state,reason FROM pid2_lines WHERE routine_id=?1 AND line=?2",
        params![routine, name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(Pid2Error::from)
}

pub(super) fn reconcile(
    senses: &super::events::Senses,
    keys: Vec<super::events::DirtyKey>,
) -> Result<(), Pid2Error> {
    reconcile_with_mounts(
        senses, keys, Path::new("/proc/self/mountinfo"), Path::new("/sys/dev/block"),
    )
}

fn reconcile_with_mounts(
    senses: &super::events::Senses,
    keys: Vec<super::events::DirtyKey>,
    mountinfo: &Path,
    sys_dev_block: &Path,
) -> Result<(), Pid2Error> {
    use super::events::DirtyKey;
    let _walk = super::walk_lock()?;
    reconcile_stops(senses, &keys)?;
    let registrations: Vec<(String, Vec<u8>)> = {
        let db = initialized_db()?;
        let mut q=db.prepare("SELECT routine_id,envelope FROM pid2_registrations WHERE enabled=1 ORDER BY routine_id").map_err(Pid2Error::from)?;
        let rows = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(Pid2Error::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Pid2Error::from)?;
        rows
    };
    let mut stages = BTreeMap::<LineKey, Value>::new();
    let mut reverse = HashMap::<LineKey, HashSet<LineKey>>::new();
    let mut latches = HashMap::new();
    for (routine, raw) in registrations {
        let envelope: Value = serde_json::from_slice(&raw).map_err(|e| Pid2Error::storage(e.to_string()))?;
        // Multiple actions naming the same unit in a routine share one program row.
        let units: HashSet<_> = latching_units(&envelope).map(str::to_owned).collect();
        if !units.is_empty() {
            latches.insert(routine.clone(), units);
        }
        for stage in envelope
            .pointer("/routine/stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = stage.get("line").and_then(Value::as_str) else {
                continue;
            };
            let line = (routine.clone(), name.to_owned());
            for dependency in stage_dependencies(&routine, stage) {
                reverse.entry(dependency).or_default().insert(line.clone());
            }
            stages.insert(line, stage.clone());
        }
    }
    let (nas_retries, nas_parked) = select_nas_retries(&keys, &stages, mountinfo)?;
    // Hermes changes, and the waiting fire's exact line look, are observations.
    // A Line key for such a producer must not also select its action consumers.
    let inputs: Vec<_> = keys
        .iter()
        .map(|key| {
            let look = match key {
                DirtyKey::Line(id, name) => stages
                    .get(&(id.clone(), name.clone()))
                    .is_some_and(has_hermes_need),
                _ => false,
            };
            let observation = look || *key == DirtyKey::Hermes;
            (key, look, observation)
        })
        .collect();
    let mut queued: HashSet<_> = nas_retries.iter().filter(|line| stages.contains_key(*line)).cloned().collect();
    let mut retry = queued.clone();
    let mut actionable = queued.clone();
    for (line, stage) in &stages {
        for &(key, look, observation) in &inputs {
            if look && !matches!(key,DirtyKey::Line(id,name) if id==&line.0 && name==&line.1) {
                continue;
            }
            let hermes_wait_look = match key {
                DirtyKey::WaitingLook(lines) if lines.contains(line) => has_hermes_need(stage),
                DirtyKey::WaitingLook(lines) => {
                    if stage_dependencies(&line.0, stage)
                        .iter()
                        .filter(|dep| lines.contains(*dep))
                        .all(|dep| stages.get(dep).is_some_and(has_hermes_need))
                    {
                        continue;
                    }
                    false
                }
                _ => false,
            };
            if let DirtyKey::Device(
                subsystem,
                devpath,
                before,
                super::events::DeviceState::Absent,
                _,
            ) = key
            {
                if subsystem == "block" {
                    for (index, need) in stage
                        .get("needs")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .enumerate()
                    {
                        if need.get("kind").and_then(Value::as_str) == Some("observe-block-removed")
                            && device_side_may_match(need, before)
                        {
                            let db = crate::stats::open_db().map_err(|error| Pid2Error::storage(String::from(error)))?
                                .lock()
                                .map_err(|_| Pid2Error::storage("pid2-database-lock-poisoned"))?;
                            // Sequences need uniqueness only among live rows: reset, changed registration, and disable also clear dependent route-step tokens.
                            db.execute("INSERT INTO pid2_block_removals(routine_id,line,need_index,devpath,removal_seq) VALUES(?1,?2,?3,?4,(SELECT COALESCE(MAX(removal_seq),0)+1 FROM pid2_block_removals)) ON CONFLICT(routine_id,line,need_index) DO UPDATE SET devpath=excluded.devpath,removal_seq=excluded.removal_seq",params![line.0,line.1,index as i64,devpath]).map_err(Pid2Error::from)?;
                        }
                    }
                }
            }
            if stage_matches(&line.0, stage, key) {
                queued.insert(line.clone());
                if !observation && !hermes_wait_look {
                    actionable.insert(line.clone());
                    if !matches!(
                        key,
                        DirtyKey::Startup
                            | DirtyKey::Offline(_)
                            | DirtyKey::Unavailable(_)
                            | DirtyKey::Job(_, _)
                            | DirtyKey::Schedule
                            | DirtyKey::WaitingLook(_)
                    ) {
                        retry.insert(line.clone());
                    }
                }
            }
        }
    }
    let mounts = MountBacking { mountinfo, sys_dev_block };
    let mut block_add = HashMap::new();
    for (line, dev) in block_add_dependents(&keys, &stages, &reverse) {
        if !held(&line.0)?
            && staff_completed(&line.0, &line.1)?
            && staff_mount_targets(&stages[&line])
                .any(|path| mounts.mount_dm_backing_dead_for_device(path, &dev))
        {
            block_add.insert(line, dev);
        }
    }
    queued.extend(block_add.keys().cloned());
    actionable.extend(block_add.keys().cloned());
    // Refresh selected producers before selected consumers. Persisted line
    // values can predate this wake, particularly on the startup full walk.
    // Fail closed on a cycle rather than act on those stale values.
    let mut pending = queued.clone();
    let mut queue = VecDeque::new();
    while !pending.is_empty() {
        let next = stages
            .iter()
            .find_map(|(line, stage)| {
                if !pending.contains(line) {
                    return None;
                }
                if stage_dependencies(&line.0, stage)
                    .iter()
                    .any(|parent| pending.contains(parent))
                {
                    None
                } else {
                    Some(line.clone())
                }
            })
            .ok_or_else(|| Pid2Error::hold("pid2-dependency-cycle"))?;
        pending.remove(&next);
        queue.push_back(next);
    }
    let mut visiting = Visiting {
        active: HashSet::new(),
        attempted: HashSet::new(),
        retry,
        latching_units: latches,
        block_add,
        mounts,
        stages: &stages,
        nas_parked,
    };
    let mut remaining = stages.len().saturating_mul(64).max(1);
    while let Some(line) = queue.pop_front() {
        queued.remove(&line);
        if remaining == 0 {
            return Err(Pid2Error::runtime("pid2-reconcile-iteration-limit"));
        }
        remaining -= 1;
        let Some(item) = stages.get(&line) else {
            continue;
        };
        let observe_only = !actionable.contains(&line);
        let before = line_snapshot(&line.0, &line.1)?;
        if let Err(error) = stage(&line.0, item, senses, &mut visiting, observe_only) {
            write_line(&line.0, &line.1, None, "Held", Some(error.as_str()))?;
        }
        let after = line_snapshot(&line.0, &line.1)?;
        if before != after && !observe_only && !nas_retries.contains(&line) {
            // A changed result dirties its consumers, not its own input.  A
            // second visit to this line requires a new key that it names.
            if let Some(children) = reverse.get(&line) {
                let mut children: Vec<_> = children.iter().collect();
                children.sort();
                for child in children {
                    actionable.insert(child.clone());
                    if visiting.retry.contains(&line) {
                        visiting.retry.insert(child.clone());
                    }
                    if queued.insert(child.clone()) {
                        queue.push_back(child.clone());
                    }
                }
            }
        }
    }
    Ok(())
}
