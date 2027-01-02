use crate::shared::config;
use crate::stats::indicators::unit_state;
use serde_json::{json, Value};

const HEALTH_DOOR: &str = "/api/v1/appliance/appliance-health-report/read-the-appliance-health-report-of-profile-presence";

pub fn read_json() -> Result<Value, String> {
    let profile = config::carapace().is_object();
    let (primed, failed_units) = unit_state::health_snapshot();
    #[cfg(leaf_pid2)]
    let (programs, holds, senses) = crate::pid2::health_rollup().map_err(String::from)?;
    #[cfg(not(leaf_pid2))]
    let (programs, holds, senses) = (Vec::<Value>::new(), Vec::<Value>::new(), Vec::<String>::new());

    let fault = if !profile {
        Some("appliance-profile-missing".to_owned())
    } else if let Some(unit) = failed_units.first() {
        Some(format!("unit:{unit}"))
    } else {
        programs.first().and_then(|program| program["unit"].as_str())
            .map(|unit| format!("pid2-program:{unit}"))
    };
    let degraded = if !primed {
        Some("unit-subscription-unprimed".to_owned())
    } else if let Some(hold) = holds.iter().find(|hold| hold["lawful"].as_bool() == Some(false)) {
        hold["routine_id"].as_str().map(|id| format!("pid2-routine:{id}"))
    } else {
        senses.first().map(|sense| format!("pid2-sense:{sense}"))
    };
    let (ok, verdict, signal) = match (fault, degraded) {
        (Some(signal), _) => (false, "faulted", Some(signal)),
        (_, Some(signal)) => (true, "degraded", Some(signal)),
        _ => (true, "healthy", None),
    };
    Ok(json!({
        "schema": "caduceus.health.v1",
        "profilePresent": profile,
        "privateLandOrgansExposed": false,
        "ok": ok,
        "verdict": verdict,
        "first_missing_signal": signal,
        "primed": primed,
        "failed_units": failed_units,
        "failed_pid2_programs": programs,
        "held_routines": holds,
        "offline_senses": senses
    }))
}

pub fn show() -> i32 {
    let answer = crate::cli::cli_staff::exchange_unix(
        "POST", HEALTH_DOOR, b"{}", std::time::Duration::from_secs(3),
        1024 * 1024, &mut false,
    );
    match answer {
        Ok((_, bytes)) => {
            let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
                eprintln!("caduceus-health-read-failed: invalid daemon reply");
                return 1;
            };
            let (noun, verb) = HEALTH_DOOR.trim_start_matches("/api/v1/").rsplit_once('/').expect("health door has a noun and verb");
            if value["schema"].as_str() != Some("caduceus.staff.receipt.v1")
                || value.pointer("/stop/noun").and_then(Value::as_str) != Some(noun)
                || value.pointer("/stop/verb").and_then(Value::as_str) != Some(verb)
            {
                eprintln!("caduceus-health-read-failed: {}", value["first_missing_signal"].as_str().unwrap_or("invalid daemon reply"));
                return 1;
            }
            let Some(verdict @ ("healthy" | "degraded" | "faulted")) = value["verdict"].as_str() else {
                eprintln!("caduceus-health-read-failed: {}", value["error"].as_str().unwrap_or("missing verdict"));
                return 1;
            };
            println!("schema=caduceus.health.v1");
            println!("profile_present={}", value["profilePresent"]);
            println!("private_land_organs_exposed=false");
            println!("ok={}", value["ok"]);
            println!("verdict={verdict}");
            println!("first_missing_signal={}", value["first_missing_signal"].as_str().unwrap_or("null"));
            i32::from(value["ok"].as_bool() != Some(true))
        }
        Err(error) => {
            eprintln!("caduceus-health-read-failed: {}", error.signal());
            1
        }
    }
}
