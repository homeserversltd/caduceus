use crate::shared::hyalos::TailFilters;
use crate::cli::{usage_refusal, walk_flags, CliWord};
use crate::shared::{hyalos, policy};
use crate::routes::log_support::{hand, stamp_refusal, LOG_CLEAR_PATH, LOG_LEVEL_READ_PATH, LOG_LEVEL_SET_PATH};
use serde_json::{json, Value};

const REFLECT_FLAGS: &[(&str, &str)] = &[
    ("--body-id", "body_id"), ("--world", "world"), ("--level", "level"),
    ("--correlation-id", "correlation_id"), ("--session-id", "session_id"),
    ("--work-id", "work_id"), ("--review-id", "review_id"), ("--strike-id", "strike_id"),
];
const TAIL_FLAGS: &[&str] = &["--kind", "--organ", "--world", "--correlation-id", "--level", "--ok"];
const CLEAR_FLAGS: &[&str] = &["--kind", "--verb"];

pub fn command(args: &[String]) -> i32 {
    let Some((verb, rest)) = args.split_first().filter(|(verb, _)| {
        matches!(verb.as_str(), "clear" | "level" | "reflect" | "append" | "tail")
    }) else {
        return usage_refusal("caduceus-hyalos-command-invalid", &["hyalos"], &[], "unknown-command", json!({}));
    };
    let refuse = |signal, reason, flags: &[&str]| {
        usage_refusal(signal, &["hyalos", verb], &[], reason, json!({"declared_flags": flags}))
    };
    // Parse the hand before either the policy check or a backend crossing.
    let rest_no_options = if rest.first().is_some_and(|word| word == "--") { &rest[1..] } else { rest };
    let runtime_refusal = |signal: &str, attempted| {
        let mut receipt = hyalos::door_error(signal);
        receipt["next_commands"] = json!([format!("caduceus hyalos {verb} --help")]);
        println!("{}", stamp_refusal(verb, receipt, attempted));
        1
    };
    let authorize = || match policy::allows_command(&format!("hyalos {verb}")) {
        Ok(true) => Ok(()),
        Ok(false) => Err(refuse("caduceus-public-action-not-allowed", "not-callable", &[])),
        Err(err) => Err(runtime_refusal(&err, Some(false)))
    };
    let result = match verb.as_str() {
        "clear" => {
            let body = match clear_args(rest) {
                Ok(body) => body,
                Err(reason) => return refuse(hyalos::CLEAR_INVALID, reason, CLEAR_FLAGS),
            };
            if let Err(code) = authorize() { return code; }
            return hand::command("clear", "POST", LOG_CLEAR_PATH, Ok(body), true);
        }
        "level" => {
            if rest_no_options.is_empty() {
                if let Err(code) = authorize() { return code; }
                return hand::command("level", "POST", LOG_LEVEL_READ_PATH, Ok(json!({})), false);
            }
            let [level] = rest_no_options else { return refuse(hyalos::LEVEL_INVALID, "extra-argument", &[]); };
            let Ok(level) = level.parse::<i64>() else { return refuse(hyalos::LEVEL_INVALID, "invalid-number", &[]); };
            if let Err(code) = authorize() { return code; }
            return hand::command("level", "POST", LOG_LEVEL_SET_PATH, Ok(json!({"level": level})), true);
        }
        "reflect" => {
            let valued: Vec<_> = ["--ok", "--payload"].into_iter().chain(REFLECT_FLAGS.iter().map(|(flag, _)| *flag)).collect();
            let words = match walk_flags(rest, &["--debug"], &valued) {
                Ok(words) => words,
                Err((_, reason)) => return refuse("caduceus-cli-arguments-invalid", reason, &valued),
            };
            let [(_, CliWord::Positional(organ)), (_, CliWord::Positional(kind)),
                (_, CliWord::Positional(message)), options @ ..] = words.as_slice() else {
                return refuse("caduceus-cli-arguments-invalid", "missing-argument", &valued);
            };
            let mut value = json!({
                "organ": organ, "kind": kind, "message": message,
                "ok": flag_value(options, "--ok") != Some("false"),
                "attributes_redacted": flag_value(options, "--payload")
                    .and_then(|text| serde_json::from_str::<Value>(text).ok()).unwrap_or_else(|| json!({})),
            });
            for (flag, field) in REFLECT_FLAGS {
                if let Some(item) = flag_value(options, flag) { value[field] = json!(item); }
            }
            if options.iter().any(|(_, word)| matches!(word, CliWord::Flag("--debug", None))) {
                value["debug"] = json!(true);
            }
            if let Err(code) = authorize() { return code; }
            hyalos::reflect_json(value)
        }
        "append" => {
            let [event] = rest_no_options else {
                return refuse("hyalos-channel-event-invalid", "invalid-arguments", &[]);
            };
            let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(event) else {
                return refuse("hyalos-channel-event-invalid", "invalid-json-object", &[]);
            };
            if let Err(code) = authorize() { return code; }
            hyalos::append_json(value)
        }
        "tail" => {
            let filters = match parse_tail_filters(rest) {
                Ok(filters) => filters,
                Err(reason) => return refuse("hyalos-tail-count-invalid", reason, TAIL_FLAGS),
            };
            if let Err(code) = authorize() { return code; }
            hyalos::tail_json(filters)
        }
        _ => unreachable!(),
    };
    match result {
        Ok(value) => {
            let failed = verb == "reflect" && (value["ok"] == false || value["stored"] == "failed");
            println!("{value}");
            i32::from(failed)
        }
        Err(err) => runtime_refusal(&format!("caduceus-hyalos-failed: {err}"), None)
    }
}

pub fn reflect_json(value: Value) -> Result<Value, String> {
    hyalos::reflect_json(value).map_err(String::from)
}

pub fn append_json(value: Value) -> Result<Value, String> {
    hyalos::append_json(value).map_err(String::from)
}

pub fn tail_json(filters: TailFilters) -> Result<Value, String> {
    hyalos::tail_json(filters).map_err(String::from)
}

fn clear_args(args: &[String]) -> Result<Value, &'static str> {
    let words = walk_flags(args, &[], CLEAR_FLAGS).map_err(|(_, reason)| reason)?;
    if words.is_empty() { return Ok(json!({})); }
    match (words.len(), flag_value(&words, "--kind"), flag_value(&words, "--verb")) {
        (2, Some(kind), Some(verb)) => Ok(json!({"kind": kind, "verb": verb})),
        _ => Err("invalid-clear-filter"),
    }
}

fn parse_tail_filters(args: &[String]) -> Result<TailFilters, &'static str> {
    let words = walk_flags(args, &[], TAIL_FLAGS).map_err(|(_, reason)| reason)?;
    let count = words.first().and_then(|(_, word)| word.positional()).map(str::parse::<usize>)
        .transpose().map_err(|_| "invalid-number")?.unwrap_or(20);
    Ok(TailFilters {
        count,
        kind: flag_value(&words, "--kind").map(str::to_string),
        organ: flag_value(&words, "--organ").map(str::to_string),
        world: flag_value(&words, "--world").map(str::to_string),
        correlation_id: flag_value(&words, "--correlation-id").map(str::to_string),
        level: flag_value(&words, "--level").map(str::to_string),
        ok: flag_value(&words, "--ok").map(|value| value != "false"),
    })
}

fn flag_value<'a>(words: &[(usize, CliWord<'a>)], flag: &str) -> Option<&'a str> {
    words.iter().find_map(|(_, word)| match word {
        CliWord::Flag(name, value) if *name == flag => *value,
        _ => None,
    })
}
