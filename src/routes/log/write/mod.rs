use crate::shared::hyalos::TailFilters;
use crate::error::CaduceusError;
use crate::shared::{hyalos, policy};
use crate::routes::log_support::{hand, LOG_CLEAR_PATH, LOG_LEVEL_READ_PATH, LOG_LEVEL_SET_PATH};
use serde_json::{json, Value};

pub fn command(args: &[String]) -> i32 {
    let command = match args {
        [verb, ..] => format!("hyalos {verb}"),
        [] => "hyalos".to_string(),
    };
    match policy::allows_command(&command) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("caduceus-public-action-not-allowed");
            return 2;
        }
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    }

    match args {
        [verb, rest @ ..] if verb == "clear" => {
            return hand::command("clear", "POST", LOG_CLEAR_PATH, clear_args(rest), true);
        }
        [verb] if verb == "level" => {
            return hand::command("level", "POST", LOG_LEVEL_READ_PATH, Ok(json!({})), false);
        }
        [verb, rest @ ..] if verb == "level" => {
            return hand::command("level", "POST", LOG_LEVEL_SET_PATH, level_args(rest), true);
        }
        _ => {}
    }

    let result = match args {
        [verb, organ, kind, message, rest @ ..] if verb == "reflect" => {
            let mut value = json!({
                "organ": organ,
                "kind": kind,
                "message": message,
                "ok": option_value(rest, "--ok").map(|value| value != "false").unwrap_or(true),
                "attributes_redacted": option_json(rest, "--payload").unwrap_or_else(|| json!({}))
            });
            let fields = [
                ("--body-id", "body_id"),
                ("--world", "world"),
                ("--level", "level"),
                ("--correlation-id", "correlation_id"),
                ("--session-id", "session_id"),
                ("--work-id", "work_id"),
                ("--review-id", "review_id"),
                ("--strike-id", "strike_id"),
            ];
            for (flag, field) in fields {
                if let Some(item) = option_value(rest, flag) {
                    value[field] = json!(item);
                }
            }
            // A string supplied to a valued option is not the debug switch.
            let mut args = rest.iter();
            while let Some(arg) = args.next() {
                if arg == "--debug" {
                    value["debug"] = json!(true);
                    break;
                }
                if matches!(arg.as_str(), "--ok" | "--payload") || fields.iter().any(|(flag, _)| arg == flag) {
                    args.next();
                }
            }
            hyalos::reflect_json(value)
        }
        [verb, event] if verb == "append" => serde_json::from_str::<Value>(event)
            .map_err(|err| CaduceusError::bad_request("hyalos-channel-event-invalid")
                .with_wire_message(format!("hyalos-channel-event-invalid: {err}")))
            .and_then(hyalos::append_json),
        [verb, rest @ ..] if verb == "tail" => parse_tail_filters(rest)
            .map_err(legacy_hyalos_error)
            .and_then(hyalos::tail_json),
        _ => Err(CaduceusError::bad_request("caduceus-hyalos-command-invalid")),
    };

    match result {
        Ok(value) => {
            let output = match serde_json::to_string_pretty(&value) {
                Ok(output) => output,
                Err(_) => {
                    eprintln!("caduceus-hyalos-receipt-serialization-failed");
                    return 1;
                }
            };
            println!("{output}");
            0
        }
        Err(err) => {
            eprintln!("caduceus-hyalos-failed: {err}");
            1
        }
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

fn legacy_hyalos_error(message: String) -> CaduceusError {
    let signal = message.split_once(": ").map_or(message.as_str(), |(signal, _)| signal);
    CaduceusError::refusal(axum::http::StatusCode::BAD_REQUEST, signal.to_owned())
        .with_wire_message(message)
}

fn clear_args(args: &[String]) -> Result<Value, &'static str> {
    match args {
        [] => Ok(json!({})),
        [first, a, second, b] if first == "--kind" && second == "--verb" => {
            Ok(json!({"kind": a, "verb": b}))
        }
        [first, a, second, b] if first == "--verb" && second == "--kind" => {
            Ok(json!({"kind": b, "verb": a}))
        }
        _ => Err(hyalos::CLEAR_INVALID),
    }
}

fn level_args(args: &[String]) -> Result<Value, &'static str> {
    match args {
        [level] => {
            let level = level.parse::<i64>().map_err(|_| hyalos::LEVEL_INVALID)?;
            Ok(json!({"level": level}))
        }
        _ => Err(hyalos::LEVEL_INVALID),
    }
}

fn parse_tail_filters(args: &[String]) -> Result<TailFilters, String> {
    let count = args.first().filter(|value| !value.starts_with("--"))
        .map(|value| value.parse::<usize>()).transpose()
        .map_err(|err| format!("hyalos-tail-count-invalid: {err}"))?
        .unwrap_or(20);
    Ok(TailFilters {
        count,
        kind: option_value(args, "--kind").map(str::to_string),
        organ: option_value(args, "--organ").map(str::to_string),
        world: option_value(args, "--world").map(str::to_string),
        correlation_id: option_value(args, "--correlation-id").map(str::to_string),
        level: option_value(args, "--level").map(str::to_string),
        ok: option_value(args, "--ok").map(|value| value != "false"),
    })
}

fn option_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|value| value == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn option_json(args: &[String], name: &str) -> Option<Value> {
    option_value(args, name).and_then(|value| serde_json::from_str(value).ok())
}
