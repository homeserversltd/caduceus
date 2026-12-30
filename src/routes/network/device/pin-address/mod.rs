// DHCP staff command, crossed through its stops network/dhcp/*.
use serde_json::{json, Map, Value};

const ROUTE_INVALID: &str = "caduceus-dhcp-route-invalid";
const REQUEST_INVALID: &str = "caduceus-dhcp-request-invalid";

fn cross(stop: &str, input: Map<String, Value>) -> Result<Value, Value> {
    match crate::gate::snake::crossing_path_receipt(stop, &Value::Object(input)) {
        Ok(receipt) if crate::gate::receipt_succeeded(&receipt) => Ok(receipt),
        Ok(receipt) => Err(receipt),
        Err(error) => Err(Value::String(error.into())),
    }
}

fn request(args: &[String]) -> Result<(&'static str, Map<String, Value>), &'static str> {
    let Some(first) = args.first() else {
        return Err("caduceus-network-dhcp-command-missing");
    };
    let mut input = Map::new();
    match first.as_str() {
        "config" if args.len() == 1 => Ok(("network/dhcp/config", Map::new())),
        "validate" if args.len() == 1 => Ok(("network/dhcp/validate", Map::new())),
        "boundary" if args.len() == 1 || (args.len() == 2 && args[1] == "show") => {
            Ok(("network/kea-dhcp/read-the-pool-boundary-of-the-kea-dhcp4-subnet", Map::new()))
        }
        "add-reservation" if args.len() >= 2 && !args[1].starts_with('-') => {
            input.insert("hw_address".into(), json!(args[1]));
            for (_, word) in crate::cli::walk_flags(&args[2..], &[], &["--ip-address", "--hostname"])
                .map_err(|_| ROUTE_INVALID)?
            {
                let (key, value) = match word {
                    crate::cli::CliWord::Flag("--ip-address", Some(value)) => ("ip_address", value),
                    crate::cli::CliWord::Flag("--hostname", Some(value)) => ("hostname", value),
                    _ => return Err(ROUTE_INVALID),
                };
                input.insert(key.into(), json!(value));
            }
            Ok(("network/kea-dhcp/add-one-reservation-by-its-mac-with-its-ip-and-hostname", input))
        }
        "remove-reservation" if args.len() == 2 && !args[1].starts_with('-') => {
            input.insert("identifier".into(), json!(args[1]));
            Ok(("network/kea-dhcp/remove-one-reservation-by-its-identifier", input))
        }
        "update-reservation-ip" if args.len() == 3 && !args[1].starts_with('-') && !args[2].starts_with('-') => {
            input.insert("identifier".into(), json!(args[1]));
            input.insert("new_ip".into(), json!(args[2]));
            Ok(("network/kea-dhcp/set-the-ip-of-one-reservation-by-its-identifier", input))
        }
        "update-pool-boundary" if args.len() == 2 => {
            let boundary: i64 = args[1].parse().map_err(|_| REQUEST_INVALID)?;
            input.insert("max_reservations".into(), json!(boundary));
            Ok(("network/kea-dhcp/set-the-max-reservations-of-the-kea-dhcp4-pool-boundary", input))
        }
        _ => Err(ROUTE_INVALID),
    }
}
pub fn invoke(args: &[String]) -> Result<Value, Value> {
    let (stop, input) = request(args).map_err(Value::from)?;
    cross(stop, input)
}
pub fn command(args: &[String]) -> i32 {
    let (stop, input) = match request(args) {
        Ok(request) => request,
        Err(signal) => return crate::cli::usage_refusal(signal, &["network", "dhcp"], &[],
            "invalid-arguments", json!({})),
    };
    match cross(stop, input) {
        Ok(v) => {
            let output = match serde_json::to_string_pretty(&v) {
                Ok(output) => output,
                Err(_) => {
                    eprintln!("caduceus-dhcp-receipt-serialization-failed");
                    return 1;
                }
            };
            println!("{output}");
            0
        }
        Err(e) => {
            if let Some(error) = e.as_str() {
                eprintln!("{error}");
            } else {
                eprintln!("{e}");
            }
            1
        }
    }
}
