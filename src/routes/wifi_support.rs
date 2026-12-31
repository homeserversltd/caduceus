use crate::protocol::receipt_fields::ReceiptFields;
use axum::{http::StatusCode, Json};
use serde_json::{json, Value};
use std::{
    env,
    io::Read,
    net::{IpAddr, Ipv4Addr},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const SCHEMA: &str = "caduceus.staff.v1";
const MAX_FIELD: usize = 128;
const MAX_DNS: usize = 256;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
pub async fn execute(
    command: &'static str,
    action: &'static str,
    body: Value,
    declaration: &str,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let Some(object) = body.as_object() else {
        return refuse(command, "wifi-body-not-object");
    };
    if object.contains_key("action") {
        return refuse(command, "wifi-client-action-forbidden");
    };
    let plan = match build_plan(action, object, command) {
        Ok(v) => v,
        Err(e) => return refuse(command, e),
    };
    let allowed = match crate::shared::policy::allows_command(command) {
        Ok(v) => v,
        Err(_) => return refuse(command, "caduceus-carapace-desync"),
    };
    if !allowed {
        return refuse(command, "caduceus-command-not-allowed");
    };
    let declaration_value: Value = match serde_json::from_str(declaration) {
        Ok(v) => v,
        Err(_) => return refuse(command, "wifi-route-declaration-invalid"),
    };
    let route = declaration_value
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(command);
    let intent_id = format!(
        "wifi-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        action
    );
    let envelope = json!({
        "schema": SCHEMA,
        "intent_id": intent_id,
        "transition": action,
        "version": env!("CARGO_PKG_VERSION"),
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "origin_of_intent": route,
    });
    let mut receipt = match crate::gate::receive(
        envelope,
        declaration_value
            .get("serve")
            .and_then(Value::as_array)
            .map_or(&[] as &[Value], Vec::as_slice),
        &declaration_value,
        false,
    ) {
        Ok(v) => v,
        Err(e) => return refuse(command, e),
    };
    let mutation = matches!(&plan, Plan::Mutation(_, _));
    let mut stop_refusal = None;
    let (success, result, failure) = match plan {
        Plan::Read(args) => {
            let result = crate::gate::blocking_task(command, move || run_readonly_nmcli(&args))
                .await
                .map_err(|(status, Json(body))| (status, Json(serde_json::json!(body))))?;
            match result {
                Ok((stdout, _)) => (true, Some(parse_result(action, &stdout)), None),
                Err(error) => (false, None, Some(error)),
            }
        }
        Plan::Mutation(stop_path, payload) => {
            let result = crate::gate::blocking_task(command, move || {
                crate::gate::snake::crossing_path_receipt(stop_path, &payload)
            })
            .await
            .map_err(|(status, Json(body))| (status, Json(serde_json::json!(body))))?;
            match result {
                Ok(mut receipt_payload) => {
                    if let Some(answer) = receipt_payload.as_object_mut().filter(|answer| !shared_staff_receipt(answer)) {
                        if let Some(canonical_signal) = answer.remove("first_missing_signal") {
                            answer.insert("firstMissingSignal".into(), canonical_signal);
                        }
                    }
                    let success = crate::gate::receipt_succeeded(&receipt_payload);
                    if let Some(answer) = receipt_payload.as_object_mut().filter(|_| success) {
                        // Check every door-owned key before adding any of them.
                        let status = if ["route", "mutationPerformed", "planned", "result"]
                            .into_iter()
                            .any(|key| answer.contains_key(key)) || answer.contains_key("mutation_performed")
                        {
                            crate::protocol::receipt_fields::record_door_refusal(answer, "caduceus-wifi-door-words-collision");
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            answer.insert("route".into(), json!(route));
                            let key = if shared_staff_receipt(answer) { "mutation_performed" } else { "mutationPerformed" };
                            answer.insert(key.into(), Value::Bool(true));
                            answer.insert("planned".into(), Value::Bool(false));
                            answer.insert("result".into(), json!({"action": action, "completed": true}));
                            StatusCode::OK
                        };
                        return Ok((status, Json(receipt_payload)));
                    }
                    let failure = receipt_payload
                        .receipt_signal()
                        .unwrap_or("wifi-band-failed")
                        .to_string();
                    stop_refusal = Some(receipt_payload);
                    (false, None, Some(failure))
                }
                Err(error) => (false, None, Some(error.into())),
            }
        }
    };
    if let Some(stop) = stop_refusal {
        let mut answer = match stop {
            Value::Object(map) => map,
            other => {
                let mut map = serde_json::Map::new();
                map.insert("stopReceipt".into(), other);
                map
            }
        };
        answer.entry("doorReceipt").or_insert(receipt);
        answer.entry("route").or_insert_with(|| Value::String(route.into()));
        answer.entry("action").or_insert_with(|| Value::String(action.into()));
        answer.entry("ok").or_insert(Value::Bool(success));
        let shared = shared_staff_receipt(&answer);
        if !shared || answer.receipt_member("mutation_performed").is_none() {
            let key = if shared { "mutation_performed" } else { "mutationPerformed" };
            answer.entry(key).or_insert(Value::Bool(mutation && success));
        }
        answer.entry("planned").or_insert(Value::Bool(false));
        if let Some(v) = result {
            answer.entry("result").or_insert(v);
        }
        // A stop's explicit null is evidence, and its door or final receipt
        // can already explain a refusal without a top-level signal.
        let stop_explains_refusal = answer.receipt_signal_field().is_some()
            || answer.receipt_door_blocked()
            || answer.get("final_receipt").and_then(Value::receipt_signal).is_some();
        if !shared || !stop_explains_refusal {
            let key = if shared { "first_missing_signal" } else { "firstMissingSignal" };
            answer.entry(key).or_insert_with(|| {
                Value::String(failure.unwrap_or_else(|| "wifi-nmcli-failed".into()))
            });
        }
        receipt = Value::Object(answer);
    } else if let Some(map) = receipt.as_object_mut() {
        map.insert("route".into(), Value::String(route.into()));
        map.insert("action".into(), Value::String(action.into()));
        map.insert("ok".into(), Value::Bool(success));
        map.insert(
            "mutation_performed".into(),
            Value::Bool(mutation && success),
        );
        map.insert("planned".into(), Value::Bool(false));
        if let Some(v) = result {
            map.insert("result".into(), v);
        }
        map.insert("first_missing_signal".into(), if success {
            Value::Null
        } else {
            Value::String(failure.unwrap_or_else(|| "wifi-nmcli-failed".into()))
        });
    }
    Ok((
        if success {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(receipt),
    ))
}
fn shared_staff_receipt(fields: &serde_json::Map<String, Value>) -> bool {
    fields.get("schema").and_then(Value::as_str) == Some("caduceus.staff.receipt.v1")
}

fn valid_text(v: &str, signal: &str, max: usize) -> Result<String, String> {
    if v.is_empty()
        || v.len() > max
        || v.bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r' || b.is_ascii_control())
    {
        Err(signal.into())
    } else {
        Ok(v.into())
    }
}
fn text(o: &serde_json::Map<String, Value>, k: &str, max: usize) -> Result<String, String> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("wifi-{k}-required"))
        .and_then(|v| valid_text(v, &format!("wifi-{k}-invalid"), max))
}
fn ip(v: &str, signal: &str) -> Result<Ipv4Addr, String> {
    match v.parse::<IpAddr>() {
        Ok(IpAddr::V4(x)) => Ok(x),
        _ => Err(signal.into()),
    }
}
fn cidr(v: &str) -> Result<String, String> {
    let (a, p) = v
        .split_once('/')
        .ok_or_else(|| "wifi-address-invalid".to_string())?;
    let a = ip(a, "wifi-address-invalid")?;
    let p: u8 = p.parse().map_err(|_| "wifi-address-invalid".to_string())?;
    if p > 32 {
        Err("wifi-address-invalid".into())
    } else {
        Ok(format!("{a}/{p}"))
    }
}
enum Plan {
    Read(Vec<String>),
    Mutation(&'static str, Value),
}
fn build_plan(
    action: &str,
    o: &serde_json::Map<String, Value>,
    command: &str,
) -> Result<Plan, String> {
    match action {
        "scan" => Ok(Plan::Read(
            vec![
                "-t",
                "-f",
                "SSID,SECURITY,SIGNAL,DEVICE",
                "device",
                "wifi",
                "list",
                "--rescan",
                "yes",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        )),
        "status" => Ok(Plan::Read(
            vec![
                "-t",
                "-f",
                "NAME,UUID,TYPE,DEVICE",
                "connection",
                "show",
                "--active",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        )),
        "saved" => Ok(Plan::Read(
            vec!["-t", "-f", "NAME,UUID,TYPE", "connection", "show"]
                .into_iter()
                .map(String::from)
                .collect(),
        )),
        "connect" if command == "network device connect" => {
            Ok(Plan::Mutation("network/networkmanager-device/connect-one-network-device-by-its-interface-name", json!({
                "interface":text(o, "interface", MAX_FIELD)?
            })))
        }
        "connect" if command == "network device wifi connect" => {
            let password = match o.get("password") {
                Some(value) => {
                    let password = value
                        .as_str()
                        .ok_or_else(|| "wifi-password-invalid".to_string())?;
                    if password.len() > MAX_FIELD
                        || password
                            .bytes()
                            .any(|byte| matches!(byte, 0 | b'\n' | b'\r'))
                    {
                        return Err("wifi-password-invalid".into());
                    }
                    Some(password)
                }
                None => None,
            };
            let ssid = text(o, "ssid", MAX_FIELD)?;
            let mut payload = json!({"ssid":ssid});
            if let Some(password) = password {
                payload["password"] = password.into();
            }
            Ok(Plan::Mutation("network/networkmanager-wifi/connect-the-wifi-network-named-by-its-ssid-with-an-optional-password", payload))
        }
        "radio" if command == "network device wifi radio" => match o.get("enabled").and_then(Value::as_bool) {
            Some(enabled) => {
                let mut payload = json!({"enabled":enabled});
                if o.contains_key("device") {
                    payload["device"] = text(o, "device", MAX_FIELD)?.into();
                }
                Ok(Plan::Mutation("network/wifi/radio/set", payload))
            }
            None => Err("wifi-enabled-required".into()),
        },
        "disconnect" if command == "network device disconnect" || command == "network device wifi disconnect" => Ok(Plan::Mutation("network/networkmanager-device/disconnect-one-network-device-by-its-interface-name", json!({
            "interface":text(o, "interface", MAX_FIELD)?
        }))),
        "forget" if command == "network device wifi forget" => Ok(Plan::Mutation("network/networkmanager-wifi/remove-one-saved-wifi-connection-by-its-uuid", json!({
            "uuid":text(o, "uuid", MAX_FIELD)?
        }))),
        "ipv4" if command == "network device ipv4" => {
            ipv4_payload("network/networkmanager-device/set-the-ipv4-method-of-one-network-device-by-its-interface-name", "interface", o)
        }
        "ipv4" if command == "network device wifi ipv4" => ipv4_payload("network/networkmanager-wifi/set-the-ipv4-method-of-one-saved-wifi-connection-by-its-uuid", "uuid", o),
        _ => Err("wifi-action-invalid".into()),
    }
}
fn ipv4_payload(
    stop_path: &'static str,
    target_field: &str,
    o: &serde_json::Map<String, Value>,
) -> Result<Plan, String> {
    let target = text(o, target_field, MAX_FIELD)?;
    let method = text(o, "method", 16)?;
    if method != "auto" && method != "static" {
        return Err("wifi-ipv4-method-invalid".into());
    }
    let is_static = method == "static";
    let mut payload = serde_json::Map::new();

    payload.insert(target_field.into(), target.into());
    payload.insert("method".into(), method.into());
    if is_static {
        payload.insert("address".into(), cidr(&text(o, "address", MAX_FIELD)?)?.into());
        append_static_ipv4_payload_fields(&mut payload, o)?;
    }
    Ok(Plan::Mutation(stop_path, Value::Object(payload)))
}

fn run_readonly_nmcli(args: &[String]) -> Result<(String, Vec<String>), String> {
    let fixture = env::var_os("CADUCEUS_ROOT").is_some();
    let executable = if fixture {
        env::var("CADUCEUS_NMCLI").unwrap_or_else(|_| "/usr/bin/nmcli".into())
    } else {
        "/usr/bin/nmcli".into()
    };
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "wifi-nmcli-unavailable".to_string())?;
    wait_child(&mut child)
}

fn wait_child(c: &mut Child) -> Result<(String, Vec<String>), String> {
    let start = std::time::Instant::now();
    match crate::shared::child_wait::until(c, start + COMMAND_TIMEOUT).map_err(|_| "wifi-nmcli-wait-failed")? {
        Some(s) => {
            let mut b = Vec::new();
            c.stdout
                .take()
                .ok_or_else(|| "wifi-nmcli-output-failed".to_string())?
                .take(65536)
                .read_to_end(&mut b)
                .map_err(|_| "wifi-nmcli-output-failed")?;
            if !s.success() {
                return Err("wifi-nmcli-failed".into());
            }
            Ok((String::from_utf8_lossy(&b).into(), Vec::new()))
        }
        None => {
            let _ = c.kill();
            let _ = c.wait();
            Err("wifi-nmcli-timeout".into())
        }
    }
}
fn parse_result(a: &str, s: &str) -> Value {
    let e = s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(256)
        .filter_map(|l| {
            let f = l.split(':').map(str::trim).collect::<Vec<_>>();
            if matches!(a, "saved" | "status")
                && f.get(2).is_none_or(|v| {
                    !v.contains("802-11-wireless") && !v.eq_ignore_ascii_case("wifi")
                })
            {
                None
            } else {
                Some(f.into_iter().take(4).collect::<Vec<_>>())
            }
        })
        .collect::<Vec<_>>();
    json!({"action":a,"lineCount":e.len(),"entries":e})
}
fn append_static_ipv4_payload_fields(
    payload: &mut serde_json::Map<String, Value>,
    o: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    if let Some(gateway) = o.get("gateway") {
        let gateway = gateway
            .as_str()
            .ok_or_else(|| "wifi-gateway-required".to_string())?;
        if !gateway.is_empty() {
            payload.insert(
                "gateway".into(),
                ip(gateway, "wifi-gateway-invalid")?.to_string().into(),
            );
        }
    }
    if let Some(dns) = o.get("dns").and_then(Value::as_str) {
        if !dns.is_empty() {
            let dns = valid_text(dns, "wifi-dns-invalid", MAX_DNS)?;
            if dns
                .split(',')
                .any(|v| ip(v.trim(), "wifi-dns-invalid").is_err())
            {
                return Err("wifi-dns-invalid".into());
            }
            payload.insert("dns".into(), dns.into());
        }
    }
    Ok(())
}

fn refuse(
    command: &str,
    s: impl Into<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let signal = s.into();
    let (noun, verb) = command.rsplit_once(' ').unwrap_or(("", command));
    let noun = noun.replace(' ', "/");
    Err((
        StatusCode::FORBIDDEN,
        Json(json!({
            "schema": "caduceus.staff.receipt.v1",
            "ok": false,
            "stop": {"noun": noun, "verb": verb},
            "observed": {"command": command},
            "could_change_to": null,
            "attempt": {"attempted": false},
            "final_receipt": {"ok": false, "first_missing_signal": signal},
            "first_missing_signal": signal,
            "command": command,
        })),
    ))
}
