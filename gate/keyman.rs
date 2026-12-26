use crate::error::CaduceusError;
use serde_json::{json, Map, Value};
use std::{collections::{HashMap, HashSet}, io::{Read, Write}, os::unix::process::CommandExt, process::{Command, Stdio}, time::{Duration, Instant}};

const LIMIT: usize = 1024 * 1024;
const INPUT_LIMIT: usize = 64 * 1024;
const REDACTED: &str = "[REDACTED]";
const RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";

fn secret_name(name: &str) -> bool {
    let n: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    n.contains("password") || n.ends_with("pin") || matches!(n.as_str(), "key" | "keymaterial" | "privatekey" | "secretkey" | "seed" | "seedphrase" | "token" | "credential" | "passphrase" | "keybytes" | "keydata" | "keyfilematerial")
}
fn collect_strings(value: &Value, secrets: &mut HashSet<String>) {
    match value {
        Value::String(s) if !s.is_empty() => { secrets.insert(s.clone()); },
        Value::Array(a) => for v in a { collect_strings(v, secrets); },
        Value::Object(o) => for v in o.values() { collect_strings(v, secrets); },
        _ => {}
    }
}
fn collect_secrets(value: &Value, secrets: &mut HashSet<String>) {
    match value {
        Value::Array(a) => for v in a { collect_secrets(v, secrets); },
        Value::Object(o) => for (k, v) in o { if secret_name(k) { collect_strings(v, secrets); } else { collect_secrets(v, secrets); } },
        _ => {}
    }
}
fn scrub_text(text: &str, secrets: &[String]) -> String {
    secrets.iter().fold(text.to_owned(), |v, secret| v.replace(secret, REDACTED))
}

fn scrub(value: &Value, secrets: &[String]) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_text(s, secrets)),
        Value::Array(a) => Value::Array(a.iter().map(|v| scrub(v, secrets)).collect()),
        Value::Object(o) => {
            let mut out = Map::new();
            let keys: Vec<_> = o.keys().map(|k| scrub_text(k, secrets)).collect();
            // Reserve plain redacted keys so a suffix never displaces another field.
            let reserved: HashSet<_> = keys.iter().map(String::as_str).collect();
            let mut ordinals = HashMap::new();
            for ((k, v), base) in o.iter().zip(&keys) {
                let key = if out.contains_key(base) {
                    let next = ordinals.entry(base.as_str()).or_insert(2_usize);
                    loop {
                        let candidate = format!("{base}[redacted#{next}]");
                        *next += 1;
                        if !reserved.contains(candidate.as_str()) && !out.contains_key(&candidate) {
                            break candidate;
                        }
                    }
                } else {
                    base.clone()
                };
                out.insert(key, if secret_name(k) { json!(REDACTED) } else { scrub(v, secrets) });
            }
            Value::Object(out)
        },
        _ => value.clone(),
    }
}
fn failure(verb: &str, signal: &str, planned: bool, attempt: Value, changed: Value, dispatched: bool) -> Value {
    let mut value = json!({"schema":RECEIPT_SCHEMA, "ok":false, "firstMissingSignal":signal,
        "mutationPerformed":changed, "backend":"keyman-rust-crown", "operation":verb,
        "planned":planned, "changed":changed, "details":null, "observed":null,
        "could-change":[verb], "attempt":attempt,
        "final":if dispatched { json!({"ok":false,"state":"unknown","signal":signal}) } else { json!({"ok":false,"signal":signal}) }});
    if dispatched { value["attempted-operation"] = json!(verb); }
    value
}
fn invalid_field() -> CaduceusError {
    CaduceusError::bad_request("keyman-field-invalid")
}
fn valid_string<'a>(payload: &'a Value, name: &str) -> Result<&'a str, CaduceusError> {
    payload.get(name).and_then(Value::as_str).filter(|s| !s.trim().is_empty() && !s.contains('\0')).ok_or_else(invalid_field)
}
fn device_valid(s: &str) -> bool {
    let first = |b: u8| b.is_ascii_alphanumeric();
    let token = |b: u8| b.is_ascii_alphanumeric() || b"_.:@-".contains(&b);
    let segment = |part: &str| !part.is_empty() && part.len() <= 255 && first(part.as_bytes()[0]) && part.bytes().all(|b| token(b) || b == b'+');
    (!s.is_empty() && s.len() <= 128 && first(s.as_bytes()[0]) && s.bytes().all(token)) || s.strip_prefix("/dev/").is_some_and(|p| p.split('/').all(segment))
}
fn plan(verb: &str, payload: &Value) -> Result<(Vec<String>, Option<Value>, bool), CaduceusError> {
    let planned = match payload.get("planned") { None | Some(Value::Null) => false, Some(Value::Bool(b)) => *b, _ => return Err(invalid_field()) };
    let strategy = || -> Result<&str, CaduceusError> { let s = valid_string(payload, "strategy")?; if matches!(s, "safe_rotation" | "replace_primary" | "flexible_addition") { Ok(s) } else { Err(invalid_field()) } };
    match verb {
        "key-status" => Ok((vec![], None, planned)),
        "create-key" => {
            let target = valid_string(payload, "target")?;
            if !matches!(target, "vault" | "external" | "both") { return Err(invalid_field()); }
            let strategy = strategy()?;
            let password = valid_string(payload, "password")?;
            let mut body = Map::new();
            body.insert("password".into(), json!(password));
            body.insert("planned".into(), json!(planned));
            if matches!(target, "vault" | "both") {
                let old_vault_password = valid_string(payload, "old_vault_password")?;
                body.insert("old_vault_password".into(), json!(old_vault_password));
            }
            if matches!(target, "external" | "both") {
                let Some(Value::Object(passwords)) = payload.get("old_device_passwords") else {
                    return Err(invalid_field());
                };
                if passwords.is_empty()
                    || !passwords.iter().all(|(device, password)| {
                        device_valid(device)
                            && device.starts_with("/dev/")
                            && password.as_str().is_some_and(|s| {
                                !s.trim().is_empty() && !s.contains('\0')
                            })
                    })
                {
                    return Err(invalid_field());
                }
                body.insert("old_device_passwords".into(), Value::Object(passwords.clone()));
            }
            Ok((
                vec!["--target".into(), target.into(), "--strategy".into(), strategy.into()],
                Some(Value::Object(body)),
                planned,
            ))
        },
        "update-key" => {
            let device = valid_string(payload, "device")?; if !device_valid(device) { return Err(invalid_field()); }
            let strategy = strategy()?; let password = valid_string(payload, "current_password")?;
            Ok((vec!["--device".into(),device.into(),"--strategy".into(),strategy.into()], Some(json!({"current_password":password,"planned":planned})), planned))
        },
        "admin-password" => Ok((vec![], Some(json!({"old_password":valid_string(payload,"old_password")?,"new_password":valid_string(payload,"new_password")?,"planned":planned})),planned)),
        _ => Err(invalid_field())
    }
}
fn finish(verb: &str, mut result: Value, payload: &Value, backend: Option<&Value>) -> Value {
    result["stop"] = json!({"noun":"keyman", "verb":verb});
    result["could_change_to"] = json!({"operation":verb, "planned":result["planned"]});
    result["final_receipt"] = json!({"ok":result["ok"], "firstMissingSignal":result["firstMissingSignal"]});
    let mut secret_set = HashSet::new(); collect_secrets(payload, &mut secret_set);
    if let Some(backend) = backend { collect_secrets(backend, &mut secret_set); }
    let mut secrets: Vec<_> = secret_set.into_iter().collect();
    secrets.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let mut envelope = crate::gate::snake::crossing_envelope(&format!("keyman/{verb}"), payload);
    envelope["version"] = json!(env!("CARGO_PKG_VERSION"));
    envelope["timestamp"] = json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let stamp = json!({"verb":verb,"outcome":if result["ok"] == true {"ok"} else {"failed"},"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true)});
    let safe_without_stamps = scrub(&envelope, &secrets);
    let mut raw = serde_json::to_string(&safe_without_stamps).unwrap_or_default();
    if raw.ends_with('}') {
        raw.pop();
        raw.push_str(",\"stamps\":");
        raw.push_str(&format!("[{{\"verb\":{},\"outcome\":{},\"timestamp\":{}}}]", stamp["verb"], stamp["outcome"], stamp["timestamp"]));
        raw.push('}');
    }
    let mut safe_envelope = safe_without_stamps;
    safe_envelope["stamps"] = json!([stamp.clone()]);
    result["intent_id"] = safe_envelope["intent_id"].clone();
    result["raw_envelope"] = json!(raw);
    result["envelope"] = safe_envelope;
    result["stamps"] = json!([stamp.clone()]); result["staff"] = stamp;
    scrub(&result, &secrets)
}
fn valid_signal(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s.as_bytes()[0].is_ascii_lowercase_or_digit() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b)) }
trait LowerOrDigit { fn is_ascii_lowercase_or_digit(&self) -> bool; }
impl LowerOrDigit for u8 { fn is_ascii_lowercase_or_digit(&self) -> bool { self.is_ascii_lowercase() || self.is_ascii_digit() } }

pub fn execute(verb: &str, payload: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    let started = Instant::now();
    let planned = payload.get("planned").and_then(Value::as_bool) == Some(true);
    let result = execute_inner(verb, payload, timeout);
    if !planned && matches!(verb, "create-key" | "update-key" | "admin-password") {
        let mut secrets = HashSet::new();
        collect_secrets(payload, &mut secrets);
        let non_secret_target = match verb {
            "create-key" => payload.get("target").and_then(Value::as_str)
                .filter(|s| matches!(*s, "vault" | "external" | "both"))
                .unwrap_or("vault"),
            "update-key" => payload.get("device").and_then(Value::as_str)
                .filter(|s| device_valid(s) && !secrets.iter().any(|secret| s.contains(secret)))
                .unwrap_or("device"),
            _ => "admin-password",
        };
        let receipt = result.as_ref().ok();
        let ok = receipt.and_then(|r| r.get("ok")).and_then(Value::as_bool).unwrap_or(false);
        let signal = receipt.and_then(|r| r.get("firstMissingSignal")).and_then(Value::as_str)
            .filter(|s| valid_signal(s))
            .unwrap_or(if ok { "none" } else { "keyman-crown-command-failed" });
        let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
            "organ": "keyman", "kind": verb, "ok": ok,
            "level": if ok { "info" } else { "error" },
            "message": "keyman custody operation",
            "attributes_redacted": {
                "who": "keyman", "verb": verb, "target": non_secret_target,
                "outcome": if ok { "ok" } else { "failed" }, "signal": signal,
                "duration_ms": started.elapsed().as_millis() as u64,
            }
        }));
    }
    result
}

fn execute_inner(verb: &str, payload: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    let (args, document, planned) = match plan(verb, payload) {
        Ok(p) => p,
        Err(error) => return Ok(finish(verb, failure(verb,error.signal(),false,Value::Null,json!(false),false), payload,None)),
    };
    let input = document.map(|v| serde_json::to_vec(&v).unwrap_or_default()).unwrap_or_default();
    if input.len() > INPUT_LIMIT { return Ok(finish(verb, failure(verb,"keyman-request-too-large",planned,Value::Null,json!(false),false),payload,None)); }
    let override_bin = std::env::var_os("CADUCEUS_KEYMAN_BIN");
    let timeout = if override_bin.is_some() {
        std::env::var("CADUCEUS_KEYMAN_FAKE_TIMEOUT_MS").ok().and_then(|s| s.parse::<u64>().ok()).filter(|v| *v > 0 && *v <= timeout.as_millis() as u64).map(Duration::from_millis).unwrap_or(timeout)
    } else { timeout };
    let mut command = if let Some(path) = override_bin { Command::new(path) } else { let mut c = Command::new("/usr/bin/sudo"); c.arg("-n").arg("/vault/keyman/keyman"); c };
    command.arg(verb).args(&args).process_group(0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = match command.spawn() { Ok(c) => c, Err(_) => return Ok(finish(verb,failure(verb,"keyman-crown-timeout-or-unavailable",planned,json!({"command":"not-started"}),json!(false),false),payload,None)) };
    let pid = child.id();
    let mut stdin = match child.stdin.take() { Some(stdin) => stdin, None => return Ok(finish(verb,failure(verb,"keyman-crown-command-failed",planned,json!({"returnCode":null}),Value::Null,true),payload,None)) };
    let writer = std::thread::spawn(move || { let r = stdin.write_all(&input); drop(stdin); r });
    let mut stdout = match child.stdout.take() { Some(stdout) => stdout, None => return Ok(finish(verb,failure(verb,"keyman-crown-command-failed",planned,json!({"returnCode":null}),Value::Null,true),payload,None)) };
    let reader = std::thread::spawn(move || { let mut out = Vec::new(); let r = stdout.by_ref().take((LIMIT+1) as u64).read_to_end(&mut out); (r,out) });
    let deadline = Instant::now() + timeout;
    let mut status = None;
    loop {
        if status.is_none() { status = match child.try_wait() { Ok(status) => status, Err(_) => return Ok(finish(verb,failure(verb,"keyman-crown-command-failed",planned,json!({"returnCode":null}),Value::Null,true),payload,None)) }; }
        if status.is_some() && writer.is_finished() && reader.is_finished() { break; }
        if Instant::now() >= deadline { unsafe { libc::kill(-(pid as i32), libc::SIGKILL); } let _ = child.wait(); let _ = writer.join(); let _ = reader.join(); return Ok(finish(verb,failure(verb,"keyman-crown-timeout-or-unavailable",planned,json!({"returnCode":null,"command":"timed-out"}),Value::Null,true),payload,None)); }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = writer.join(); let output = match reader.join() { Ok(output) => output, Err(_) => return Ok(finish(verb,failure(verb,"keyman-crown-command-failed",planned,json!({"returnCode":null}),Value::Null,true),payload,None)) };
    let stdout = output.1; let code = status.and_then(|s| s.code()).map(Value::from).unwrap_or(Value::Null);
    if stdout.len() > LIMIT { return Ok(finish(verb,failure(verb,"keyman-crown-output-too-large",planned,json!({"returnCode":code}),Value::Null,true),payload,None)); }
    let backend: Value = match serde_json::from_slice::<Value>(&stdout) { Ok(v) if v.is_object() => v, _ => return Ok(finish(verb,failure(verb,"keyman-crown-receipt-invalid",planned,json!({"returnCode":code}),Value::Null,true),payload,None)) };
    let changed = backend.get("changed").and_then(Value::as_bool);
    let signal = backend.get("firstMissingSignal");
    if backend.get("ok").and_then(Value::as_bool).is_none() || changed.is_none() || backend.get("operation").and_then(Value::as_str) != Some(verb) || backend.get("planned").and_then(Value::as_bool) != Some(planned) || !(signal.is_some_and(Value::is_string) || (backend["ok"] == true && signal == Some(&Value::Null))) {
        return Ok(finish(verb,failure(verb,"keyman-crown-receipt-invalid",planned,json!({"returnCode":code}),changed.map(Value::Bool).unwrap_or(Value::Null),true),payload,Some(&backend)));
    }
    let changed = changed.unwrap();
    let mut signal = signal.and_then(Value::as_str).filter(|s| valid_signal(s)).unwrap_or(if backend["ok"] == true && backend["firstMissingSignal"].is_null() {"none"} else {"keyman-crown-command-failed"}).to_string();
    let mut ok = code == json!(0) && backend["ok"] == true && signal == "none";
    if backend["ok"] == false && signal == "none" { signal = "keyman-crown-command-refused".into(); }
    if code != json!(0) && signal == "none" { signal = "keyman-crown-command-failed".into(); }
    if planned && changed { ok = false; signal = "keyman-planned-mutation-reported".into(); }
    if ok { signal = "none".into(); }
    let receipt = json!({"schema":RECEIPT_SCHEMA,"ok":ok,"firstMissingSignal":signal,"mutationPerformed":changed,"backend":"keyman-rust-crown","operation":verb,"planned":planned,"changed":changed,"details":backend.get("details"),"observed":backend.get("observed"),"could-change":backend.get("could-change").cloned().unwrap_or(json!([verb])),"attempt":backend.get("attempt").cloned().unwrap_or(json!({"returnCode":code})),"final":backend.get("final").cloned().unwrap_or(json!({"ok":ok,"changed":changed})),"attempted-operation":verb});
    Ok(finish(verb,receipt,payload,Some(&backend)))
}
