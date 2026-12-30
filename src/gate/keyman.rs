use crate::error::CaduceusError;
use crate::shared::secret_fields;
use serde_json::{json, Map, Value};
use std::{collections::{HashMap, HashSet}, process::Command, time::{Duration, Instant}};

const LIMIT: usize = 1024 * 1024;
const INPUT_LIMIT: usize = 64 * 1024;
const REDACTED: &str = "[REDACTED]";
const RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";
const KEYMAN_RECEIPT_SCHEMA: &str = "keyman.receipt.v1";

// The serialized stdin buffer and working copies of request secrets never
// survive the operation, including early returns.
struct Wipe<T: AsMut<[u8]>>(T);
impl<T: AsMut<[u8]>> Drop for Wipe<T> {
    fn drop(&mut self) {
        wipe(self.0.as_mut());
    }
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // Each byte is live, uniquely borrowed, and valid to write.
        unsafe { std::ptr::write_volatile(byte, 0); }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn wipe_document(value: &mut Value) {
    match value {
        // The buffer is valid UTF-8 again before String access resumes.
        Value::String(text) => wipe(unsafe { text.as_mut_vec() }),
        Value::Array(items) => items.iter_mut().for_each(wipe_document),
        Value::Object(fields) => fields.values_mut().for_each(wipe_document),
        _ => {}
    }
}

type Secret = Wipe<Vec<u8>>;
impl Wipe<Vec<u8>> {
    fn text(&self) -> &str { std::str::from_utf8(&self.0).expect("secret copied from str") }
}

fn intent(verb: &str) -> &'static str {
    match verb {
        "create-key" => "storage/keyman-vault/add-a-new-key-to-a-named-target-of-vault-external-or-both-under-a-named-strategy",
        "update-key" => "storage/keyman-vault/rekey-the-named-device-under-a-named-strategy-with-the-current-password",
        "admin-password" => "storage/keyman-vault/set-the-keyman-admin-password-from-an-old-password-to-a-new-password",
        _ => "",
    }
}

fn collect_strings(value: &Value, secrets: &mut Vec<Secret>) {
    match value {
        Value::String(s) if !s.is_empty() => { secrets.push(Wipe(s.as_bytes().to_vec())); },
        Value::Array(a) => for v in a { collect_strings(v, secrets); },
        Value::Object(o) => for v in o.values() { collect_strings(v, secrets); },
        _ => {}
    }
}
fn scrub_text(text: &str, secrets: &[Secret]) -> String {
    secrets.iter().fold(text.to_owned(), |v, secret| v.replace(secret.text(), REDACTED))
}

fn scrub(value: &Value, secrets: &[Secret]) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_text(s, secrets)),
        Value::Array(a) => Value::Array(a.iter().map(|v| scrub(v, secrets)).collect()),
        Value::Object(o) => {
            let mut out = Map::new();
            let keys: Vec<_> = o.keys().map(|k| scrub_text(k, secrets)).collect();
            // Reserve plain redacted keys so a suffix never displaces another field.
            let reserved: HashSet<_> = keys.iter().map(String::as_str).collect();
            let mut ordinals = HashMap::new();
            for ((_, v), base) in o.iter().zip(&keys) {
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
                out.insert(key, scrub(v, secrets));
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
        "could_change_to":[verb], "attempt":attempt,
        "final_receipt":if dispatched { json!({"ok":false,"state":"unknown","signal":signal}) } else { json!({"ok":false,"signal":signal}) }});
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
        "key-status" => match payload.get("device") {
            None | Some(Value::Null) => Ok((vec![], None, planned)),
            Some(Value::String(device)) if device.starts_with("/dev/") && device_valid(device) => {
                Ok((vec!["--device".into(), device.clone()], None, planned))
            }
            _ => Err(invalid_field()),
        },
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
            let device = valid_string(payload, "device")?;
            if !device.starts_with("/dev/") || !device_valid(device) { return Err(invalid_field()); }
            let strategy = strategy()?; let password = valid_string(payload, "current_password")?;
            Ok((vec!["--device".into(),device.into(),"--strategy".into(),strategy.into()], Some(json!({"current_password":password,"planned":planned})), planned))
        },
        "admin-password" => Ok((vec![], Some(json!({"old_password":valid_string(payload,"old_password")?,"new_password":valid_string(payload,"new_password")?,"planned":planned})),planned)),
        _ => Err(invalid_field())
    }
}
fn redact_with_secrets(envelope: &Value, intent: &str) -> (Value, Vec<Secret>) {
    let mut safe = envelope.clone();
    let mut secrets: Vec<_> = secret_fields::secret_values(envelope, Some(intent))
        .into_iter().map(|secret| Wipe(secret.into_bytes())).collect();
    secret_fields::envelope(&mut safe, intent, |field| {
        collect_strings(field, &mut secrets);
        wipe_document(field);
        *field = json!(REDACTED);
    });
    secrets.sort_unstable_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    secrets.dedup_by(|a, b| a.0 == b.0);
    (safe, secrets)
}

fn finish(verb: &str, mut result: Value, envelope: &Value) -> Result<Value, CaduceusError> {
    result["first_missing_signal"] = result["firstMissingSignal"].clone();
    let (mut stamped, secrets) = redact_with_secrets(envelope, intent(verb));
    secret_fields::receipt(&mut result, intent(verb), |field| *field = json!(REDACTED));

    let stamp = json!({"verb":verb,"outcome":if result["ok"] == true {"ok"} else {"failed"},"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true)});
    let object = stamped.as_object_mut()
        .ok_or_else(|| CaduceusError::bad_request("protocol-envelope-not-object"))?;
    let stamps = object.entry("stamps").or_insert_with(|| json!([]));
    if stamps.is_null() { *stamps = json!([]); }
    stamps.as_array_mut()
        .ok_or_else(|| CaduceusError::bad_request("keyman-envelope-stamps-invalid"))?
        .push(stamp);

    let mut safe_envelope = scrub(&stamped, &secrets);
    secret_fields::scrub(&mut safe_envelope, Some(intent(verb)));
    let mut result = scrub(&result, &secrets);
    secret_fields::scrub(&mut result, Some(intent(verb)));
    result["intent_id"] = safe_envelope["intent_id"].clone();
    result["envelope"] = safe_envelope;
    Ok(result)
}
fn valid_signal(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s.as_bytes()[0].is_ascii_lowercase_or_digit() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b)) }
trait LowerOrDigit { fn is_ascii_lowercase_or_digit(&self) -> bool; }
impl LowerOrDigit for u8 { fn is_ascii_lowercase_or_digit(&self) -> bool { self.is_ascii_lowercase() || self.is_ascii_digit() } }

pub fn execute(verb: &str, envelope: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    let started = Instant::now();
    let payload = &envelope["payload"];
    let planned = payload.get("planned").and_then(Value::as_bool) == Some(true);
    let result = execute_inner(verb, envelope, timeout);
    if !planned && matches!(verb, "create-key" | "update-key" | "admin-password") {
        let (_, secrets) = redact_with_secrets(envelope, intent(verb));
        let non_secret_target = match verb {
            "create-key" => payload.get("target").and_then(Value::as_str)
                .filter(|s| matches!(*s, "vault" | "external" | "both"))
                .unwrap_or("vault"),
            "update-key" => payload.get("device").and_then(Value::as_str)
                .filter(|s| s.starts_with("/dev/") && device_valid(s) && !secrets.iter().any(|secret| s.contains(secret.text())))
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

fn execute_inner(verb: &str, envelope: &Value, timeout: Duration) -> Result<Value, CaduceusError> {
    let answer = |result| finish(verb, result, envelope);
    let (args, document, planned) = match plan(verb, &envelope["payload"]) {
        Ok(p) => p,
        Err(error) => return answer(failure(verb,error.signal(),false,Value::Null,json!(false),false)),
    };
    let input = Wipe(document.map(|mut v| {
        let bytes = serde_json::to_vec(&v).unwrap_or_default();
        wipe_document(&mut v);
        bytes
    }).unwrap_or_default());
    if input.0.len() > INPUT_LIMIT { return answer(failure(verb,"keyman-request-too-large",planned,Value::Null,json!(false),false)); }
    let override_bin = std::env::var_os("CADUCEUS_KEYMAN_BIN");
    let timeout = if override_bin.is_some() {
        std::env::var("CADUCEUS_KEYMAN_FAKE_TIMEOUT_MS").ok().and_then(|s| s.parse::<u64>().ok()).filter(|v| *v > 0 && *v <= timeout.as_millis() as u64).map(Duration::from_millis).unwrap_or(timeout)
    } else { timeout };
    let mut command = if let Some(path) = override_bin { Command::new(path) } else { let mut c = Command::new("/usr/bin/sudo"); c.arg("-n").arg("/vault/keyman/keyman"); c };
    use crate::shared::command::{run_sync, RunError, Stream};
    command.arg(verb).args(&args);
    let command_failed = || answer(failure(verb, "keyman-crown-command-failed", planned,
        json!({"returnCode":null}), Value::Null, true));
    let output = match run_sync(&mut command, Some(&input.0), Instant::now() + timeout, Stream::Sensitive(LIMIT), Stream::Discard) {
        Ok(output) => output,
        Err(RunError::Spawn(_)) => return answer(failure(verb, "keyman-crown-timeout-or-unavailable", planned,
            json!({"command":"not-started"}), json!(false), false)),
        Err(RunError::Timeout) => return answer(failure(verb, "keyman-crown-timeout-or-unavailable", planned,
            json!({"returnCode":null,"command":"timed-out"}), Value::Null, true)),
        Err(RunError::Wait(_)) => return command_failed(),
    };
    let code = output.status.code().map(Value::from).unwrap_or(Value::Null);
    let stdout = match output.stdout { Ok(stdout) => stdout, Err(_) => return command_failed() };
    if stdout.truncated() {
        return answer(failure(verb, "keyman-crown-output-too-large", planned, json!({"returnCode":code}), Value::Null, true));
    }
    let backend = match serde_json::from_slice::<Value>(stdout.as_bytes()) {
        Ok(value) if value.is_object() => value,
        _ => return answer(failure(verb, "keyman-crown-receipt-invalid", planned, json!({"returnCode":code}), Value::Null, true)),
    };
    let receipt = project_backend(verb, planned, &code, &backend);
    finish(verb, receipt, envelope)
}

fn project_backend(verb: &str, planned: bool, code: &Value, backend: &Value) -> Value {
    // Fall back on absence, not falsiness: a canonical false or null is data.
    let field = |canonical, legacy| backend.get(canonical).or_else(|| backend.get(legacy));
    let claimed_ok = backend.get("ok").and_then(Value::as_bool);
    let canonical_final = backend.get("final_receipt");
    let final_ok = canonical_final.and_then(|part| part.get("ok"));
    let changed = canonical_final.and_then(|part| part.get("changed"))
        .or_else(|| backend.get("changed")).and_then(Value::as_bool);
    let signal = backend.get("first_missing_signal")
        .or_else(|| canonical_final.and_then(|part| part.get("first_missing_signal")))
        .or_else(|| backend.get("firstMissingSignal"));
    let invalid = || failure(verb, "keyman-crown-receipt-invalid", planned,
        json!({"returnCode":code}), changed.map(Value::Bool).unwrap_or(Value::Null), true);
    let (Some(claimed_ok), Some(changed), Some(signal)) = (claimed_ok, changed, signal) else {
        return invalid();
    };
    if backend.get("schema").is_some_and(|schema| schema.as_str() != Some(KEYMAN_RECEIPT_SCHEMA))
        || field("command", "operation").and_then(Value::as_str) != Some(verb)
        || final_ok.is_some_and(|ok| ok.as_bool() != Some(claimed_ok))
        || backend.pointer("/payload/planned").or_else(|| backend.get("planned")).is_some_and(|value| value.as_bool() != Some(planned))
        || !(signal.is_string() || claimed_ok && signal.is_null())
    {
        return invalid();
    }

    let signal = signal.as_str().filter(|s| valid_signal(s)).unwrap_or_else(|| {
        if signal.is_null() { "none" } else { "keyman-crown-command-failed" }
    });
    let signal = if planned && changed {
        "keyman-planned-mutation-reported"
    } else if signal != "none" {
        signal
    } else if *code != json!(0) {
        "keyman-crown-command-failed"
    } else if !claimed_ok {
        "keyman-crown-command-refused"
    } else {
        "none"
    };
    let ok = signal == "none";
    let could_change_to = field("could_change_to", "could-change").filter(|value| !value.is_null()).cloned().unwrap_or_else(|| json!([verb]));
    let final_receipt = field("final_receipt", "final").cloned()
        .unwrap_or_else(|| json!({"ok":ok,"changed":changed,"firstMissingSignal":signal}));
    json!({
        "schema": RECEIPT_SCHEMA, "ok": ok, "firstMissingSignal": signal,
        "mutationPerformed": changed, "backend": "keyman-rust-crown", "operation": verb,
        "planned": planned, "changed": changed, "details": field("payload", "details"),
        "observed": backend.get("observed"), "could_change_to": could_change_to,
        "attempt": backend.get("attempt").cloned().unwrap_or_else(|| json!({"returnCode":code})),
        "final_receipt": final_receipt, "attempted-operation": verb,
    })
}
