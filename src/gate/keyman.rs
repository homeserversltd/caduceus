use crate::protocol::receipt_fields::ReceiptFields;
use crate::error::CaduceusError;
use crate::shared::command::{run_sync, RunError, Stream};
use crate::shared::secret_fields;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::{collections::{HashMap, HashSet}, process::Command, time::{Duration, Instant}};

const LIMIT: usize = 1024 * 1024;
const INPUT_LIMIT: usize = 64 * 1024;
const BACKBLAZE_INPUT_LIMIT: usize = 16 * 1024;
const BACKBLAZE_REKEY_STOP: &str = "storage/backup/backblaze/rekey";
const REDACTED: &str = "[REDACTED]";
const RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";
const KEYMAN_RECEIPT_SCHEMA: &str = "keyman.receipt.v1";

#[cfg(leaf_pid2)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NasKeyGeneration {
    Observed(Option<String>),
    Unavailable,
}

fn crown_command(override_bin: Option<std::ffi::OsString>) -> Command {
    if let Some(path) = override_bin {
        Command::new(path)
    } else {
        let mut command = Command::new("/usr/bin/sudo");
        command.arg("-n").arg("/vault/keyman/keyman");
        command
    }
}

/// Read the opaque per-role NAS key generation without exposing key material.
#[cfg(leaf_pid2)]
pub(crate) fn nas_key_generation_for_role(role: &str) -> NasKeyGeneration {
    use crate::shared::command::{run_sync, Stream};
    let mut command = crown_command(std::env::var_os("CADUCEUS_KEYMAN_BIN"));
    command.arg("key-status");
    let Ok(output) = run_sync(&mut command, None, Instant::now() + Duration::from_secs(15), Stream::Sensitive(LIMIT), Stream::Discard) else {
        return NasKeyGeneration::Unavailable;
    };
    let Ok(stdout) = output.stdout else { return NasKeyGeneration::Unavailable };
    if stdout.truncated() { return NasKeyGeneration::Unavailable; }
    let Ok(receipt) = serde_json::from_slice::<Value>(stdout.as_bytes()) else {
        return NasKeyGeneration::Unavailable;
    };
    if receipt.get("schema").and_then(Value::as_str) != Some(KEYMAN_RECEIPT_SCHEMA)
        || receipt.get("command").and_then(Value::as_str) != Some("key-status")
        || receipt.get("first_missing_signal").and_then(Value::as_str) == Some("keyman-key-generation-observation-failed")
    {
        return NasKeyGeneration::Unavailable;
    }
    let details = receipt.get("details").or_else(|| receipt.pointer("/payload/details"));
    match details.and_then(|v| v.get("nas_key_generations")).and_then(|v| v.get(role)) {
        Some(Value::Null) => NasKeyGeneration::Observed(None),
        Some(Value::String(generation))
            if generation.len() == 64 && generation.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            NasKeyGeneration::Observed(Some(generation.clone()))
        }
        _ => NasKeyGeneration::Unavailable,
    }
}

// The serialized stdin buffer and working copies of request secrets never
// survive the operation, including early returns.
struct Wipe<T: AsMut<[u8]>>(T);
impl<T: AsMut<[u8]>> Drop for Wipe<T> {
    fn drop(&mut self) {
        secret_fields::wipe_bytes(self.0.as_mut());
    }
}

fn wipe_document(value: &mut Value) {
    match value {
        Value::String(text) => secret_fields::wipe_string(text),
        Value::Array(items) => items.iter_mut().for_each(wipe_document),
        Value::Object(fields) => fields.values_mut().for_each(wipe_document),
        _ => {}
    }
}

type Secret = Wipe<Vec<u8>>;
impl Wipe<Vec<u8>> {
    fn text(&self) -> &str { std::str::from_utf8(&self.0).expect("secret copied from str") }

    fn json(value: &impl Serialize, limit: usize) -> Option<Self> {
        // Serialize into a fixed allocation so growing it cannot leave
        // earlier copies of the credential behind.
        let mut input = Self(vec![0; limit]);
        let mut remaining = input.0.as_mut_slice();
        serde_json::to_writer(&mut remaining, value).ok()?;
        let used = limit - remaining.len();
        input.0.truncate(used);
        Some(input)
    }
}

fn intent(verb: &str) -> &'static str {
    match verb {
        "create-key" => "storage/keyman-vault/add-a-new-key-to-a-named-target-of-vault-external-or-both-under-a-named-strategy",
        "update-key" => "storage/keyman-vault/rekey-the-named-device-under-a-named-strategy-with-the-current-password",
        "admin-password" => "storage/keyman-vault/set-the-keyman-admin-password-from-an-old-password-to-a-new-password",
        "flip-breaker" => "storage/keyman-vault/evict-the-factory-skeleton-key-and-flip-the-ownership-breaker",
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
fn failure(verb: &str, signal: &str, mut attempt: Value, changed: Value, dispatched: bool) -> Value {
    attempt["attempted"] = json!(dispatched);
    json!({"schema":RECEIPT_SCHEMA, "ok":false, "first_missing_signal":signal,
        "mutation_performed":changed, "backend":"keyman-rust-crown", "command":verb,
        "changed":changed, "details":null, "observed":null,
        "could_change_to":[verb], "attempt":attempt,
        "final_receipt":if dispatched { json!({"ok":false,"state":"unknown","first_missing_signal":signal}) } else { json!({"ok":false,"first_missing_signal":signal}) }})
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
    // Refuse a retired preview request before deciding whether to dispatch a write.
    if payload.get("planned").is_some() {
        return Err(invalid_field());
    }
    let planned = match payload.get("dry-run") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(invalid_field()),
    };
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
        "flip-breaker" => {
            let owner_password = valid_string(payload, "owner_password")?;
            let confirm = payload.get("confirm_evict_factory_skeleton_key")
                .and_then(Value::as_bool)
                .ok_or_else(invalid_field)?;
            Ok((vec![], Some(json!({
                "owner_password": owner_password,
                "confirm_evict_factory_skeleton_key": confirm,
                "planned": planned,
            })), planned))
        }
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
    let (safe, secrets) = redact_with_secrets(envelope, intent(verb));
    secret_fields::receipt(&mut result, intent(verb), |field| *field = json!(REDACTED));

    let stamp = json!({"verb":verb,"outcome":if result["ok"] == true {"ok"} else {"failed"},"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true)});
    if !safe.is_object() {
        return Err(CaduceusError::bad_request("protocol-envelope-not-object"));
    }
    super::receipts::append_execution_stamp(&mut result, stamp);

    let mut safe_envelope = scrub(&safe, &secrets);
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
    let planned = payload.get("dry-run").and_then(Value::as_bool) == Some(true);
    let result = execute_inner(verb, envelope, timeout);
    if !planned && matches!(verb, "create-key" | "update-key" | "admin-password" | "flip-breaker") {
        let (_, secrets) = redact_with_secrets(envelope, intent(verb));
        let non_secret_target = match verb {
            "create-key" => payload.get("target").and_then(Value::as_str)
                .filter(|s| matches!(*s, "vault" | "external" | "both"))
                .unwrap_or("vault"),
            "update-key" => payload.get("device").and_then(Value::as_str)
                .filter(|s| s.starts_with("/dev/") && device_valid(s) && !secrets.iter().any(|secret| s.contains(secret.text())))
                .unwrap_or("device"),
            "flip-breaker" => "flip-breaker",
            _ => "admin-password",
        };
        let receipt = result.as_ref().ok();
        let ok = receipt.and_then(|r| r.get("ok")).and_then(Value::as_bool).unwrap_or(false);
        let signal = receipt.and_then(Value::receipt_signal)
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
    let deadline = Instant::now() + timeout;
    let (args, document, planned) = match plan(verb, &envelope["payload"]) {
        Ok(p) => p,
        Err(error) => return finish(verb, failure(verb, error.signal(), Value::Null, json!(false), false), envelope),
    };
    let input = match document {
        Some(mut value) => {
            let input = Wipe::json(&value, INPUT_LIMIT);
            wipe_document(&mut value);
            let Some(input) = input else {
                return finish(verb, failure(verb, "keyman-request-too-large", Value::Null, json!(false), false), envelope);
            };
            input
        }
        None => Wipe(Vec::new()),
    };
    #[cfg(leaf_pid2)]
    let _nas_key_write = if !planned && matches!(verb, "create-key" | "update-key") {
        Some(crate::pid2::begin_nas_key_write())
    } else {
        None
    };
    let result = if verb == "flip-breaker" && !planned {
        let payload = &envelope["payload"];
        apply_breaker(&input, &payload["owner_password"], &payload["confirm_evict_factory_skeleton_key"], deadline)
    } else {
        run_keyman(verb, &args, &input, planned, deadline)
    };
    drop(input);
    finish(verb, result, envelope)
}

fn run_keyman(verb: &str, args: &[String], input: &Wipe<Vec<u8>>, planned: bool, deadline: Instant) -> Value {
    let override_bin = std::env::var_os("CADUCEUS_KEYMAN_BIN");
    let deadline = if override_bin.is_some() {
        std::env::var("CADUCEUS_KEYMAN_FAKE_TIMEOUT_MS").ok().and_then(|s| s.parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)))
            .map_or(deadline, |fake| deadline.min(fake))
    } else { deadline };
    let mut command = crown_command(override_bin);
    command.arg(verb).args(args);
    let command_failed = || failure(verb, "keyman-crown-command-failed", json!({"returnCode":null}), Value::Null, true);
    let output = match run_sync(&mut command, Some(&input.0), deadline, Stream::Sensitive(LIMIT), Stream::Discard) {
        Ok(output) => output,
        Err(RunError::Spawn(_)) => return failure(verb, "keyman-crown-timeout-or-unavailable",
            json!({"command":"not-started"}), json!(false), false),
        Err(RunError::Timeout) => return failure(verb, "keyman-crown-timeout-or-unavailable",
            json!({"returnCode":null,"command":"timed-out"}), Value::Null, true),
        Err(RunError::Wait(_)) => return command_failed(),
    };
    let code = output.status.code().map(Value::from).unwrap_or(Value::Null);
    if output.stdin.is_err() { return command_failed(); }
    let stdout = match output.stdout { Ok(stdout) => stdout, Err(_) => return command_failed() };
    if stdout.truncated() {
        return failure(verb, "keyman-crown-output-too-large", json!({"returnCode":code}), Value::Null, true);
    }
    let mut backend = match serde_json::from_slice::<Value>(stdout.as_bytes()) {
        Ok(value) if value.is_object() => value,
        _ => return failure(verb, "keyman-crown-receipt-invalid", json!({"returnCode":code}), Value::Null, true),
    };
    let receipt = project_backend(verb, planned, &code, &backend);
    wipe_document(&mut backend);
    receipt
}

#[derive(Serialize)]
struct RekeyRequest<'a> {
    phase: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_password: Option<&'a Value>,
}

#[derive(serde::Deserialize)]
struct RekeyReply<'a> {
    ok: bool,
    status: Option<&'a str>,
    buckets: Option<u64>,
    first_missing_signal: Option<&'a str>,
}

fn run_backblaze(command: &mut Command, request: RekeyRequest<'_>, deadline: Instant) -> Result<u64, Value> {
    let apply = request.phase == "apply";
    let refuse = |signal: &str, dispatched: bool| failure("flip-breaker", signal,
        json!({"phase":request.phase}), if apply && dispatched { Value::Null } else { json!(false) }, dispatched);
    let input = Wipe::json(&request, BACKBLAZE_INPUT_LIMIT)
        .ok_or_else(|| refuse("backblaze-rekey-request-invalid", false))?;
    let output = run_sync(command, Some(&input.0), deadline, Stream::Sensitive(LIMIT), Stream::Discard)
        .map_err(|error| refuse("backblaze-rekey-unavailable", !matches!(error, RunError::Spawn(_))))?;
    drop(input);
    let invalid = || refuse("backblaze-rekey-receipt-invalid", true);
    let stdout = output.stdout.as_ref().ok().filter(|stdout| !stdout.truncated()).ok_or_else(invalid)?;
    let reply: RekeyReply<'_> = serde_json::from_slice(stdout.as_bytes()).map_err(|_| invalid())?;
    if !reply.ok {
        return Err(refuse(reply.first_missing_signal.filter(|s| *s != "none" && valid_signal(s))
            .unwrap_or("backblaze-rekey-failed"), true));
    }
    if !output.status.success() || output.stdin.is_err() || reply.first_missing_signal.is_some() {
        return Err(invalid());
    }
    match (apply, reply.status, reply.buckets) {
        (false, Some("absent"), Some(0)) => Ok(0),
        (false, Some("ready"), Some(n)) | (true, Some("rekeyed"), Some(n)) if n > 0 => Ok(n),
        _ => Err(invalid()),
    }
}

fn apply_breaker(input: &Wipe<Vec<u8>>, owner_password: &Value, confirm: &Value, deadline: Instant) -> Value {
    let verb = "flip-breaker";
    let mut backblaze_rekey = "not_applicable";
    // The compiled status leaf identifies profiles that carry Backblaze.
    // A missing sbin stop on such a profile is a refusal, not an absent bucket.
    let stand_in = std::env::var_os("CADUCEUS_BACKBLAZE_REKEY_BIN");
    if cfg!(leaf_storage_backup_backblaze_status) || stand_in.is_some() {
        let command = || {
            let mut command = stand_in.as_ref().map_or_else(super::snake::staff_command, Command::new);
            command.arg(BACKBLAZE_REKEY_STOP);
            command
        };
        let preflight = RekeyRequest { phase: "preflight", owner_password: None };
        let buckets = match run_backblaze(&mut command(), preflight, deadline) {
            Ok(buckets) => buckets,
            Err(receipt) => return receipt,
        };
        let mut planned_doc = json!({"owner_password": owner_password,
            "confirm_evict_factory_skeleton_key": confirm, "planned": true});
        let planned_input = Wipe::json(&planned_doc, INPUT_LIMIT);
        wipe_document(&mut planned_doc);
        let Some(planned_input) = planned_input else {
            return failure(verb, "keyman-request-too-large", Value::Null, json!(false), false);
        };
        let checked = run_keyman(verb, &[], &planned_input, true, deadline);
        drop(planned_input);
        if checked["ok"] != true { return checked; }

        backblaze_rekey = if buckets == 0 { "absent" } else {
            let apply = RekeyRequest { phase: "apply", owner_password: Some(owner_password) };
            if let Err(receipt) = run_backblaze(&mut command(), apply, deadline) { return receipt; }
            "rekeyed"
        };
    }
    let mut receipt = run_keyman(verb, &[], input, false, deadline);
    if !receipt["details"].is_object() { receipt["details"] = json!({}); }
    receipt["details"]["backblaze_rekey"] = json!(backblaze_rekey);
    if backblaze_rekey == "rekeyed" {
        // A later Keyman failure cannot erase a completed Backblaze rekey.
        receipt["changed"] = json!(true);
        receipt["mutation_performed"] = json!(true);
        if let Some(final_receipt) = receipt["final_receipt"].as_object_mut() {
            final_receipt.insert("changed".into(), json!(true));
        }
    }
    receipt
}

fn project_backend(verb: &str, planned: bool, code: &Value, backend: &Value) -> Value {
    let claimed_ok = backend.get("ok").and_then(Value::as_bool);
    let canonical_final = backend.get("final_receipt");
    let final_ok = canonical_final.and_then(|part| part.get("ok"));
    let changed = canonical_final.and_then(|part| part.get("changed"))
        .or_else(|| backend.get("changed")).and_then(Value::as_bool);
    let signal = backend.get("first_missing_signal")
        .or_else(|| canonical_final.and_then(|part| part.get("first_missing_signal")));
    let invalid = || failure(verb, "keyman-crown-receipt-invalid",
        json!({"returnCode":code}), changed.map(Value::Bool).unwrap_or(Value::Null), true);
    let (Some(claimed_ok), Some(changed), Some(signal)) = (claimed_ok, changed, signal) else {
        return invalid();
    };
    if backend.get("schema").is_some_and(|schema| schema.as_str() != Some(KEYMAN_RECEIPT_SCHEMA))
        || backend.get("command").and_then(Value::as_str) != Some(verb)
        || final_ok.is_some_and(|ok| ok.as_bool() != Some(claimed_ok))
        || backend.pointer("/payload/planned").is_some_and(|value| value.as_bool() != Some(planned))
        || !(signal.is_string() || signal.is_null())
    {
        return invalid();
    }

    let signal = signal.as_str().filter(|s| valid_signal(s)).unwrap_or_else(|| {
        if signal.is_null() || signal.as_str() == Some("") { "none" } else { "keyman-crown-command-failed" }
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
    let could_change_to = backend.get("could_change_to").filter(|value| !value.is_null()).cloned().unwrap_or_else(|| json!([verb]));
    let final_receipt = canonical_final.cloned()
        .unwrap_or_else(|| json!({"ok":ok,"changed":changed,"first_missing_signal":(!ok).then_some(signal)}));
    json!({
        "schema": RECEIPT_SCHEMA, "ok": ok, "first_missing_signal": (!ok).then_some(signal),
        "mutation_performed": changed, "backend": "keyman-rust-crown", "command": verb,
        "changed": changed,
        "details": backend.get("payload").map(|payload| payload.get("details").unwrap_or(payload)),
        "observed": backend.get("observed"), "could_change_to": could_change_to,
        "attempt": backend.get("attempt").cloned().unwrap_or_else(|| json!({"returnCode":code,"attempted":true})),
        "final_receipt": final_receipt,
    })
}