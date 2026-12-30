use serde_json::{json, Value};
use std::sync::atomic::{compiler_fence, Ordering};
use std::{collections::HashSet, sync::OnceLock};

const REDACTED: &str = "[REDACTED]";

include!(concat!(env!("OUT_DIR"), "/public_schema_secrets.rs"));

mod reference;
pub(crate) use reference::chord_reference_names_secret;
include!("secret_names.rs");

/// Zero the initialized bytes in this buffer, not spare capacity or earlier copies.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: each byte is live, aligned, and exclusively borrowed for the write.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub(crate) fn wipe_string(text: &mut String) {
    // SAFETY: only initialized bytes are touched. Every byte becomes NUL,
    // restoring valid UTF-8 before the String can be accessed again.
    wipe_bytes(unsafe { text.as_mut_vec() });
}

/// The context-free union used by shared surfaces. Keep `value` out of this
/// list: it is sensitive only where a public schema or intent says so.
fn generic_secret_field(name: &str) -> bool {
    let name = normalized(name);
    static COOKED_NAMES: OnceLock<HashSet<String>> = OnceLock::new();
    let cooked = COOKED_NAMES.get_or_init(|| SECRET_PATHS.iter()
        .flat_map(|(_, paths)| paths.iter())
        .filter_map(|path| path.rsplit('.').next())
        .filter(|key| !matches!(*key, "*" | "value"))
        .map(normalized).collect());
    name != "value" && !sshd_directive(&name) && (cooked.contains(&name) || chord_secret_field(&name)
        || matches!(name.as_str(), "thegamesdbapikey" | "screenscraperapikey" | "applicationkey" | "skeletonpassphrase")
        || ["password", "passwd", "token", "secret", "capability", "privatekey"]
            .iter()
            .any(|needle| name.contains(needle)))
}

fn paths_for(scope: Option<&str>) -> &'static [&'static str] {
    scope.and_then(|scope| SECRET_PATHS.binary_search_by_key(&scope, |&(id, _)| id).ok())
        .map(|index| SECRET_PATHS[index].1)
        .unwrap_or_default()
}

fn is_sibling_needle(text: &str) -> bool {
    !text.is_empty()
        && text != REDACTED
        && !["yes", "no", "true", "false"]
            .iter()
            .any(|literal| text.eq_ignore_ascii_case(literal))
}

fn collect_strings(value: &Value, secrets: &mut HashSet<String>) {
    match value {
        Value::String(text) if is_sibling_needle(text) => {
            secrets.insert(text.clone());
        }
        Value::Array(values) => values.iter().for_each(|value| collect_strings(value, secrets)),
        Value::Object(values) => values.values().for_each(|value| collect_strings(value, secrets)),
        _ => {}
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ScrubScope<'a> {
    Generic,
    HouseholdPublicConfig,
    Intent(&'a str),
}

// Match pointer segments, not concatenated keys (a key can contain '/').
#[derive(Clone, Copy, PartialEq, Eq)]
enum Segment<'a> {
    Key(&'a str),
    Index,
}

#[derive(Clone, Copy)]
struct PublicStructure {
    pin_status: bool,
    register: Option<&'static [Segment<'static>]>,
}

impl PublicStructure {
    fn new(scope: ScrubScope<'_>, root: &Value) -> Self {
        use Segment::Key;
        let register: Option<&'static [Segment<'static>]> = match scope {
            ScrubScope::HouseholdPublicConfig => Some(&[Key("secrets")]),
            ScrubScope::Intent("appliance/household-config/read-the-whole-public-household-config") => {
                Some(&[Key("document"), Key("secrets")])
            }
            ScrubScope::Intent("appliance/household-config/read-one-public-household-config-value-by-its-path")
                if root.get("path").and_then(Value::as_str) == Some("secrets") =>
            {
                Some(&[Key("value")])
            }
            _ => None,
        };
        let pin_status = matches!(scope, ScrubScope::Intent(
            "appliance/exousia-attendance/status-vault-unlock-and-pin-required-in-one-read"
        ));
        Self { pin_status, register }
    }

    fn register_tail<'p, 'k>(self, path: &'p [Segment<'k>]) -> Option<&'p [Segment<'k>]> {
        path.strip_prefix(self.register?)
    }

    // A covered field must pass its shape check before either walk can descend.
    // Uncovered fields keep the existing schema and name-based redaction.
    fn shape(self, path: &[Segment<'_>], value: &Value) -> Option<bool> {
        use Segment::{Index, Key};
        if self.pin_status {
            match path {
                [Key("pin")] => return Some(value.is_object()),
                [Key("pin"), Key(name)] => {
                    return Some(matches!(*name, "pin_required" | "readable") && value.is_boolean());
                }
                _ => {}
            }
        }
        match self.register_tail(path)? {
            [] => Some(value.is_object()),
            [Key(name)] => Some(matches!(*name, "entries" | "guided") && value.is_array()),
            [Key("entries" | "guided"), Index] => Some(value.is_object()),
            [Key("entries"), Index, Key("new_password")] => Some(value.is_boolean()),
            [Key("guided"), Index, Key("password_label")] => Some(value.is_string()),
            [.., Key("value")] => Some(false),
            _ => None,
        }
    }

    fn redact(self, path: &[Segment<'_>], value: &Value) -> bool {
        match self.shape(path, value) {
            Some(allowed) => !allowed,
            None => matches!(path.last(), Some(Segment::Key(name))
                if generic_secret_field(name) && !value.is_null()),
        }
    }
}

fn collect_generic_secrets<'a>(
    value: &'a Value,
    structure: PublicStructure,
    path: &mut Vec<Segment<'a>>,
    secrets: &mut HashSet<String>,
) {
    if structure.redact(path, value) {
        collect_strings(value, secrets);
        return;
    }
    match value {
        Value::Array(values) => {
            path.push(Segment::Index);
            for value in values {
                collect_generic_secrets(value, structure, path, secrets);
            }
            path.pop();
        }
        Value::Object(values) => {
            for (key, value) in values {
                path.push(Segment::Key(key));
                collect_generic_secrets(value, structure, path, secrets);
                path.pop();
            }
        }
        _ => {}
    }
}

fn collect_path_secret(value: &Value, parts: &[&str], secrets: &mut HashSet<String>) {
    let Some((part, rest)) = parts.split_first() else {
        collect_strings(value, secrets);
        return;
    };
    match (*part, value) {
        ("*", Value::Array(values)) => values
            .iter()
            .for_each(|value| collect_path_secret(value, rest, secrets)),
        ("*", Value::Object(values)) => values
            .values()
            .for_each(|value| collect_path_secret(value, rest, secrets)),
        (name, Value::Object(values)) => {
            if let Some(value) = values.get(name) {
                collect_path_secret(value, rest, secrets);
            }
        }
        _ => {}
    }
}

/// Return text values that must also be scrubbed from sibling result strings.
/// The values are used only in-process and are never logged or returned.
pub(crate) fn secret_values(value: &Value, scope: Option<&str>) -> Vec<String> {
    collect_secret_values(value, scope, PublicStructure::new(ScrubScope::Generic, value))
}

fn collect_secret_values(value: &Value, intent: Option<&str>, structure: PublicStructure) -> Vec<String> {
    let mut secrets = HashSet::new();
    collect_generic_secrets(value, structure, &mut Vec::new(), &mut secrets);
    collect_scoped(value, intent, &mut secrets);
    let mut secrets: Vec<_> = secrets.into_iter().collect();
    secrets.sort_unstable_by(|left, right| {
        right
            .len()
            .cmp(&left.len())
            .then_with(|| left.cmp(right))
    });
    secrets
}

/// Pick the first known scope carried by an envelope. Public intent IDs are
/// stored without `schema/intents/`; crossing envelopes add `caduceus-`.
pub(crate) fn scope_from_envelope(value: &Value) -> Option<String> {
    let known = |candidate: &str| {
        SECRET_PATHS
            .iter()
            .any(|(id, _)| *id == candidate)
    };
    if let Some(intent) = value.get("intent_id").and_then(Value::as_str) {
        if known(intent) {
            return Some(intent.to_owned());
        }
        if let Some(intent) = intent.strip_prefix("caduceus-") {
            if known(intent) {
                return Some(intent.to_owned());
            }
        }
    }
    value
        .get("schema")
        .and_then(Value::as_str)
        .filter(|schema| known(schema))
        .map(str::to_owned)
}

fn redact_path(value: &mut Value, parts: &[&str]) {
    let Some((part, rest)) = parts.split_first() else {
        if !value.is_null() {
            *value = json!(REDACTED);
        }
        return;
    };
    match (*part, value) {
        ("*", Value::Array(values)) => values
            .iter_mut()
            .for_each(|value| redact_path(value, rest)),
        ("*", Value::Object(values)) => values
            .values_mut()
            .for_each(|value| redact_path(value, rest)),
        (name, Value::Object(values)) => {
            if let Some(value) = values.get_mut(name) {
                redact_path(value, rest);
            }
        }
        _ => {}
    }
}

fn scrub_text(text: &str, secrets: &[String]) -> String {
    secrets
        .iter()
        .fold(text.to_owned(), |text, secret| text.replace(secret, REDACTED))
}

fn field_scope(value: &Value) -> Option<&str> {
    ["schema", "transition", "intent"].iter().find_map(|key| {
        let id = value.get(*key)?.as_str()?;
        (!paths_for(Some(id)).is_empty()).then_some(id)
    })
}

fn scopes(scope: Option<&str>, own: Option<&str>) -> impl Iterator<Item = &'static [&'static str]> {
    [paths_for(scope), paths_for(own)].into_iter()
}

fn collect_scoped(value: &Value, scope: Option<&str>, secrets: &mut HashSet<String>) {
    let own = field_scope(value);
    for path in scopes(scope, own).flatten() {
        let parts: Vec<_> = path.split('.').collect();
        collect_path_secret(value, &parts, secrets);
        // Chord stage arguments are already a payload projection.
        if let Some(rest) = parts.strip_prefix(&["payload"]) {
            collect_path_secret(value, rest, secrets);
        }
    }
    match value {
        Value::Array(items) => items.iter().for_each(|item| collect_scoped(item, scope, secrets)),
        Value::Object(fields) => fields.iter().for_each(|(name, field)| {
            let inherited = matches!(name.as_str(), "envelope" | "rawEnvelope" | "request" | "receiptPayload" | "arguments").then_some(own.or(scope)).flatten();
            collect_scoped(field, inherited, secrets);
        }),
        _ => {},
    }
}

fn scrub_node<'a>(
    value: &'a mut Value,
    scope: Option<&str>,
    structure: PublicStructure,
    path: &mut Vec<Segment<'a>>,
    secrets: &[String],
) {
    if structure.redact(path, value) {
        *value = json!(REDACTED);
        return;
    }
    let own = field_scope(value).map(str::to_owned);
    for path in scopes(scope, own.as_deref()).flatten() {
        let parts: Vec<_> = path.split('.').collect();
        redact_path(value, &parts);
        if let Some(rest) = parts.strip_prefix(&["payload"]) {
            redact_path(value, rest);
        }
    }
    match value {
        Value::String(text) => {
            if text != REDACTED {
                *text = scrub_text(text, secrets);
            }
        }
        Value::Array(items) => {
            path.push(Segment::Index);
            for item in items {
                scrub_node(item, scope, structure, path, secrets);
            }
            path.pop();
        }
        Value::Object(fields) => {
            for (name, field) in fields {
                path.push(Segment::Key(name));
                if structure.register_tail(path).is_none()
                    && matches!(name.as_str(), "schema" | "transition" | "intent_id" | "firstMissingSignal" | "first_missing_signal")
                {
                    // Protocol identifiers keep their text outside the public register.
                    if structure.redact(path, field) {
                        *field = json!(REDACTED);
                    }
                } else {
                    let inherited = matches!(name.as_str(), "envelope" | "rawEnvelope" | "request" | "receiptPayload" | "arguments")
                        .then_some(own.as_deref().or(scope)).flatten();
                    scrub_node(field, inherited, structure, path, secrets);
                }
                path.pop();
            }
        }
        _ => {}
    }
}

/// Existing schema-aware callers do not get structural exemptions.
pub(crate) fn scrub(value: &mut Value, intent: Option<&str>) {
    scrub_with_structure(value, intent, PublicStructure::new(ScrubScope::Generic, value));
}

/// Redact a public document or trusted door receipt in its exact structural scope.
pub(crate) fn scrub_scoped(value: &mut Value, scope: ScrubScope<'_>) {
    let intent = match scope {
        ScrubScope::Intent(intent) => Some(intent),
        _ => None,
    };
    scrub_with_structure(value, intent, PublicStructure::new(scope, value));
}

fn scrub_with_structure(value: &mut Value, intent: Option<&str>, structure: PublicStructure) {
    let secrets = collect_secret_values(value, intent, structure);
    scrub_node(value, intent, structure, &mut Vec::new(), &secrets);
    for mut secret in secrets {
        wipe_string(&mut secret);
    }
}

pub(crate) fn intent_reference(intent: &str, room: &str, path: &str) -> bool {
    paths_for(Some(intent)).iter().any(|field| reference::reference_matches(field, room, path))
}

fn visit(value: &mut Value, fields: &[&str], redact: &mut impl FnMut(&mut Value)) {
    let Some((field, rest)) = fields.split_first() else {
        if !(value.is_null() || value.as_object().is_some_and(|fields| fields.is_empty())) {
            redact(value);
        }
        return;
    };
    if *field == "*" {
        if let Some(array) = value.as_array_mut() {
            for child in array { visit(child, rest, redact); }
        } else if let Some(object) = value.as_object_mut() {
            for child in object.values_mut() { visit(child, rest, redact); }
        }
    } else if let Some(child) = value.get_mut(field) {
        visit(child, rest, redact);
    }
}

fn in_room(value: &mut Value, intent: &str, room: &str, redact: &mut impl FnMut(&mut Value)) {
    for path in paths_for(Some(intent)) {
        if let Some(path) = path.strip_prefix(room).and_then(|path| path.strip_prefix('.')) {
            visit(value, &path.split('.').collect::<Vec<_>>(), redact);
        }
    }
}

pub(crate) fn payload(value: &mut Value, intent: &str, mut redact: impl FnMut(&mut Value)) {
    in_room(value, intent, "payload", &mut redact);
    if let Some(flags) = value.get_mut("flags") {
        in_room(flags, intent, "flags", &mut redact);
        visit(flags, &["exousia", "pin"], &mut redact);
    }
}

pub(crate) fn envelope(value: &mut Value, intent: &str, mut redact: impl FnMut(&mut Value)) {
    visit(value, &["flags", "exousia", "pin"], &mut redact);
    if let Some(body) = value.get_mut("payload") { payload(body, intent, &mut redact); }
    for path in paths_for(Some(intent)).iter().filter(|path| !path.starts_with("returns.") && !path.starts_with("payload.")) {
        visit(value, &path.split('.').collect::<Vec<_>>(), &mut redact);
    }
}

pub(crate) fn receipt(value: &mut Value, intent: &str, mut redact: impl FnMut(&mut Value)) {
    in_room(value, intent, "returns", &mut redact);
    if let Some(flags) = value.get_mut("flags") {
        in_room(flags, intent, "flags", &mut redact);
        visit(flags, &["exousia", "pin"], &mut redact);
    }
    if let Some(body) = value.get_mut("payload") { in_room(body, intent, "returns", &mut redact); }
    if let Some(body) = value.get_mut("details") { in_room(body, intent, "payload", &mut redact); }
    if let Some(body) = value.get_mut("envelope") { envelope(body, intent, &mut redact); }
}
