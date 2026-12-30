mod reference;
pub(crate) use reference::chord_reference_names_secret;

use serde_json::Value;
include!(concat!(env!("OUT_DIR"), "/intent_secrets.rs"));

fn paths(intent: &str) -> &'static [&'static str] {
    INTENT_SECRETS.binary_search_by_key(&intent, |&(key, _)| key)
        .map(|index| INTENT_SECRETS[index].1).unwrap_or_default()
}

pub(crate) fn intent_reference(intent: &str, room: &str, path: &str) -> bool {
    paths(intent).iter().any(|field| reference::reference_matches(field, room, path))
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
    for path in paths(intent) {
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
    for path in paths(intent).iter().filter(|path| !path.starts_with("returns.") && !path.starts_with("payload.")) {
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
