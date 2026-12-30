// Match whole path segments, not names found anywhere in a document. A
// reference to a container containing a secret also carries that secret.
pub(crate) fn reference_matches(field: &str, room: &str, path: &str) -> bool {
    let Some(field) = field.strip_prefix(room).and_then(|field| field.strip_prefix('.')) else {
        return false;
    };
    path.is_empty() || field.split('.').zip(path.split('.')).all(|(part, name)| part == "*" || part == name)
}

pub(crate) fn chord_reference_names_secret<'a>(reference: &str, intent: &str,
    stage_intent: impl FnOnce(&str) -> Option<&'a str>, matches: impl Fn(&str, &str, &str) -> bool) -> bool {
    let (intent, path, receipt) = if let Some(path) = reference.strip_prefix("request.payload.") {
        (Some(intent), path, false)
    } else if let Some((id, path)) = reference.strip_prefix("stages.").and_then(|rest| rest.split_once(".receipt.")) {
        (stage_intent(id), path, true)
    } else {
        return false;
    };
    let parts: Vec<_> = path.split('.').collect();
    if parts.windows(2).any(|pair| pair == ["exousia", "pin"])
        || path == "flags" || path == "flags.exousia"
        || (receipt && matches!(path, "envelope" | "envelope.flags" | "envelope.flags.exousia")) {
        return true;
    }
    intent.is_some_and(|intent| {
        if !receipt {
            return matches(intent, "payload", path)
                || path.strip_prefix("flags.").is_some_and(|path| matches(intent, "flags", path));
        }
        if let Some(path) = path.strip_prefix("envelope.") {
            let (room, path) = path.split_once('.').unwrap_or((path, ""));
            return matches(intent, room, path)
                || (room == "payload" && path.strip_prefix("flags.").is_some_and(|path| matches(intent, "flags", path)));
        }
        (path == "payload" && matches(intent, "returns", ""))
            || (path == "details" && matches(intent, "payload", ""))
            || matches(intent, "returns", path)
            || path.strip_prefix("payload.").is_some_and(|path| matches(intent, "returns", path))
            || path.strip_prefix("details.").is_some_and(|path| matches(intent, "payload", path))
    })
}
