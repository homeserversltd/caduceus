use crate::error::CaduceusError;
use super::registry::NativeCommand;
use super::power_calibration::power_calibration_store_unavailable;
use super::receipt_adapters::native_error;

fn tab_visibility_lkg(command: NativeCommand, envelope: &serde_json::Value) -> serde_json::Value {
    use serde_json::{json, Value};
    let tab = envelope.pointer("/payload/tab").and_then(Value::as_str)
        .filter(|tab| !tab.is_empty() && tab.len() <= 64
            && tab.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'));
    let Some(tab) = tab else {
        return native_error("tab-visibility-lkg-tab-invalid", "request-invalid");
    };
    match command {
        NativeCommand::TabVisibilityLkgRead => match crate::stats::tab_visibility_lkg_read(tab) {
            Ok(row) => json!({"ok": true, "tab": tab, "present": row.is_some(), "elements": row.unwrap_or_default(), "first_missing_signal": null}),
            Err(_) => power_calibration_store_unavailable(),
        },
        NativeCommand::TabVisibilityLkgSet => {
            let Some(values) = envelope.pointer("/payload/elements").and_then(Value::as_array).filter(|v| !v.is_empty()) else {
                return native_error("tab-visibility-lkg-elements-invalid", "request-invalid");
            };
            let mut elements = Vec::new();
            for value in values {
                let Some(element) = value.as_str().filter(|s| !s.is_empty() && s.trim() == *s && !s.contains(['.', '/', '\\'])) else {
                    return native_error("tab-visibility-lkg-elements-invalid", "request-invalid");
                };
                if !elements.iter().any(|seen| seen == element) { elements.push(element.to_owned()); }
            }
            let start = std::time::Instant::now();
            let result = crate::stats::tab_visibility_lkg_set(tab, &elements);
            tab_visibility_lkg_deed("set", tab, start, result.is_ok());
            match result {
                Ok(()) => json!({"ok": true, "tab": tab, "elements": elements, "first_missing_signal": null}),
                Err(_) => power_calibration_store_unavailable(),
            }
        }
        NativeCommand::TabVisibilityLkgClear => {
            let start = std::time::Instant::now();
            let result = crate::stats::tab_visibility_lkg_clear(tab);
            if !matches!(result, Ok(false)) { tab_visibility_lkg_deed("clear", tab, start, result.is_ok()); }
            match result {
                Ok(cleared) => json!({"ok": true, "tab": tab, "cleared": cleared, "first_missing_signal": null}),
                Err(_) => power_calibration_store_unavailable(),
            }
        }
        _ => unreachable!(),
    }
}

fn tab_visibility_lkg_deed(verb: &str, tab: &str, started: std::time::Instant, ok: bool) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(serde_json::json!({
        "organ": "caduceus", "kind": "tab-visibility-lkg", "ok": ok,
        "level": if ok { "info" } else { "error" }, "message": "tab visibility snapshot deed",
        "attributes_redacted": {"who": "owner", "verb": verb, "target": tab,
            "outcome": if ok { "success" } else { "failed" },
            "signal": if ok { "none" } else { "caduceus-stats-store-unavailable" },
            "duration_ms": started.elapsed().as_millis().min(u64::MAX as u128) as u64}
    }));
}

pub(super) fn execute(command: NativeCommand, envelope: &serde_json::Value) -> Result<serde_json::Value, CaduceusError> {
    match command {
        command @ (NativeCommand::TabVisibilityLkgRead | NativeCommand::TabVisibilityLkgSet | NativeCommand::TabVisibilityLkgClear) => Ok(tab_visibility_lkg(command, envelope)),
        _ => unreachable!(),
    }
}
