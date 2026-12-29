//! Read-only Xenia register projection shared by route and PID 2 readers.
use serde_json::Value;
use std::path::Path;

#[cfg(leaf_pid2)]
use std::collections::HashSet;

pub(crate) enum RegisterReadError {
    Read(std::io::Error),
    Json(serde_json::Error),
}

/// Read and decode the register bytes, leaving schema validation to its owner.
pub(crate) fn read_register_file(
    path: &Path,
) -> Result<Option<Value>, RegisterReadError> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(RegisterReadError::Json),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(RegisterReadError::Read(error)),
    }
}

#[cfg(leaf_pid2)]
pub(crate) fn blob_guest_id(entry: &Value) -> Option<&str> {
    let source = entry.get("source")?;
    let release = source.get("kind").is_none_or(|kind| kind.as_str() == Some("release"))
        && source
            .get("release_repo")
            .and_then(Value::as_str)
            .is_some_and(|repo| !repo.is_empty());
    if release && entry["kind"].as_str() == Some("cartridge-process") {
        entry["id"].as_str()
    } else {
        None
    }
}

#[cfg(leaf_pid2)]
pub(crate) fn blob_guest_unit(entry: &Value) -> Option<String> {
    blob_guest_id(entry).map(|id| format!("{id}.service"))
}

#[cfg(leaf_pid2)]
pub(crate) fn has_blob_guest(register: &Value, id: &str) -> bool {
    register["xenoi"].get(id).and_then(blob_guest_id) == Some(id)
}

#[cfg(leaf_pid2)]
pub(crate) fn registered_blob_guest_units(
    register: &Value,
    staged: &HashSet<String>,
) -> Vec<String> {
    let mut units: Vec<_> = register["xenoi"]
        .as_object()
        .into_iter()
        .flat_map(|entries| entries.iter())
        .filter(|(id, _)| !staged.contains(*id))
        .filter_map(|(_, entry)| blob_guest_unit(entry))
        .collect();
    units.sort_unstable();
    units
}
