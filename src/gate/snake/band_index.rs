//! Index and profile view of the Python staff shelf.
use super::{cli_path, shelf_root};
use crate::error::CaduceusError;
use serde_json::{json, Value};
use std::{fs, os::unix::fs::MetadataExt, path::{Path, PathBuf}, sync::{Arc, Mutex}};

pub fn safe_band_path(value: &str) -> Result<String, CaduceusError> {
    let value = value.trim_matches('/');
    if value.is_empty()
        || value.split('/').any(|p| {
            p.is_empty()
                || p == "."
                || p == ".."
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(CaduceusError::bad_request("caduceus-snake-band-path-invalid"));
    }
    Ok(value.into())
}
#[derive(Eq, PartialEq)]
struct FileStamp {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileStamp {
    fn read(path: &Path) -> Option<Self> {
        let metadata = fs::metadata(path).ok()?;
        Some(Self {
            device: metadata.dev(), inode: metadata.ino(), mode: metadata.mode(), size: metadata.size(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

type Fingerprint = Vec<(PathBuf, Option<FileStamp>)>;
struct CachedIndex {
    root: PathBuf,
    fingerprint: Fingerprint,
    entries: Arc<[Value]>,
}

fn unchanged(fingerprint: &Fingerprint) -> bool {
    fingerprint.iter().all(|(path, stamp)| FileStamp::read(path) == *stamp)
}

pub(super) fn cached_index_entries(root: &Path) -> Result<Arc<[Value]>, CaduceusError> {
    // Only the crossing shelf uses this cache. The flat stat sweep detects
    // in-place edits, renames and added JSON indexes at Python-only leaves.
    static CACHE: Mutex<Option<CachedIndex>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(entry) = cache.as_ref().filter(|entry| entry.root == root && unchanged(&entry.fingerprint)) {
        return Ok(Arc::clone(&entry.entries));
    }
    *cache = None;
    let mut fingerprint = Vec::new();
    let entries = Arc::from(walk_index(root, Some(&mut fingerprint))?);
    if unchanged(&fingerprint) {
        *cache = Some(CachedIndex { root: root.to_owned(), fingerprint, entries: Arc::clone(&entries) });
    }
    Ok(entries)
}

fn note_index(fingerprint: &mut Option<&mut Fingerprint>, path: &Path) {
    if let Some(fingerprint) = fingerprint.as_mut() {
        fingerprint.push((path.to_owned(), FileStamp::read(path)));
    }
}

/// Walk only children named by the authoritative recursive index chain.
pub fn index_entries(root: &Path) -> Result<Vec<Value>, CaduceusError> {
    walk_index(root, None)
}

fn walk_index(root: &Path, mut fingerprint: Option<&mut Fingerprint>) -> Result<Vec<Value>, CaduceusError> {
    let root_path = root.join("index.json");
    note_index(&mut fingerprint, &root_path);
    let text = fs::read_to_string(&root_path)
        .map_err(|error| CaduceusError::unavailable("caduceus-agathodaimon-index-missing").caused_by(error))?;
    let root_index: Value = serde_json::from_str(&text)
        .map_err(|error| CaduceusError::unavailable("caduceus-agathodaimon-index-invalid").caused_by(error))?;
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new(), root_index, false)];
    while let Some((dir, prefix, index, terminal_ok)) = stack.pop() {
        let children = if let Some(value) = index.get("children") {
            value
                .as_array()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-index-children-invalid"))?
                .as_slice()
        } else if let Some(value) = index.get("entries") {
            value
                .as_array()
                .ok_or_else(|| CaduceusError::unavailable("caduceus-agathodaimon-index-children-invalid"))?
                .as_slice()
        } else if terminal_ok {
            &[][..]
        } else {
            return Err(CaduceusError::unavailable("caduceus-agathodaimon-index-children-missing"));
        };
        for child in children {
            let (name, parent_meta) = match child {
                Value::String(s) => (s.clone(), Value::Object(Default::default())),
                Value::Object(m) => {
                    let name = m
                        .get("path")
                        .or_else(|| m.get("name"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| CaduceusError::unavailable("caduceus-index-child-invalid"))?
                        .to_owned();
                    (name, Value::Object(m.clone()))
                }
                _ => return Err(CaduceusError::unavailable("caduceus-index-child-invalid")),
            };
            if name.is_empty()
                || name
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return Err(CaduceusError::unavailable("caduceus-index-child-invalid"));
            }
            let child_dir = dir.join(&name);
            let index_path = child_dir.join("index.json");
            note_index(&mut fingerprint, &index_path);
            let indexed = index_path.is_file();
            let child_index: Value = if indexed {
                let child_text = fs::read_to_string(&index_path)
                    .map_err(|error| CaduceusError::unavailable("caduceus-index-child-missing").with_wire_message(format!("caduceus-index-child-missing:{name}")).caused_by(error))?;
                serde_json::from_str(&child_text)
                    .map_err(|error| CaduceusError::unavailable("caduceus-index-child-invalid").with_wire_message(format!("caduceus-index-child-invalid:{name}")).caused_by(error))?
            } else {
                let python_index = child_dir.join("index.py");
                note_index(&mut fingerprint, &python_index);
                if !python_index.is_file() {
                    return Err(CaduceusError::unavailable("caduceus-index-child-missing").with_wire_message(format!("caduceus-index-child-missing:{name}")));
                }
                json!({})
            };
            let mut meta = child_index.clone();
            if let (Some(parent), Some(child)) = (parent_meta.as_object(), meta.as_object_mut()) {
                for (key, value) in parent {
                    child.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
            let band = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if let Some(m) = meta.as_object_mut() {
                m.insert("bandPath".into(), band.clone().into());
                m.insert(
                    "indexPath".into(),
                    index_path.to_string_lossy().into_owned().into(),
                );
                let face = child_index
                    .get("face")
                    .and_then(Value::as_str)
                    .unwrap_or("index.py");
                m.insert("face".into(), face.into());
                m.insert(
                    "facePath".into(),
                    child_dir.join(face).to_string_lossy().into_owned().into(),
                );
                if let Some(p) = child_index.get("profiles") {
                    m.insert("profiles".into(), p.clone());
                }
            }
            out.push(meta);
            if indexed {
                stack.push((child_dir, band, child_index, true));
            }
        }
    }
    Ok(out)
}
pub(super) fn profile_allows(v: &Value, p: &str) -> bool {
    v.get("profiles")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|x| x.as_str() == Some(p)))
        .unwrap_or(true)
}
pub(super) fn active_profile() -> &'static str {
    crate::protocol::profile_routes::ACTIVE_PROFILE
}
pub fn list() -> Result<Value, CaduceusError> {
    let p = active_profile();
    let mut bands = index_entries(&shelf_root())?;
    bands.retain(|v| profile_allows(v, p));
    Ok(
        json!({"schema":"caduceus.staff.library.list.v1","ok":true,"profile":p,"bands":bands,"count":bands.len(),"first_missing_signal":null}),
    )
}
pub fn status(band: Option<&str>) -> Value {
    let root = shelf_root();
    let cli = cli_path();
    let mut body = json!({"schema":"caduceus.staff.library.status.v1","ok":true,"profile":active_profile(),"shelfRoot":root,"shelfPresent":root.is_dir(),"cliEntry":cli,"cliEntryResolved":cli.is_file(),"first_missing_signal":null});
    if let Ok(es) = index_entries(&root) {
        body["indexedBands"] = json!(es);
        if let Some(b) = band.and_then(|b| safe_band_path(b).ok()) {
            if let Some(e) = es.iter().find(|v| {
                v.get("bandPath").and_then(Value::as_str) == Some(&b)
                    && profile_allows(v, active_profile())
            }) {
                body["bandPath"] = b.into();
                body["facePath"] = e.get("facePath").cloned().unwrap_or(Value::Null);
                body["bandPresent"] = Value::Bool(
                    e.get("facePath")
                        .and_then(Value::as_str)
                        .is_some_and(|p| Path::new(p).is_file()),
                );
            }
        }
    } else {
        body["first_missing_signal"] = json!("caduceus-agathodaimon-index-missing");
    }
    body
}
