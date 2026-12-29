use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const OBSERVATION_FAILED: &str = "harmonia-feed-observation-failed";
const OBJECT_REQUIRED: &str = "harmonia-feed-object-required";
const CACHE_TTL: Duration = Duration::from_secs(60);
const FEED_TIMEOUT: Duration = Duration::from_secs(10);
const FEED_MAX_BYTES: usize = 16 * 1024 * 1024;
static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

struct Cached {
    stamp: Stamp,
    at: Instant,
    badge: Value,
}

type Stamp = Vec<(PathBuf, Option<FileStamp>)>;

#[derive(PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

fn file_stamp(path: &Path) -> io::Result<Option<FileStamp>> {
    match fs::metadata(path) {
        Ok(m) => Ok(Some(FileStamp {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

struct Inputs {
    state_dir: PathBuf,
    feed: Option<PathBuf>,
    subscription: PathBuf,
    hotfix_dir: PathBuf,
    ledger: PathBuf,
    cacheable: bool,
}

fn preferred(first: PathBuf, fallback: PathBuf) -> PathBuf {
    if first.exists() {
        first
    } else {
        fallback
    }
}

impl Inputs {
    fn current() -> Self {
        let state_dir = crate::shared::config::path("/var/lib/harmonia");
        let receipts = state_dir.join("receipts");
        let feed = std::env::var_os("HARMONIA_FEED_PATH").map(PathBuf::from);
        let receipt_override = std::env::var_os("HARMONIA_RECEIPT_DIR");
        let subscription_override = std::env::var_os("HARMONIA_SUBSCRIPTION_PATH");
        let cacheable =
            feed.is_none() && receipt_override.is_none() && subscription_override.is_none();
        let receipt_dir = receipt_override.map(PathBuf::from).unwrap_or_else(|| {
            preferred(
                receipts.join("hometv-update-latest"),
                receipts.join("tv-update-latest"),
            )
        });
        let ledger_dir = receipt_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let ledger = preferred(
            ledger_dir.join("hometv-ledger.jsonl"),
            ledger_dir.join("tv-ledger.jsonl"),
        );
        let subscription = subscription_override
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("subscription.json"));
        Self {
            state_dir,
            feed,
            subscription,
            hotfix_dir: receipt_dir.join("hotfixes"),
            ledger,
            cacheable,
        }
    }

    fn hotfixes(&self) -> io::Result<Vec<PathBuf>> {
        let dir = match fs::read_dir(&self.hotfix_dir) {
            Ok(dir) => dir,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(Vec::new())
            }
            Err(e) => return Err(e),
        };
        let mut paths = Vec::new();
        for entry in dir {
            let entry = entry?;
            if entry.file_name().as_encoded_bytes().ends_with(b".json") {
                paths.push(entry.path());
            }
        }
        paths.sort_unstable();
        Ok(paths)
    }

    fn stamp(&self, hotfixes: &[PathBuf]) -> io::Result<Stamp> {
        [
            self.state_dir.join("harmonia.sqlite3"),
            self.state_dir.join("harmonia.sqlite3-wal"),
            self.subscription.clone(),
            self.hotfix_dir.clone(),
            self.ledger.clone(),
        ]
        .into_iter()
        .chain(hotfixes.iter().cloned())
        .map(|path| Ok((path.clone(), file_stamp(&path)?)))
        .collect()
    }
}

pub(crate) async fn read_badge(name: &str) -> Value {
    let result = crate::gate::blocking_task(name, observe)
        .await
        .unwrap_or(Err(OBSERVATION_FAILED));
    let mut badge =
        result.unwrap_or_else(|signal| json!({"ok": false, "firstMissingSignal": signal}));
    badge["verb"] = json!("badge");
    badge["host"] = json!(hostname());
    let now = chrono::Utc::now();
    let precision = if now.timestamp_subsec_micros() == 0 {
        chrono::SecondsFormat::Secs
    } else {
        chrono::SecondsFormat::Micros
    };
    badge["timestamp"] = json!(now.to_rfc3339_opts(precision, true));
    badge
}

fn observe() -> Result<Value, &'static str> {
    let inputs = Inputs::current();
    let hotfixes = inputs.hotfixes();
    let stamp = if inputs.cacheable {
        hotfixes
            .as_ref()
            .ok()
            .and_then(|paths| inputs.stamp(paths).ok())
    } else {
        None
    };
    if let Some(stamp) = &stamp {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = cache
            .as_ref()
            .filter(|hit| &hit.stamp == stamp && hit.at.elapsed() < CACHE_TTL)
        {
            return Ok(hit.badge.clone());
        }
    }

    let at = Instant::now();
    let badge = compute(&inputs, &hotfixes.unwrap_or_default())?;
    // A producer may change during the read. Answer this request, but don't
    // cache the observation under a snapshot that no longer describes it.
    if let Some(stamp) = stamp {
        let after = Inputs::current();
        if after.cacheable
            && after
                .hotfixes()
                .and_then(|paths| after.stamp(&paths))
                .ok()
                .as_ref()
                == Some(&stamp)
        {
            let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if cache.as_ref().is_none_or(|other| other.at <= at) {
                *cache = Some(Cached {
                    stamp,
                    at,
                    badge: badge.clone(),
                });
            }
        }
    }
    Ok(badge)
}

fn pending_paths(feed_path: Option<&Path>) -> Result<Vec<String>, &'static str> {
    let bytes = if let Some(path) = feed_path {
        fs::read(path).map_err(|_| OBSERVATION_FAILED)?
    } else {
        let mut command = Command::new(crate::shared::paths::HARMONIA_BIN);
        command.args(["interactable", "list", "--json"]);
        let output = crate::shared::command::capture_sync(
            &mut command,
            None,
            Instant::now() + FEED_TIMEOUT,
            FEED_MAX_BYTES,
            0,
        )
        .map_err(|_| OBSERVATION_FAILED)?;
        if !output.status.success() {
            return Err(OBSERVATION_FAILED);
        }
        output.stdout
    };
    let feed: Value = serde_json::from_slice(&bytes).map_err(|_| OBSERVATION_FAILED)?;
    let feed = feed.as_object().ok_or(OBJECT_REQUIRED)?;
    let rows = if feed.get("schema").and_then(Value::as_str) == Some("harmonia.receipt.v1") {
        if feed.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(OBSERVATION_FAILED);
        }
        feed.get("payload")
            .and_then(Value::as_object)
            .ok_or(OBJECT_REQUIRED)?
    } else {
        feed
    };
    Ok(rows
        .get("interactables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| !truthy(row.get("silenced")) && !truthy(row.get("has_run")))
        .filter_map(|row| row.get("target_path").and_then(Value::as_str))
        .map(|path| {
            path.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        })
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn optional_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn unresolved_hotfixes(subscription: &Path, paths: &[PathBuf]) -> usize {
    let subscription = optional_json(subscription);
    let ledger = subscription
        .as_ref()
        .and_then(|s| s.get("hotfix_ledger"))
        .and_then(Value::as_object);
    paths
        .iter()
        .filter(|path| {
            let Some(item) = optional_json(path) else {
                return false;
            };
            if item.get("lifecycle").and_then(Value::as_str) == Some("blocked") {
                return true;
            }
            if item.get("eligibility_comparison").and_then(Value::as_str) != Some("nonempty") {
                return false;
            }
            let id = match item.get("hotfix_id").filter(|id| truthy(Some(id))) {
                Some(Value::String(id)) => id.clone(),
                Some(Value::Bool(id)) => if *id { "True" } else { "False" }.to_owned(),
                Some(id) => id.to_string(),
                None => path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            };
            !ledger.is_some_and(|ledger| ledger.contains_key(&id))
        })
        .count()
}

fn failed_latest_run(path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else {
        return 0;
    };
    let mut latest = String::new();
    let mut failures = HashMap::<String, usize>::new();
    for line in text.split_terminator([
        '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ]) {
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(run_id) = row.get("run_id").and_then(Value::as_str) else {
            continue;
        };
        latest.clear();
        latest.push_str(run_id);
        if row.get("ok").and_then(Value::as_bool) == Some(false) {
            *failures.entry(run_id.to_owned()).or_default() += 1;
        }
    }
    failures.get(&latest).copied().unwrap_or_default()
}

fn compute(inputs: &Inputs, hotfixes: &[PathBuf]) -> Result<Value, &'static str> {
    let pending = pending_paths(inputs.feed.as_deref())?;
    let hotfix_count = unresolved_hotfixes(&inputs.subscription, hotfixes);
    let failed_module_count = failed_latest_run(&inputs.ledger);
    let (class, tooltip) = if hotfix_count != 0 {
        ("bad", "An update needs attention".to_owned())
    } else if failed_module_count != 0 {
        ("bad", "Last update failed".to_owned())
    } else if !pending.is_empty() {
        let mut tooltip = if pending.len() == 1 {
            "1 update waiting".to_owned()
        } else {
            format!("{} updates waiting", pending.len())
        };
        for path in &pending {
            tooltip.push_str("\n• ");
            tooltip.push_str(path);
        }
        ("medium", tooltip)
    } else {
        ("good", "Up to date".to_owned())
    };
    Ok(json!({
        "ok": true, "firstMissingSignal": "none", "text": "󰚰", "class": class,
        "tooltip": tooltip, "pending_count": pending.len(), "hotfix_count": hotfix_count,
        "failed_module_count": failed_module_count,
    }))
}

fn hostname() -> String {
    let mut bytes = [0_u8; 256];
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return String::new();
    }
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
