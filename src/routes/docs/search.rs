use crate::shared::paths;
use super::{hidden_for_profile, open_document, read_document, valid_page_path};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;

struct Document {
    path: String,
    title: String,
    text: String,
    appliance: String,
    score: usize,
}

fn walk(dir: &File, prefix: &str, paths: &mut Vec<String>) -> std::io::Result<()> {
    // Enumerate through the already-open directory, never through a symlink.
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if !valid_page_path(&path) { continue; }
        let Ok(name) = CString::new(name) else { continue };
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if fd < 0 { continue; }
        let file = unsafe { File::from_raw_fd(fd) };
        let Ok(metadata) = file.metadata() else { continue };
        if metadata.is_dir() {
            walk(&file, &path, paths)?;
        } else if metadata.is_file() && path.ends_with(".md") {
            paths.push(path);
        }
    }
    Ok(())
}

fn title(path: &str, text: &str) -> String {
    text.lines().find_map(|line| line.trim().strip_prefix("# "))
        .map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path).trim_end_matches(".md").to_owned())
}

fn appliance(path: &str) -> &str {
    match path.split('/').next().unwrap_or_default() {
        "homeserver" => "homeserver", "homesi" => "homesi", "hometv" => "hometv", _ => "shared"
    }
}

fn base_sku(profile: &str) -> Option<&'static str> {
    let profile = profile.strip_prefix("test-").unwrap_or(profile);
    match profile.strip_suffix("-monad").unwrap_or(profile) {
        "homeserver" => Some("homeserver"),
        "homesi" => Some("homesi"),
        "hometv" => Some("hometv"),
        _ => None,
    }
}

fn active_sku(profile: &str) -> Option<&'static str> {
    base_sku(profile).or_else(|| {
        // The config resolver can collapse lab aliases to specula. Recover their
        // SKU for ranking only; scope and read URLs still use the resolved profile.
        let text = fs::read_to_string(crate::shared::config::path(paths::APPLIANCE_PROFILE)).ok()?;
        let paper: serde_json::Value = serde_json::from_str(&text).ok()?;
        base_sku(&paper.get("profile")?.as_str()?.to_ascii_lowercase())
    })
}

fn profile_rank(appliance: &str, active_sku: Option<&str>) -> usize {
    match appliance {
        sku if Some(sku) == active_sku => 0,
        "shared" => 1,
        _ => 2,
    }
}

fn summary(text: &str) -> String {
    let mut paragraph = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("```") || line.starts_with("~~~") { fenced = !fenced; continue; }
        if fenced { continue; }
        if line.is_empty() {
            if !paragraph.is_empty() { break; }
            continue;
        }
        if line.starts_with('#') || line.starts_with('!') || line.starts_with('>') || line.starts_with('|') || line.starts_with('-') || line.starts_with('*') || line.starts_with("<!--") {
            if !paragraph.is_empty() { break; }
            continue;
        }
        paragraph.push(line);
    }
    paragraph.join(" ").chars().take(240).collect()
}

fn score(path: &str, title: &str, text: &str, terms: &[String]) -> usize {
    let p = path.to_lowercase();
    let t = title.to_lowercase();
    let body = text.to_lowercase();
    let headings = text.lines().filter(|l| l.starts_with("## ") || l.starts_with("### ")).collect::<Vec<_>>().join(" ").to_lowercase();
    let mut total = 0;
    let mut matched = 0;
    for term in terms {
        let count = body.matches(term).count().min(20);
        let points = usize::from(p.contains(term)) * 30 + usize::from(t.contains(term)) * 25 + usize::from(headings.contains(term)) * 12 + count;
        if points > 0 { matched += 1; total += points; }
    }
    if matched == terms.len() && matched > 1 { total += matched * 20; }
    total
}

fn resolve_link(source: &str, link: &str) -> Option<String> {
    let target = link.split(['#', '?']).next()?;
    if target.starts_with('/') || target.contains(':') || !target.ends_with(".md") { return None; }
    let mut parts: Vec<&str> = source.split('/').collect();
    parts.pop();
    for component in target.split('/') {
        match component {
            "" | "." => {},
            ".." => { parts.pop()?; },
            value => parts.push(value),
        }
    }
    let path = parts.join("/");
    valid_page_path(&path).then_some(path)
}

fn links(doc: &Document) -> Vec<(bool, String, String)> {
    let mut result = Vec::new();
    let mut see_also = false;
    for line in doc.text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim();
            see_also = heading.eq_ignore_ascii_case("see also");
        }
        let mut rest = line;
        while let Some(start) = rest.find('[') {
            rest = &rest[start + 1..];
            let Some(mid) = rest.find("](") else { break };
            let label = &rest[..mid];
            rest = &rest[mid + 2..];
            let Some(end) = rest.find(')') else { break };
            let target = rest[..end].split_whitespace().next().unwrap_or_default().trim_matches(['<', '>']);
            if let Some(path) = resolve_link(&doc.path, target) {
                result.push((see_also, path, label.to_owned()));
            }
            rest = &rest[end + 1..];
        }
    }
    result
}

pub(super) fn search(query: String, scope: String, limit: usize) -> Response {
    let root = match OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(crate::shared::config::path(paths::DOCS_DIR)) {
        Ok(root) => root,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok":false,"first_missing_signal":"caduceus-docs-root-unavailable"}))).into_response(),
    };
    let mut paths = Vec::new();
    if walk(&root, "", &mut paths).is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok":false,"first_missing_signal":"caduceus-docs-search-unavailable"}))).into_response();
    }
    paths.sort();
    let terms: Vec<String> = query.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).map(str::to_lowercase).collect();
    let profile = crate::shared::config::resolved_profile().unwrap_or_default();
    let active_sku = active_sku(&profile);
    let mut docs = Vec::new();
    for path in paths {
        if scope == "local" && hidden_for_profile(&path, &profile) { continue; }
        let Ok((bytes, _)) = read_document(&path, true) else { continue };
        let Ok(text) = String::from_utf8(bytes) else { continue };
        let title = title(&path, &text);
        let score = score(&path, &title, &text, &terms);
        if score > 0 {
            let appliance = appliance(&path).to_owned();
            docs.push(Document { path, title, text, appliance, score });
        }
    }
    // One tier outweighs any term-score difference between positive matches.
    let tier = docs.iter().map(|doc| doc.score).max().unwrap_or_default();
    for doc in &mut docs {
        doc.score += (2 - profile_rank(&doc.appliance, active_sku)) * tier;
    }
    docs.sort_by(|a,b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    docs.truncate(limit);
    let mut seen: HashSet<String> = docs.iter().map(|doc| doc.path.clone()).collect();
    let mut candidates = Vec::new();
    for doc in &docs {
        for (priority, path, label) in links(doc) { candidates.push((priority, path, label, doc.path.clone())); }
    }
    candidates.sort_by(|(a_priority, a_path, _, _), (b_priority, b_path, _, _)| {
        (!a_priority, profile_rank(appliance(a_path), active_sku), a_path)
            .cmp(&(!b_priority, profile_rank(appliance(b_path), active_sku), b_path))
    });
    let mut doors = Vec::new();
    for (priority, path, label, from) in candidates {
        if seen.contains(&path) || (scope == "local" && hidden_for_profile(&path, &profile)) { continue; }
        if open_document(&path).and_then(|file| file.metadata().map_err(|_| "unavailable")).map(|m| m.is_file() && m.len() <= super::MAX_DOCUMENT_BYTES as u64).unwrap_or(false) {
            seen.insert(path.clone());
            doors.push(json!({"path":path,"title":label,"reason":if priority { "see-also".to_owned() } else { format!("linked-from:{from}") }}));
            if doors.len() == 8 { break; }
        }
    }
    let hits: Vec<_> = docs.iter().map(|doc| {
        let suffix = if doc.appliance != "shared" && doc.appliance != profile { "?scope=all" } else { "" };
        json!({"path":doc.path,"title":doc.title,"appliance":doc.appliance,"summary":summary(&doc.text),"read_url":format!("/api/v1/docs/{}{suffix}", doc.path),"disk_path":format!("{}/{}", paths::DOCS_DIR, doc.path),"has_assistant_box":doc.text.contains("For the assistant")})
    }).collect();
    Json(json!({"schema":"caduceus.docs.search.v1","ok":true,"query":query,"scope":scope,"hits":hits,"doors":doors})).into_response()
}
