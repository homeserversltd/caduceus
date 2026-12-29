//! Compiled HTTP declarations, operation matching, and the intent-seat classification.
use crate::error::CaduceusError;
use serde_json::Value;
use std::{collections::HashMap, sync::OnceLock, time::Instant};

pub(crate) fn roster_allows(method: &str, path: &str) -> Result<bool, CaduceusError> {
    let name = crate::shared::config::resolved_profile().map_err(|message| CaduceusError::unavailable("caduceus-public-profile-invalid").with_wire_message(message))?;
    let routes = crate::protocol::profile_routes::routes_for(&name)
        .ok_or_else(|| CaduceusError::unavailable("caduceus-public-profile-invalid"))?;
    let key = format!("{method} {path}");
    Ok(routes.iter().any(|route| {
        *route == path
            || *route == key
            || (route
                .strip_prefix("appliance/service/:service/")
                .is_some_and(|action| {
                    matches!(
                        action,
                        "status" | "start" | "stop" | "restart" | "enable" | "disable"
                    ) && path.starts_with("/api/v1/appliance/service/")
                        && path.ends_with(&format!("/{action}"))
                }))
    }))
}

pub(super) fn route_matches(entry: &str, method: Option<&str>, path: &str) -> bool {
    let path_matches = |listed_path: &str| {
        let mut listed_segments = listed_path.split('/');
        let mut requested_segments = path.split('/');
        loop {
            match (listed_segments.next(), requested_segments.next()) {
                (Some(listed_segment), Some(requested_segment)) => {
                    let placeholder = listed_segment
                        .strip_prefix('{')
                        .and_then(|name| name.strip_suffix('}'))
                        .filter(|name| {
                            !name.is_empty() && !name.contains('{') && !name.contains('}')
                        });
                    if placeholder.is_some() {
                        if requested_segment.is_empty() {
                            return false;
                        }
                    } else if listed_segment != requested_segment {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    };

    if let Some((listed_method, listed_path)) = entry.split_once(' ') {
        path_matches(listed_path)
            && method.map_or(true, |method| listed_method.eq_ignore_ascii_case(method))
    } else {
        path_matches(entry)
    }
}

pub(super) fn selected_route_declarations() -> &'static HashMap<&'static str, Value> {
    static ROUTES: OnceLock<HashMap<&'static str, Value>> = OnceLock::new();
    ROUTES.get_or_init(|| crate::protocol::selected::SELECTED_LEAF_MODULES.iter().filter_map(|name| {
        let source = crate::protocol::selected::selected_declaration(name)?;
        serde_json::from_str(source).ok().map(|value| (*name, value))
    }).collect())
}

#[derive(Default)]
struct DeclaredHttpRouteIndex {
    exact: HashMap<(String, String), Vec<usize>>,
    patterns: HashMap<(String, usize, usize, String), Vec<usize>>,
    unconstrained: HashMap<(String, usize), Vec<usize>>,
    candidates: Vec<DeclaredHttpRouteCandidate>,
}

struct DeclaredHttpRouteCandidate {
    path: String,
    declaration: Value,
}

fn generic_path_parameter(segment: &str) -> bool {
    segment
        .strip_prefix('{')
        .and_then(|part| part.strip_suffix('}'))
        .is_some_and(|name| !name.is_empty())
        || segment
            .strip_prefix(':')
            .is_some_and(|name| !name.is_empty())
}

fn add_declared_http_candidate(
    index: &mut DeclaredHttpRouteIndex,
    method: String,
    path: &str,
    declaration: &Value,
) {
    let candidate = index.candidates.len();
    index.candidates.push(DeclaredHttpRouteCandidate {
        path: path.to_owned(),
        declaration: declaration.clone(),
    });

    let mut patterned = false;
    let mut anchor: Option<(usize, &str)> = None;
    let segment_count = path.split('/').count();
    for (position, segment) in path.split('/').enumerate() {
        if generic_path_parameter(segment) {
            patterned = true;
        } else if !segment.is_empty() {
            // Prefer the final path-specific literal over common leading segments.
            anchor = Some((position, segment));
        }
    }

    if !patterned {
        index
            .exact
            .entry((method, path.to_owned()))
            .or_default()
            .push(candidate);
    } else if let Some((position, segment)) = anchor {
        // Segment count plus one literal anchor narrows each pattern bucket.
        index
            .patterns
            .entry((method, segment_count, position, segment.to_owned()))
            .or_default()
            .push(candidate);
    } else {
        // Literal-free patterns are bounded by method and segment count.
        index
            .unconstrained
            .entry((method, segment_count))
            .or_default()
            .push(candidate);
    }
}

fn declared_http_route_index() -> &'static DeclaredHttpRouteIndex {
    static INDEX: OnceLock<DeclaredHttpRouteIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut index = DeclaredHttpRouteIndex::default();
        let declarations = selected_route_declarations();
        for name in crate::protocol::selected::SELECTED_LEAF_MODULES {
            let Some(declaration) = declarations.get(name) else {
                continue;
            };
            if generic_http_declaration(declaration)
                || (declaration["administrative"].as_bool().is_some()
                    && declaration.get("http_method").is_some()
                    && declaration.get("http_path").is_some())
            {
                let method = match declaration.get("http_method") {
                    Some(method) => method.as_str().map(str::to_ascii_uppercase),
                    None => Some("POST".to_owned()),
                };
                let path = match declaration.get("http_path") {
                    Some(path) => path.as_str().map(str::to_owned),
                    None => Some(format!("/api/v1/{name}")),
                };
                if let (Some(method), Some(path)) = (method, path) {
                    add_declared_http_candidate(&mut index, method.clone(), &path, declaration);
                    if method == "GET" {
                        add_declared_http_candidate(
                            &mut index,
                            "HEAD".to_owned(),
                            &path,
                            declaration,
                        );
                    }
                }
            }
            if let Some(operations) = declaration.get("operations").and_then(Value::as_array) {
                for operation in operations {
                    if operation["administrative"].as_bool().is_none() {
                        continue;
                    }
                    let (Some(method), Some(path)) = (
                        operation.get("http_method").or_else(|| operation.get("method")).and_then(Value::as_str),
                        operation.get("http_path").or_else(|| operation.get("path")).and_then(Value::as_str),
                    ) else {
                        continue;
                    };
                    add_declared_http_candidate(&mut index, method.to_owned(), path, operation);
                    if method == "GET" {
                        add_declared_http_candidate(&mut index, "HEAD".to_owned(), path, operation);
                    }
                }
            }
        }
        index
    })
}

fn indexed_declared_http_route(method: &str, path: &str) -> Option<Value> {
    let index = declared_http_route_index();
    let method_key = method.to_owned();
    let mut best = index
        .exact
        .get(&(method_key.clone(), path.to_owned()))
        .and_then(|candidates| candidates.first())
        .copied();
    let segments = path.split('/').collect::<Vec<_>>();

    let segment_count = segments.len();
    for (position, segment) in segments.iter().enumerate() {
        let key = (
            method_key.clone(),
            segment_count,
            position,
            (*segment).to_owned(),
        );
        let Some(candidates) = index.patterns.get(&key) else {
            continue;
        };
        for candidate in candidates {
            if best.is_some_and(|best| *candidate >= best) {
                break;
            }
            if generic_path_matches(&index.candidates[*candidate].path, path) {
                best = Some(*candidate);
                break;
            }
        }
    }

    let key = (method_key, segments.len());
    if let Some(candidates) = index.unconstrained.get(&key) {
        for candidate in candidates {
            if best.is_some_and(|best| *candidate >= best) {
                break;
            }
            if generic_path_matches(&index.candidates[*candidate].path, path) {
                best = Some(*candidate);
                break;
            }
        }
    }
    best.map(|candidate| index.candidates[candidate].declaration.clone())
}

pub(super) fn declared_http_route(method: &str, path: &str) -> Option<Value> {
    let namespace = path.strip_prefix("/api/v1/")?;
    let method_matches = |value: &Value| {
        value.get("http_method").and_then(Value::as_str).is_some_and(|declared| {
            declared == method || (method == "HEAD" && declared == "GET")
        })
    };
    // The hand-written Hyalos tail is served under a different namespace.
    let mut candidate = Some(match namespace {
        "hyalos/tail" => "log/tail",
        name => name,
    });
    let declarations = selected_route_declarations();
    while let Some(name) = candidate {
        if let Some(value) = declarations.get(name) {
            if generic_http_route_matches(name, value, method, path) {
                return Some(value.clone());
            }
            let path_matches = if name == "log/tail" {
                value["http_path"].as_str() == Some(path)
                    || value["http_aliases"].as_array().is_some_and(|aliases| {
                        aliases.iter().any(|alias| alias.as_str() == Some(path))
                    })
            } else {
                name == namespace
            };
            if !generic_http_declaration(value) && path_matches && method_matches(value) {
                return Some(value.clone());
            }
            if let Some(operations) = value.get("operations").and_then(Value::as_array) {
                for operation in operations {
                    if method_matches(operation)
                        && operation.get("http_path").and_then(Value::as_str)
                            .is_some_and(|pattern| route_matches(pattern, None, path))
                    {
                        return Some(operation.clone());
                    }
                }
            }
        }
        candidate = name.rsplit_once('/').map(|(parent, _)| parent);
    }
    // Generic leaves may choose an explicit path unrelated to their namespace.
    // A hand-written leaf can also declare administrative operations at sibling
    // paths. The prebuilt buckets preserve selected-leaf and operation order while
    // avoiding a full scan of every selected declaration on each request.
    indexed_declared_http_route(method, path)
}

fn generic_http_declaration(value: &Value) -> bool {
    value.get("namespace").and_then(Value::as_str)
        .is_some_and(crate::gate::door::is_registered_namespace)
}

fn generic_http_route_matches(name: &str, value: &Value, method: &str, path: &str) -> bool {
    if !generic_http_declaration(value) {
        return false;
    }
    let declared_method = match value.get("http_method") {
        Some(method) => match method.as_str() {
            Some(method) => method.to_ascii_uppercase(),
            None => return false,
        },
        None => "POST".to_owned(),
    };
    let declared_path = match value.get("http_path") {
        Some(path) => match path.as_str() {
            Some(path) => path.to_owned(),
            None => return false,
        },
        None => format!("/api/v1/{name}"),
    };
    (declared_method == method || (method == "HEAD" && declared_method == "GET"))
        && generic_path_matches(&declared_path, path)
}

fn generic_path_matches(pattern: &str, path: &str) -> bool {
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (Some(expected), Some(actual)) => {
                if generic_path_parameter(expected) {
                    if actual.is_empty() {
                        return false;
                    }
                } else if expected != actual {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

pub(super) fn record_admission_refusal(method: &str, path: &str, signal: &str, started: Instant, actor: &str) {
    let Some(declaration) = declared_http_route(method, path) else { return; };
    if generic_http_declaration(&declaration) && declaration.get("ledger_deed").is_none() {
        // A generic request without a declared deed leaves none before any act.
        return;
    }
    let Some(deed) = declaration.get("ledger_deed") else {
        return;
    };
    super::reflect_deed(serde_json::json!({
        "organ": deed["organ"],
        "kind": "admission-refusal",
        "level": "error",
        "ok": false,
        "message": "administrative deed refused",
        "attributes_redacted": {
            "who": actor, "verb": deed["verb"], "target": deed["target"],
            "outcome": "refused", "signal": signal,
            "duration_ms": started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }));
}

// Resolve only a leaf's own declared method and path, not a parent, alias,
// operation, parameter pattern, or another method on the same path.
pub(super) fn intent_seat_administrative(method: &str, path: &str) -> Option<bool> {
    static TABLE: OnceLock<HashMap<(String, String), Option<bool>>> = OnceLock::new();
    const FUSED: &[&str] = &[
        "local-ai/slot", "transmission/keys", "appliance/service",
        "portals/service-control", "appliance/sudo-passwordless",
    ];
    let table = TABLE.get_or_init(|| {
        let mut candidates: HashMap<(String, String), Vec<(&str, &Value)>> = HashMap::new();
        for name in crate::protocol::selected::SELECTED_LEAF_MODULES {
            let Some(declaration) = selected_route_declarations().get(name) else { continue; };
            if declaration["namespace"].as_str() != Some(*name) { continue; }
            let path = match declaration.get("http_path") {
                Some(value) => match value.as_str() { Some(path) => path.to_owned(), None => continue },
                None => format!("/api/v1/{name}"),
            };
            let method = match declaration.get("http_method") {
                Some(value) => value.as_str(),
                None => crate::protocol::selected::SELECTED_UNIVERSAL_DOORS.contains(name).then_some("POST"),
            };
            let Some(method) = method else { continue; };
            candidates.entry((method.to_owned(), path.clone())).or_default().push((*name, declaration));
            if method == "GET" {
                candidates.entry(("HEAD".to_owned(), path)).or_default().push((*name, declaration));
            }
        }
        candidates.into_iter().map(|(key, matches)| {
            let answer = if let [(name, declaration)] = matches.as_slice() {
                let snakes: Vec<_> = declaration["serve"].as_array().into_iter().flatten()
                    .filter_map(|step| step.get("snake").and_then(Value::as_str)).collect();
                if snakes.len() > 1 || FUSED.contains(name) { None } else {
                    let seat = crate::protocol::schema::intent_exousia(name)
                        .map(|value| (*name, value))
                        .or_else(|| snakes.first().and_then(|seat| crate::protocol::schema::intent_exousia(seat).map(|value| (*seat, value))));
                    seat.and_then(|(seat, exousia)| (!FUSED.contains(&seat))
                        .then_some(exousia || declaration["administrative"].as_bool() == Some(true)))
                }
            } else { None };
            (key, answer)
        }).collect()
    });
    table.get(&(method.to_owned(), path.to_owned())).copied().flatten()
}

pub(super) fn initialize() {
    let _ = selected_route_declarations();
    let _ = declared_http_route_index();
    let _ = intent_seat_administrative("", "");
}
