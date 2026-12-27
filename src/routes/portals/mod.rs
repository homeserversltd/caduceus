use crate::shared::paths;
use crate::shared::config;
use crate::error::CaduceusError;
use axum::http::StatusCode;
#[cfg(leaf_portals)]
use axum::{
    extract::{rejection::JsonRejection, Path},
    Json,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
#[cfg(leaf_portals)]
use std::time::Instant;

const SCHEMA: &str = "caduceus.portals.v2";
const REGISTRY_INVALID: &str = "caduceus-portals-registry-invalid";
const ENTRY_INVALID: &str = "caduceus-portals-entry-invalid";
#[cfg(leaf_portals)]
const HOMESERVER_PORTALS: &str = "tabs.portals.data.portals";
const FACTORY_UNREADABLE: &str = "caduceus-portals-factory-unreadable";
const FACTORY_INVALID: &str = "caduceus-portals-factory-invalid";

fn portal_status(signal: &str) -> StatusCode {
    if signal == "caduceus-portals-slug-exists" {
        StatusCode::CONFLICT
    } else if signal.contains("schema-desync")
        || signal.contains("household-config")
        || matches!(signal, FACTORY_UNREADABLE | FACTORY_INVALID)
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    }
}

fn portal_error(signal: impl Into<String>) -> CaduceusError {
    let signal = signal.into();
    CaduceusError::refusal(portal_status(&signal), signal)
}

#[cfg(leaf_portals)]
fn homeserver_profile() -> bool {
    crate::routes::profile_routes::ACTIVE_PROFILE == "homeserver"
}

fn name_slug(name: &str) -> String {
    let mut slug = String::new();
    let mut separator = false;
    for ch in name.to_lowercase().chars() {
        if ch.is_alphanumeric() {
            slug.push(ch);
            separator = false;
        } else if !separator {
            slug.push('-');
            separator = true;
        }
    }
    slug
}

#[cfg(leaf_portals)]
fn valid_slug(slug: &str) -> bool {
    !slug.is_empty() && name_slug(slug) == slug
}

fn valid_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return false;
    }
    if value.starts_with('/') {
        return !value.starts_with("//");
    }
    url::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

fn entry(value: &Value) -> Result<Value, CaduceusError> {
    let mut object = value
        .as_object()
        .cloned()
        .ok_or_else(|| portal_error(ENTRY_INVALID))?;
    let seat = crate::routes::leaf_schema::declaration(SCHEMA)
        .ok_or_else(|| portal_error("caduceus-portals-schema-desync"))?;
    let required = seat["forms"]["entry"]["required"]
        .as_array()
        .ok_or_else(|| portal_error("caduceus-portals-schema-desync"))?;
    if required
        .iter()
        .any(|field| !field.as_str().is_some_and(|key| object.contains_key(key)))
    {
        return Err(portal_error("caduceus-portals-entry-kernel-missing"));
    }
    if !object
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| !name.trim().is_empty())
    {
        return Err(portal_error("caduceus-portals-name-invalid"));
    }
    for field in ["description", "services", "type", "localURL"] {
        let default = seat["forms"]["entry"]["fields"][field]
            .get("default")
            .ok_or_else(|| portal_error("caduceus-portals-schema-desync"))?;
        object.entry(field).or_insert_with(|| default.clone());
    }
    if !object["description"].is_string() || !object["type"].is_string() {
        return Err(portal_error(ENTRY_INVALID));
    }
    if !object["services"]
        .as_array()
        .is_some_and(|services| services.iter().all(Value::is_string))
    {
        return Err(portal_error("caduceus-portals-services-invalid"));
    }
    if !object["localURL"]
        .as_str()
        .is_some_and(|url| url.is_empty() || valid_url(url))
    {
        return Err(portal_error("caduceus-portals-url-invalid"));
    }
    if object.get("port").is_some_and(|port| {
        !port.is_null() && !port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
    }) {
        return Err(portal_error("caduceus-portals-port-invalid"));
    }
    if object.get("remoteURL").is_some_and(|url| {
        !url.is_null() && !url.as_str().is_some_and(|url| url.is_empty() || valid_url(url))
    }) {
        return Err(portal_error("caduceus-portals-url-invalid"));
    }
    // Coronatio derives these for the face; they never become configuration.
    object.remove("status");
    object.remove("visible");
    object.remove("native");
    object.remove("slug");
    Ok(Value::Object(object))
}

fn legacy_entry(value: &Value) -> Result<Value, CaduceusError> {
    let mut object = value
        .as_object()
        .cloned()
        .ok_or_else(|| portal_error(ENTRY_INVALID))?;
    let name = object
        .remove("title")
        .ok_or_else(|| portal_error("caduceus-portals-name-invalid"))?;
    let local_url = object
        .remove("url")
        .ok_or_else(|| portal_error("caduceus-portals-url-invalid"))?;
    for field in ["slug", "kind", "health"] {
        object.remove(field);
    }
    object.insert("name".into(), name);
    object.insert("localURL".into(), local_url);
    object.insert("type".into(), json!("link"));
    entry(&Value::Object(object))
}

fn entry_slug(value: &Value) -> Result<String, CaduceusError> {
    value.get("name").and_then(Value::as_str).map(name_slug)
        .ok_or_else(|| portal_error("caduceus-portals-name-invalid"))
}

fn registry(block: Option<&Value>) -> Result<Value, CaduceusError> {
    let mut object = match block {
        None | Some(Value::Null) => {
            let seat = crate::routes::leaf_schema::declaration(SCHEMA)
                .ok_or_else(|| portal_error("caduceus-portals-schema-desync"))?;
            let factory = seat["storage"].get("factory_entry")
                .ok_or_else(|| portal_error("caduceus-portals-schema-desync"))?;
            Map::from_iter([("entries".into(), Value::Array(vec![factory.clone()]))])
        }
        Some(value) => value.as_object().cloned()
            .ok_or_else(|| portal_error(REGISTRY_INVALID))?,
    };
    let legacy = !object.contains_key("entries") && object.contains_key("tiles");
    if object.get("schema").is_some_and(|schema| {
        !schema.is_null()
            && schema.as_str() != Some(SCHEMA)
            && !(legacy && schema.as_str() == Some("caduceus.portals.v1"))
    }) {
        return Err(portal_error("caduceus-portals-schema-desync"));
    }
    let raw = object.get(if legacy { "tiles" } else { "entries" })
        .and_then(Value::as_array)
        .ok_or_else(|| portal_error(REGISTRY_INVALID))?;
    let mut slugs = BTreeSet::new();
    let mut entries = Vec::with_capacity(raw.len());
    for value in raw {
        let checked = if legacy { legacy_entry(value)? } else { entry(value)? };
        let slug = entry_slug(&checked)?;
        if !slugs.insert(slug) {
            return Err(portal_error("caduceus-portals-slug-duplicate"));
        }
        entries.push(checked);
    }
    object.remove("tiles");
    if object.contains_key("schema") {
        object.insert("schema".into(), json!(SCHEMA));
    }
    object.insert("entries".into(), json!(entries));
    Ok(Value::Object(object))
}

fn slugs(block: Option<&Value>) -> Result<BTreeSet<String>, CaduceusError> {
    let value = registry(block)?;
    value.get("entries").and_then(Value::as_array)
        .ok_or_else(|| portal_error(REGISTRY_INVALID))?
        .iter().map(entry_slug).collect()
}

fn registry_entries_mut(registry: &mut Value) -> Result<&mut Vec<Value>, CaduceusError> {
    registry.get_mut("entries").and_then(Value::as_array_mut)
        .ok_or_else(|| portal_error(REGISTRY_INVALID))
}

#[cfg(leaf_portals)]
fn entry_index(entries: &[Value], slug: &str) -> Result<Option<usize>, CaduceusError> {
    for (index, entry) in entries.iter().enumerate() {
        if entry_slug(entry)? == slug {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn read_factory() -> Result<Option<Value>, CaduceusError> {
    let bytes = match std::fs::read(config::path(paths::APPLIANCE_FACTORY_CONFIG)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(portal_error(FACTORY_UNREADABLE)),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| portal_error(FACTORY_INVALID))
}

fn native_slugs() -> Result<BTreeSet<String>, CaduceusError> {
    let birth = read_factory().ok().flatten();
    slugs(birth.as_ref().and_then(|value| value.get("portals")))
        .or_else(|_| slugs(None))
}

#[cfg(leaf_portals)]
fn homeserver_native_slugs() -> Result<BTreeSet<String>, CaduceusError> {
    let birth = read_factory()?.ok_or_else(|| portal_error(FACTORY_UNREADABLE))?;
    let entries = HOMESERVER_PORTALS
        .split('.')
        .try_fold(&birth, |value, key| value.get(key))
        .and_then(Value::as_array)
        .ok_or_else(|| portal_error(FACTORY_INVALID))?;
    entries
        .iter()
        .map(|entry| {
            entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .map(name_slug)
                .ok_or_else(|| portal_error(FACTORY_INVALID))
        })
        .collect()
}

#[cfg(leaf_portals)]
pub(crate) fn guard_native_portals(before: &Value, after: &Value) -> Result<(), CaduceusError> {
    if homeserver_profile() {
        let before = HOMESERVER_PORTALS.split('.').try_fold(before, |v, key| v.get(key));
        let after = HOMESERVER_PORTALS.split('.').try_fold(after, |v, key| v.get(key));
        if before != after {
            let native = homeserver_native_slugs()?;
            let remaining: BTreeSet<String> = after
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|entry| entry.get("name").and_then(Value::as_str))
                .filter(|name| !name.trim().is_empty())
                .map(name_slug)
                .collect();
            if !native.is_subset(&remaining) {
                return Err(portal_error("caduceus-portals-native-entry"));
            }
        }
        return Ok(());
    }
    // Mounting this leaf on HomeServer must not enable the legacy config guard.
    if !homeserver_profile() && before.get("portals") != after.get("portals") {
        let remaining = slugs(after.get("portals"))?;
        if !native_slugs()?.is_subset(&remaining) {
            return Err(portal_error("caduceus-portals-native-entry"));
        }
    }
    Ok(())
}

fn projection(block: Option<&Value>, changed: Option<bool>) -> Result<Value, CaduceusError> {
    let mut value = registry(block)?;
    let native = native_slugs()?;
    for entry in registry_entries_mut(&mut value)? {
        let slug = entry_slug(entry)?;
        let object = entry.as_object_mut().ok_or_else(|| portal_error(ENTRY_INVALID))?;
        object.insert("native".into(), Value::Bool(native.contains(&slug)));
        object.insert("slug".into(), Value::String(slug));
    }
    let object = value.as_object_mut().ok_or_else(|| portal_error(REGISTRY_INVALID))?;
    object.insert("schema".into(), json!(SCHEMA));
    object.insert("ok".into(), Value::Bool(true));
    if let Some(changed) = changed {
        object.insert("changed".into(), Value::Bool(changed));
    } else {
        object.remove("changed");
    }
    if !crate::routes::leaf_schema::accepts(SCHEMA, &value) {
        return Err(portal_error("caduceus-portals-schema-desync"));
    }
    Ok(value)
}

pub(crate) fn read() -> Result<Value, CaduceusError> {
    // The services census uses this legacy fallback when there is no tabs array.
    match config::get_json("portals") {
        Ok(value) => projection(value.get("value"), None),
        Err(error) if error.signal() == "caduceus-household-config-key-missing" => {
            projection(None, None)
        }
        Err(error) => {
            let status = portal_status(error.wire_message());
            Err(error.with_status(status))
        }
    }
}

#[cfg(leaf_portals)]
fn homeserver_projection(mut entries: Vec<Value>, changed: Option<bool>) -> Result<Value, CaduceusError> {
    for entry in &mut entries {
        if let Some(name) = entry.get("name").and_then(Value::as_str) {
            let slug = name_slug(name);
            entry["slug"] = json!(slug);
        }
    }
    let mut reply = json!({"schema": SCHEMA, "ok": true, "entries": entries});
    if let Some(changed) = changed {
        reply["changed"] = Value::Bool(changed);
    }
    if !crate::routes::leaf_schema::accepts(SCHEMA, &reply) {
        return Err(portal_error("caduceus-portals-schema-desync"));
    }
    Ok(reply)
}

#[cfg(leaf_portals)]
fn read_door() -> Result<Value, CaduceusError> {
    if !homeserver_profile() {
        return read();
    }
    let entries = match config::get_json(HOMESERVER_PORTALS) {
        Ok(mut value) => match value.get_mut("value").map(Value::take) {
            Some(Value::Array(entries)) => entries,
            _ => return Err(portal_error(REGISTRY_INVALID)),
        },
        Err(error) if error.signal() == "caduceus-household-config-key-missing" => Vec::new(),
        Err(error) => {
            let status = portal_status(error.wire_message());
            return Err(error.with_status(status));
        }
    };
    homeserver_projection(entries, None)
}

#[cfg(leaf_portals)]
fn upsert_homeserver(slug: &str, body: &Value, offered: Value, refuse_existing: bool) -> Result<Value, CaduceusError> {
    // Check the response seat before touching the configuration.
    homeserver_projection(Vec::new(), Some(false))?;
    let (entries, changed) = config::update_array_entry_json(HOMESERVER_PORTALS, |entries| {
        let mut matches = entries.iter().enumerate().filter(|(_, value)| {
            value["name"].as_str().is_some_and(|name| name_slug(name) == slug)
        });
        let Some((index, existing)) = matches.next() else {
            return Ok((entries.len(), offered));
        };
        if refuse_existing {
            return Err("caduceus-portals-slug-exists".into());
        }
        if matches.next().is_some() {
            return Err("caduceus-portals-slug-duplicate".to_owned());
        }
        let mut merged = existing.as_object().cloned().ok_or(ENTRY_INVALID)?;
        merged.remove("slug");
        // Defaults apply on append, not to omitted fields of a stored entry.
        merged.extend(
            offered
                .as_object()
                .ok_or(ENTRY_INVALID)?
                .iter()
                .filter(|(key, _)| body.get(*key).is_some())
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        Ok((index, Value::Object(merged)))
    })
    .map_err(|message| portal_error(message))?;
    homeserver_projection(entries, Some(changed))
}

#[cfg(leaf_portals)]
fn upsert(slug: &str, body: Value, refuse_existing: bool) -> Result<Value, CaduceusError> {
    // The central administrative gate removes its PIN, not additive entry fields.
    let offered = entry(&body)?;
    if entry_slug(&offered)? != slug {
        return Err(portal_error("caduceus-portals-slug-mismatch"));
    }
    if homeserver_profile() {
        return upsert_homeserver(slug, &body, offered, refuse_existing);
    }
    let (block, changed) = config::update_block_json("portals", |current| {
        let mut block = registry(current).map_err(|error| error.wire_message().to_owned())?;
        let entries = registry_entries_mut(&mut block).map_err(|error| error.wire_message().to_owned())?;
        if let Some(index) = entry_index(entries, slug).map_err(|error| error.wire_message().to_owned())? {
            if refuse_existing {
                return Err("caduceus-portals-slug-exists".into());
            }
            let existing = entries.get_mut(index).ok_or(REGISTRY_INVALID)?;
            let mut merged = existing.as_object().cloned().ok_or(ENTRY_INVALID)?;
            let offered = offered.as_object().ok_or(ENTRY_INVALID)?;
            // A missing optional PortalEntry value is absent, not the old value.
            for field in ["port", "remoteURL"] {
                if !offered.contains_key(field) {
                    merged.remove(field);
                }
            }
            merged.extend(offered.clone());
            *existing = entry(&Value::Object(merged))
                .map_err(|error| error.wire_message().to_owned())?;
        } else {
            entries.push(offered);
        }
        projection(Some(&block), Some(true))
            .map_err(|error| error.wire_message().to_owned())?;
        Ok(Some(block))
    })
    .map_err(|message| portal_error(message))?;
    projection(block.as_ref(), Some(changed))
}

#[cfg(leaf_portals)]
fn remove_homeserver(slug: &str) -> Result<Value, CaduceusError> {
    if homeserver_native_slugs()?.contains(slug) {
        return Err(portal_error("caduceus-portals-native-entry"));
    }
    homeserver_projection(Vec::new(), Some(false))?;
    let (entries, changed) = config::remove_array_entry_json(HOMESERVER_PORTALS, |entries| {
        let mut matches = entries.iter().enumerate().filter(|(_, entry)| {
            entry["name"].as_str().is_some_and(|name| name_slug(name) == slug)
        });
        let index = matches.next().map(|(index, _)| index);
        if matches.next().is_some() {
            return Err("caduceus-portals-slug-duplicate".to_owned());
        }
        Ok(index)
    })
    .map_err(|message| portal_error(message))?;
    homeserver_projection(entries, Some(changed))
}

#[cfg(leaf_portals)]
fn remove(slug: &str) -> Result<Value, CaduceusError> {
    if !valid_slug(slug) {
        return Err(portal_error("caduceus-portals-slug-invalid"));
    }
    if homeserver_profile() {
        return remove_homeserver(slug);
    }
    if native_slugs()?.contains(slug) {
        return Err(portal_error("caduceus-portals-native-entry"));
    }
    let (block, changed) = config::update_block_json("portals", |current| {
        let mut block = registry(current).map_err(|error| error.wire_message().to_owned())?;
        let entries = registry_entries_mut(&mut block).map_err(|error| error.wire_message().to_owned())?;
        let Some(index) = entry_index(entries, slug).map_err(|error| error.wire_message().to_owned())? else {
            return Ok(current.cloned());
        };
        entries.remove(index);
        projection(Some(&block), Some(true))
            .map_err(|error| error.wire_message().to_owned())?;
        Ok(Some(block))
    })
    .map_err(|message| portal_error(message))?;
    projection(block.as_ref(), Some(changed))
}

#[cfg(leaf_portals)]
fn registry_answer(result: Result<Value, CaduceusError>) -> (StatusCode, Value) {
    match result {
        Ok(value) => (StatusCode::OK, value),
        Err(error) => {
            let (noun, verb) = crate::shared::load_trace::refusal_stop("portals");
            let (status, fields) = crate::gate::staff_refusal_fields(
                "portals", (&noun, &verb), json!({"command": "portals"}), error,
            );
            (status, Value::Object(fields))
        }
    }
}

#[cfg(leaf_portals)]
fn deed(verb: &'static str, started: Instant, result: Result<Value, CaduceusError>) -> (StatusCode, Value) {
    let signal = result.as_ref().err().map(CaduceusError::wire_message).unwrap_or("none");
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(json!({
        "organ":"portals", "kind":verb, "ok":result.is_ok(),
        "level":if result.is_ok() { "info" } else { "error" },
        "message":"portal entry mutation",
        "attributes_redacted":{
            "who":"owner", "verb":verb, "target":"portals",
            "outcome":if result.is_ok() { "success" } else { "refused" },
            "duration_ms":started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            "signal":signal
        }
    }));
    registry_answer(result)
}

// Match the crown's PortalEntry deserialization, including optional field types.
#[cfg(leaf_portals)]
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct FactoryPortal {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default, rename = "localURL")]
    local_url: String,
    #[serde(default, rename = "remoteURL")]
    remote_url: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    visible: bool,
}

#[cfg(leaf_portals)]
fn factory_names() -> Value {
    match read_factory() {
        Ok(Some(birth)) => {
            let names: Vec<String> = HOMESERVER_PORTALS.split('.')
                .try_fold(&birth, |value, key| value.get(key))
                .and_then(Value::as_array)
                .into_iter().flatten()
                .filter_map(|value| serde_json::from_value::<FactoryPortal>(value.clone()).ok())
                .filter(|portal| !portal.name.trim().is_empty() && !portal.local_url.trim().is_empty())
                .map(|portal| portal.name)
                .collect();
            json!({"ok": true, "names": names, "source": paths::APPLIANCE_FACTORY_CONFIG, "firstMissingSignal": "none"})
        }
        Ok(None) => json!({"ok": true, "names": [], "source": null, "firstMissingSignal": "none"}),
        Err(error) => json!({"ok": false, "names": [], "source": null, "firstMissingSignal": error.wire_message()}),
    }
}

#[cfg(leaf_portals)]
type RegistryReply<T> = Result<T, (StatusCode, Json<crate::gate::ApiErrorBody>)>;

#[cfg(leaf_portals)]
pub(crate) async fn factory_names_named() -> RegistryReply<(StatusCode, Value)> {
    match crate::gate::blocking_task("factory portal names", factory_names).await {
        Ok(value) => Ok((StatusCode::OK, value)),
        Err(error) => Err(error),
    }
}

#[cfg(leaf_portals)]
pub(crate) async fn read_named() -> RegistryReply<(StatusCode, Value)> {
    match crate::gate::blocking_task("portals read", read_door).await {
        Ok(result) => Ok(registry_answer(result)),
        Err(error) => Err(error),
    }
}

#[cfg(leaf_portals)]
pub(crate) async fn put_named(slug: String, body: Result<Value, ()>, started: Instant) -> RegistryReply<(StatusCode, Value)> {
    let body = match body {
        Ok(body) => body,
        Err(_) => return Ok(deed("put", started, Err(portal_error("caduceus-portals-json-invalid")))),
    };
    match crate::gate::blocking_task("portals put", move || upsert(&slug, body, false)).await {
        Ok(result) => Ok(deed("put", started, result)),
        Err(error) => Err(error),
    }
}

#[cfg(leaf_portals)]
pub(crate) async fn add_named(body: Result<Value, ()>, started: Instant) -> RegistryReply<(StatusCode, Value)> {
    let body = match body {
        Ok(body) => body,
        Err(_) => return Ok(deed("add", started, Err(portal_error("caduceus-portals-json-invalid")))),
    };
    match crate::gate::blocking_task("portals add", move || {
        let slug = body.get("name").and_then(Value::as_str).map(name_slug).unwrap_or_default();
        upsert(&slug, body, true)
    }).await {
        Ok(result) => Ok(deed("add", started, result)),
        Err(error) => Err(error),
    }
}

#[cfg(leaf_portals)]
pub(crate) async fn delete_named(slug: String) -> RegistryReply<(StatusCode, Value)> {
    let started = Instant::now();
    match crate::gate::blocking_task("portals delete", move || remove(&slug)).await {
        Ok(result) => Ok(deed("delete", started, result)),
        Err(error) => Err(error),
    }
}

#[cfg(leaf_portals)]
async fn get() -> RegistryReply<(StatusCode, Json<Value>)> {
    read_named().await.map(|(status, value)| (status, Json(value)))
}

#[cfg(leaf_portals)]
async fn put(Path(slug): Path<String>, body: Result<Json<Value>, JsonRejection>) -> RegistryReply<(StatusCode, Json<Value>)> {
    let started = Instant::now();
    put_named(slug, body.map(|Json(value)| value).map_err(|_| ()), started)
        .await
        .map(|(status, value)| (status, Json(value)))
}

#[cfg(leaf_portals)]
async fn delete(Path(slug): Path<String>) -> RegistryReply<(StatusCode, Json<Value>)> {
    delete_named(slug).await.map(|(status, value)| (status, Json(value)))
}

#[cfg(leaf_portals)]
pub fn register(router: axum::Router) -> axum::Router {
    router
        .route("/api/v1/portals", axum::routing::get(get))
        .route(
            "/api/v1/portals/:slug",
            axum::routing::put(put).delete(delete),
        )
}
