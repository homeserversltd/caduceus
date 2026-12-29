use crate::error::CaduceusError;
use crate::shared::portals_registry::{factory_names, name_slug, portal_error, read_door, remove, upsert};
use axum::{
    extract::{rejection::JsonRejection, Path},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};
use std::time::Instant;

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

type RegistryReply<T> = Result<T, (StatusCode, Json<crate::gate::ApiErrorBody>)>;

pub(crate) async fn factory_names_named() -> RegistryReply<(StatusCode, Value)> {
    match crate::gate::blocking_task("factory portal names", factory_names).await {
        Ok(value) => Ok((StatusCode::OK, value)),
        Err(error) => Err(error),
    }
}

pub(crate) async fn read_named() -> RegistryReply<(StatusCode, Value)> {
    match crate::gate::blocking_task("portals read", read_door).await {
        Ok(result) => Ok(registry_answer(result)),
        Err(error) => Err(error),
    }
}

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

pub(crate) async fn delete_named(slug: String) -> RegistryReply<(StatusCode, Value)> {
    let started = Instant::now();
    match crate::gate::blocking_task("portals delete", move || remove(&slug)).await {
        Ok(result) => Ok(deed("delete", started, result)),
        Err(error) => Err(error),
    }
}

async fn get() -> RegistryReply<(StatusCode, Json<Value>)> {
    read_named().await.map(|(status, value)| (status, Json(value)))
}

async fn put(Path(slug): Path<String>, body: Result<Json<Value>, JsonRejection>) -> RegistryReply<(StatusCode, Json<Value>)> {
    let started = Instant::now();
    put_named(slug, body.map(|Json(value)| value).map_err(|_| ()), started)
        .await
        .map(|(status, value)| (status, Json(value)))
}

async fn delete(Path(slug): Path<String>) -> RegistryReply<(StatusCode, Json<Value>)> {
    delete_named(slug).await.map(|(status, value)| (status, Json(value)))
}

pub fn register(router: axum::Router) -> axum::Router {
    router
        .route("/api/v1/portals", axum::routing::get(get))
        .route(
            "/api/v1/portals/:slug",
            axum::routing::put(put).delete(delete),
        )
}
