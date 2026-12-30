use axum::{
    extract::{Json, Query},
    http::{HeaderMap, Method, StatusCode},
    routing::get,
    Json as ResponseJson, Router,
};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

pub const NAMESPACE: &str = "linker/browse";
const COMMAND: &str = "linker browse";
const BAND: &str = "linker/browse";

type DoorReply = Result<
    (StatusCode, ResponseJson<Value>),
    (StatusCode, ResponseJson<crate::gate::ApiErrorBody>),
>;

fn admit_document(
    headers: &HeaderMap,
) -> Result<(), (StatusCode, ResponseJson<crate::gate::ApiErrorBody>)> {
    crate::gate::document_attendance_admits(headers).map_err(|signal| {
        (
            StatusCode::UNAUTHORIZED,
            ResponseJson(crate::gate::ApiErrorBody {
                ok: false,
                command: COMMAND.into(),
                first_missing_signal: signal.wire_message().to_owned(),
            }),
        )
    })
}

async fn cross(headers: HeaderMap, method: Method, payload: Value) -> DoorReply {
    match crate::shared::policy::allows_command(COMMAND) {
        Ok(true) => {},
        Ok(false) => return Err(crate::gate::api_error(COMMAND)),
        Err(_) => {
            return Err(crate::gate::api_error_signal(
                COMMAND,
                "caduceus-carapace-desync",
            ));
        }
    }
    admit_document(&headers)?;
    if !payload
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|path| !path.is_empty())
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            ResponseJson(crate::gate::door::missing_field_receipt(
                NAMESPACE, &method, COMMAND, "path",
            )),
        ));
    }

    let result = crate::gate::blocking_task(COMMAND, move || {
        crate::gate::snake::crossing_path_with_timeout(
            BAND,
            &payload,
            Duration::from_secs(30),
        )
    })
    .await?;

    match result {
        Ok(executor) => {
            let Some(receipt_payload) = executor.get("receiptPayload").cloned() else {
                return Err(crate::gate::service_unavailable(
                    COMMAND,
                    "caduceus-snake-receipt-payload-missing",
                ));
            };
            let status = if executor.get("ok").and_then(Value::as_bool) == Some(true)
                && receipt_payload.get("ok").and_then(Value::as_bool) == Some(true)
                && receipt_payload.get("converged").and_then(Value::as_bool) != Some(false)
            {
                StatusCode::OK
            } else if crate::gate::snake::staff_invocation_failed(&receipt_payload) {
                StatusCode::INTERNAL_SERVER_ERROR
            } else if crate::gate::snake::staff_client_input_refused(&receipt_payload) {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            Ok((status, ResponseJson(receipt_payload)))
        }
        Err(signal) => Err(crate::gate::service_unavailable(COMMAND, signal.wire_message())),
    }
}

fn query_payload(query: HashMap<String, String>) -> Value {
    Value::Object(
        query
            .into_iter()
            .filter(|(key, _)| key != "filter")
            .map(|(key, value)| (key, Value::String(value)))
            .collect(),
    )
}

async fn browse_get(
    headers: HeaderMap,
    method: Method,
    Query(query): Query<HashMap<String, String>>,
) -> DoorReply {
    cross(headers, method, query_payload(query)).await
}

async fn browse_post(
    headers: HeaderMap,
    method: Method,
    Json(mut payload): Json<Value>,
) -> DoorReply {
    if let Some(fields) = payload.as_object_mut() {
        fields.remove("filter");
    }
    cross(headers, method, payload).await
}

pub fn register(router: Router) -> Router {
    router.route("/api/v1/linker/browse", get(browse_get).post(browse_post))
}
