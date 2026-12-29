use crate::gate::{gated_json, ApiErrorBody};
use serde_json::Value;

const STATS_COMMAND: &str = "appliance stats read";
pub(crate) async fn history_read(query: crate::stats::HistoryQuery) -> Result<Result<String, crate::error::CaduceusError>, (axum::http::StatusCode, axum::Json<ApiErrorBody>)> {
    let context = crate::shared::load_trace::current();
    let invocation = context.as_ref().map(crate::shared::load_trace::begin_invocation);
    let result = crate::gate::blocking_task("appliance stats history", move || crate::stats::history(query)).await;
    if let (Some(context), Some(invocation)) = (context, invocation) {
        let ok = result.as_ref().is_ok_and(|value| crate::shared::load_trace::outcome_for_result(value));
        crate::shared::load_trace::record_native_completion(&context, "appliance stats history", invocation, ok);
    }
    result.map(|inner| inner.map(crate::shared::load_trace::enrich_json_text))
}

pub(super) async fn history_http(
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> axum::response::Response {
    match crate::shared::policy::allows_command(STATS_COMMAND) {
        Ok(true) => {
            let axum::extract::Query(query) =
                match axum::extract::Query::<crate::stats::HistoryQuery>::try_from_uri(&uri) {
                    Ok(query) => query,
                    Err(rejection) => {
                        return axum::response::IntoResponse::into_response(rejection);
                    }
                };
            let result = history_read(query).await;
            match result {
                Ok(Ok(body)) => axum::response::IntoResponse::into_response((
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    axum::body::Body::from(body),
                )),
                Ok(Err(error)) => {
                    axum::response::IntoResponse::into_response(crate::gate::service_unavailable(
                        STATS_COMMAND,
                        crate::gate::missing_signal(error.wire_message()),
                    ))
                }
                Err(_) => {
                    axum::response::IntoResponse::into_response(crate::gate::service_unavailable(
                        STATS_COMMAND,
                        "caduceus-blocking-task-join-failed",
                    ))
                }
            }
        }
        Ok(false) => {
            axum::response::IntoResponse::into_response(crate::gate::api_error(STATS_COMMAND))
        }
        Err(_) => axum::response::IntoResponse::into_response(crate::gate::api_error_signal(
            STATS_COMMAND,
            "caduceus-carapace-desync",
        )),
    }
}

pub(super) async fn pulse_http(
) -> Result<axum::Json<Value>, (axum::http::StatusCode, axum::Json<ApiErrorBody>)> {
    gated_json(STATS_COMMAND, || {
        crate::stats::request_model_lane_pulse().map_err(|error| {
            crate::error::CaduceusError::unavailable(crate::gate::missing_signal(error.wire_message())).caused_by(error)
        })
    }).await
}
