/// C2 route leaf.
pub const NAMESPACE: &str = "network/dhcp/status";

use crate::gate::{api_error, api_error_signal, ApiErrorBody};
use crate::routes::native_kea_read;
use crate::shared::policy;
use axum::{extract::Json, http::StatusCode, Router};
use serde_json::Value;

pub(crate) async fn network_read_route(
    command: &'static str,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    let Some(read) = network_read::named(command) else {
        return Err(api_error(command));
    };
    match policy::allows_command(command) {
        Ok(true) => {
            let context = crate::shared::load_trace::current();
            let configured_native = std::env::var_os("CADUCEUS_NETWORK_READ_CMD").is_some();
            let invocation = context
                .as_ref()
                .filter(|_| configured_native)
                .map(crate::shared::load_trace::begin_invocation);
            let result = crate::gate::blocking_task(command, move || network_read::invoke_with_origin(read)).await?;
            if let (Some(context), Some(invocation)) = (context, invocation) {
                crate::shared::load_trace::record_native_completion(
                    &context,
                    command,
                    invocation,
                    result.is_ok(),
                );
            }
            match result {
                Ok((mut value, crossed_refusal)) => {
                    let status = if !crossed_refusal {
                        StatusCode::OK
                    } else if network_read::is_not_the_gateway_refusal(&value) {
                        StatusCode::NOT_FOUND
                    } else {
                        crate::gate::mutation_status(&value)
                    };
                    if status == StatusCode::OK {
                        crate::shared::load_trace::enrich_json(&mut value);
                    }
                    Ok((status, Json(value)))
                }
                Err(error) => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ApiErrorBody {
                        ok: false,
                        command: command.to_string(),
                        first_missing_signal: error,
                    }),
                )),
            }
        }
        Ok(false) => Err(api_error(command)),
        Err(_) => Err(api_error_signal(command, "caduceus-carapace-desync")),
    }
}

async fn native_dhcp_read(command: &'static str) -> Result<Value, (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command(command) {
        Ok(true) => {
            let context = crate::shared::load_trace::current();
            let invocation = context
                .as_ref()
                .map(crate::shared::load_trace::begin_invocation);
            let value =
                crate::gate::blocking_task(command, move || native_kea_read::response(command)).await?;
            if let (Some(context), Some(invocation)) = (context, invocation) {
                crate::shared::load_trace::record_native_completion(
                    &context,
                    command,
                    invocation,
                    value["ok"] == true,
                );
            }

            Ok(value)
        }
        Ok(false) => Err(api_error(command)),
        Err(_) => Err(api_error_signal(command, "caduceus-carapace-desync")),
    }
}

pub(crate) async fn native_dhcp_list_route(
    command: &'static str,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    let mut value = native_dhcp_read(command).await?;
    if value["ok"] == true {
        crate::shared::load_trace::enrich_json(&mut value);
        Ok(Json(value))
    } else {
        let signal = value["firstMissingSignal"]
            .as_str()
            .unwrap_or("caduceus-network-dhcp-read-failed");
        let (status, body) = crate::gate::service_unavailable(command, signal);
        let status = if network_read::is_not_the_gateway_refusal(&value) {
            StatusCode::NOT_FOUND
        } else {
            status
        };
        Err((status, body))
    }
}

async fn dhcp_reservations_read_route() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    native_dhcp_list_route(native_kea_read::RESERVATION_COMMAND).await
}

/// Canonical registration seam for this leaf.
pub fn register(router: Router) -> Router {
    router.route(
        "/api/v1/network/dhcp/reservations",
        axum::routing::get(dhcp_reservations_read_route).fallback(|method, uri| async move {
            // GET still matches this path, but the retired POST is not a door.
            if method == axum::http::Method::POST {
                crate::gate::door::route_not_found(method, uri).await
            } else {
                crate::gate::door::method_not_allowed(method, uri).await
            }
        }),
    )
}
