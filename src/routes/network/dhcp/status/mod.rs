/// C2 route leaf.
pub const NAMESPACE: &str = "network/dhcp/status";

use crate::gate::{api_error, api_error_signal, ApiErrorBody};
use crate::routes::network_read;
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
                        first_missing_signal: error.wire_message().to_owned(),
                    }),
                )),
            }
        }
        Ok(false) => Err(api_error(command)),
        Err(_) => Err(api_error_signal(command, "caduceus-carapace-desync")),
    }
}

/// Canonical registration seam for this leaf.
pub fn register(router: Router) -> Router {
    router
}
