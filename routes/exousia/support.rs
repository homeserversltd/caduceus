use crate::gate::ConnectionInfo;
use crate::gate::{
    access_attendance_admits, api_error, api_error_signal, gated_json,
    mutation_status, blocking_task, vault_attendance_admits, ApiErrorBody, VAULT_ATTENDANCE_COMMAND,
};
use crate::routes::{change_pin, open_vault, staff};
use crate::shared::policy;
use axum::{
    extract::{ConnectInfo, Json, Path},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct VaultSupportUnlockBody {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    flags: Option<Value>,
}

#[derive(Deserialize)]
struct VaultSupportAutoBody {
    enabled: bool,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    flags: Option<Value>,
}

pub(crate) async fn pin_mode_read_route() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    blocking_task("access pin mode", crate::shared::attendance::pin_mode_json)
        .await
        .map(Json)
}

pub(crate) async fn pin_mode_route(
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    access_attendance_admits(&headers, &body, "/api/v1/access/pin/mode")?;
    let mut body = body;
    crate::gate::strip_administrative_flags(&mut body);
    blocking_task("access pin mode", move || change_pin::set_pin_mode_json(&body))
        .await?
        .map(Json)
        .map_err(|signal| api_error_signal("access pin mode", &signal))
}

fn peer_is_loopback(connect_info: Option<&ConnectInfo<ConnectionInfo>>) -> bool {
    matches!(
        connect_info,
        Some(ConnectInfo(ConnectionInfo::Tcp(addr))) if addr.ip().is_loopback()
    )
}

#[cfg(test)]
mod tests {
    use super::peer_is_loopback;
    use crate::gate::ConnectionInfo;
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    #[test]
    fn peer_is_loopback_accepts_only_loopback_tcp_peers() {
        assert!(peer_is_loopback(Some(&ConnectInfo(ConnectionInfo::Tcp(
            "127.0.0.1:43210".parse::<SocketAddr>().unwrap(),
        )))));
        assert!(peer_is_loopback(Some(&ConnectInfo(ConnectionInfo::Tcp(
            "[::1]:43210".parse::<SocketAddr>().unwrap(),
        )))));
        assert!(!peer_is_loopback(Some(&ConnectInfo(ConnectionInfo::Tcp(
            "192.168.1.50:43210".parse::<SocketAddr>().unwrap(),
        )))));
        assert!(!peer_is_loopback(None));
    }
}

pub(crate) async fn vault_status_route() -> Result<Json<Value>, (StatusCode, Json<ApiErrorBody>)> {
    gated_json(VAULT_ATTENDANCE_COMMAND, || Ok(open_vault::status_json())).await
}

pub(crate) async fn vault_unlock_route(
    headers: HeaderMap,
    Json(body): Json<VaultSupportUnlockBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command(VAULT_ATTENDANCE_COMMAND) {
        Ok(true) => {}
        Ok(false) => return Err(api_error(VAULT_ATTENDANCE_COMMAND)),
        Err(_) => {
            return Err(api_error_signal(
                VAULT_ATTENDANCE_COMMAND,
                "caduceus-carapace-desync",
            ))
        }
    }
    vault_attendance_admits(
        &headers,
        &serde_json::json!({"flags": body.flags.as_ref()}),
        "/api/v1/storage/vault/unlock",
    )?;
    Ok((
        StatusCode::OK,
        Json(open_vault::unlock_json(body.password.as_deref())),
    ))
}

pub(crate) async fn vault_auto_route(
    headers: HeaderMap,
    Json(body): Json<VaultSupportAutoBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ApiErrorBody>)> {
    match policy::allows_command(VAULT_ATTENDANCE_COMMAND) {
        Ok(true) => {}
        Ok(false) => return Err(api_error(VAULT_ATTENDANCE_COMMAND)),
        Err(_) => {
            return Err(api_error_signal(
                VAULT_ATTENDANCE_COMMAND,
                "caduceus-carapace-desync",
            ))
        }
    }
    vault_attendance_admits(
        &headers,
        &serde_json::json!({"flags": body.flags.as_ref()}),
        "/api/v1/storage/vault/auto-decrypt",
    )?;
    Ok((
        StatusCode::OK,
        Json(open_vault::auto_decrypt_json(body.enabled, body.passphrase.as_deref())),
    ))
}
