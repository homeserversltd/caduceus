//! Unix staff socket creation, permission checks, service, and guarded cleanup.
use super::connection::ConnectionInfo;
use crate::{error::CaduceusError, shared::os};
use axum::{extract::connect_info::ConnectInfo, Router};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use std::{
    env, ffi::CString, fs,
    os::{fd::{AsFd, OwnedFd}, unix::fs::{FileTypeExt, MetadataExt, PermissionsExt}},
    path::Path,
};
use tokio::{net::{UnixListener, UnixStream}, sync::watch, task::JoinSet};
use tower::ServiceExt;

#[derive(Debug)]
pub struct SocketIdentity {
    pub dev: u64,
    pub ino: u64,
    _guard: OwnedFd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathIdentity {
    dev: u64,
    ino: u64,
}

fn group_id(name: &str) -> Result<u32, CaduceusError> {
    if let Ok(gid) = name.parse::<u32>() {
        return Ok(gid);
    }
    let c = CString::new(name).map_err(|_| CaduceusError::unavailable("staff-group-invalid"))?;
    // Group lookup is configuration, never an admission decision.
    os::group_id_by_name(&c, usize::MAX).ok().flatten().ok_or_else(|| {
        CaduceusError::unavailable("staff-group-not-found")
            .with_wire_message(format!("staff-group-not-found: {name}"))
    })
}

fn peer_credentials(stream: &UnixStream) -> Result<ConnectionInfo, CaduceusError> {
    let cred = os::peer_credentials(stream.as_fd()).map_err(|error| {
        CaduceusError::unavailable("staff-peer-credentials-unavailable")
            .with_wire_message(error.to_string())
            .caused_by(error)
    })?;
    Ok(ConnectionInfo::Unix {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid.max(0) as u32,
    })
}

pub fn prepare_staff_socket(path: &Path) -> Result<(UnixListener, SocketIdentity), CaduceusError> {
    prepare_socket_parent(
        path.parent()
            .ok_or_else(|| CaduceusError::unavailable("staff-socket-parent-missing"))?,
    )?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CaduceusError::unavailable("staff-socket-symlink-collision"));
            }
            if !meta.file_type().is_socket() {
                return Err(CaduceusError::unavailable("staff-socket-non-socket-collision"));
            }
            let observed = PathIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            };
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => return Err(CaduceusError::unavailable("staff-socket-already-live")),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    remove_stale_staff_socket(path, observed)
                        .map_err(|x| CaduceusError::unavailable("staff-socket-stale-remove").with_wire_message(format!("staff-socket-stale-remove: {x}")).caused_by(x))?
                }
                Err(e) => return Err(CaduceusError::unavailable("staff-socket-probe").with_wire_message(format!("staff-socket-probe: {e}")).caused_by(e)),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CaduceusError::unavailable("staff-socket-metadata").with_wire_message(format!("staff-socket-metadata: {e}")).caused_by(e)),
    }
    let listener = UnixListener::bind(path).map_err(|e| CaduceusError::unavailable("staff-socket-bind").with_wire_message(format!("staff-socket-bind: {e}")).caused_by(e))?;
    let guard = match os::duplicate_fd(listener.as_fd()) {
        Ok(fd) => fd,
        Err(error) => {
            let _ = fs::remove_file(path);
            return Err(CaduceusError::unavailable("staff-socket-identity-guard").with_wire_message(format!("staff-socket-identity-guard: {error}")).caused_by(error));
        }
    };
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = fs::remove_file(path);
            return Err(CaduceusError::unavailable("staff-socket-metadata").with_wire_message(format!("staff-socket-metadata: {error}")).caused_by(error));
        }
    };
    let id = SocketIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        _guard: guard,
    };
    let uid = os::effective_uid();
    let group = env::var("CADUCEUS_STAFF_GROUP").unwrap_or_else(|_| "caduceus-staff".into());
    let gid = group_id(&group).map_err(|e| {
        let _ = cleanup_staff_socket(path, &id);
        e
    })?;
    let cpath = match std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
        Ok(value) => value,
        Err(_) => {
            let _ = cleanup_staff_socket(path, &id);
            return Err(CaduceusError::unavailable("staff-socket-path-invalid"));
        }
    };
    if let Err(e) = os::chown(&cpath, uid, gid) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            // The service account is not a member of the declared staff group, so the
            // kernel refuses the group change. The socket stays owned by this process's
            // own uid:gid at 0660; root staff clients connect regardless. A service
            // SHALL NOT crash-loop over a group it cannot own: witness it and serve.
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "caduceus-staff-socket-group-unowned",
                    "group": group,
                    "gid": gid,
                    "first_missing_signal": "caduceus-staff-socket-group-unowned",
                })
            );
        } else {
            let _ = cleanup_staff_socket(path, &id);
            return Err(CaduceusError::unavailable("staff-socket-owner").with_wire_message(format!("staff-socket-owner: {e}")).caused_by(e));
        }
    }
    let mut perms = match fs::metadata(path) {
        Ok(m) => m.permissions(),
        Err(e) => {
            let _ = cleanup_staff_socket(path, &id);
            return Err(CaduceusError::unavailable("staff-socket-permissions-failed").with_wire_message(e.to_string()).caused_by(e));
        }
    };
    perms.set_mode(0o660);
    if let Err(e) = fs::set_permissions(path, perms) {
        let _ = cleanup_staff_socket(path, &id);
        return Err(CaduceusError::unavailable("staff-socket-permissions-failed").with_wire_message(e.to_string()).caused_by(e));
    }
    Ok((listener, id))
}
fn prepare_socket_parent(parent: &Path) -> Result<(), CaduceusError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CaduceusError::unavailable("staff-socket-parent-symlink"));
            }
            if !meta.is_dir() {
                return Err(CaduceusError::unavailable("staff-socket-parent-not-directory"));
            }
            validate_socket_parent(&meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).map_err(|e| CaduceusError::unavailable("staff-socket-parent-create").with_wire_message(format!("staff-socket-parent-create: {e}")).caused_by(e))?;
            let cpath = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes())
                .map_err(|_| CaduceusError::unavailable("staff-socket-parent-invalid"))?;
            if let Err(error) = os::chown(&cpath, os::effective_uid(), os::effective_gid()) {
                return Err(CaduceusError::unavailable("staff-socket-parent-owner").with_wire_message(format!(
                    "staff-socket-parent-owner: {}",
                    error
                )));
            }
            if let Err(error) = os::chmod(&cpath, 0o755) {
                return Err(CaduceusError::unavailable("staff-socket-parent-mode").with_wire_message(format!(
                    "staff-socket-parent-mode: {}",
                    error
                )));
            }
            let meta = fs::symlink_metadata(parent)
                .map_err(|e| CaduceusError::unavailable("staff-socket-parent-metadata").with_wire_message(format!("staff-socket-parent-metadata: {e}")).caused_by(e))?;
            if meta.file_type().is_symlink() {
                return Err(CaduceusError::unavailable("staff-socket-parent-symlink"));
            }
            if !meta.is_dir() {
                return Err(CaduceusError::unavailable("staff-socket-parent-not-directory"));
            }
            validate_socket_parent(&meta)
        }
        Err(e) => Err(CaduceusError::unavailable("staff-socket-parent-metadata").with_wire_message(format!("staff-socket-parent-metadata: {e}")).caused_by(e)),
    }
}
fn validate_socket_parent(meta: &std::fs::Metadata) -> Result<(), CaduceusError> {
    if meta.uid() != os::effective_uid() || meta.gid() != os::effective_gid() {
        return Err(CaduceusError::unavailable("staff-socket-parent-owner-mismatch"));
    }
    if meta.permissions().mode() & 0o777 != 0o755 {
        return Err(CaduceusError::unavailable("staff-socket-parent-mode-mismatch"));
    }
    Ok(())
}
fn remove_stale_staff_socket(path: &Path, identity: PathIdentity) -> Result<(), CaduceusError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| CaduceusError::unavailable("staff-socket-cleanup-metadata").with_wire_message(format!("staff-socket-cleanup-metadata: {e}")).caused_by(e))?;
    if !meta.file_type().is_socket() {
        return Err(CaduceusError::unavailable("staff-socket-cleanup-not-socket"));
    }
    let current = PathIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    if current != identity {
        return Err(CaduceusError::unavailable("staff-socket-cleanup-identity-mismatch"));
    }
    fs::remove_file(path).map_err(|e| CaduceusError::unavailable("staff-socket-cleanup-remove").with_wire_message(format!("staff-socket-cleanup-remove: {e}")).caused_by(e))
}

pub fn cleanup_staff_socket(path: &Path, identity: &SocketIdentity) -> Result<(), CaduceusError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => Err(CaduceusError::unavailable("staff-socket-cleanup-not-socket")),
        Ok(meta) => {
            if meta.dev() != identity.dev || meta.ino() != identity.ino {
                return Err(CaduceusError::unavailable("staff-socket-cleanup-identity-mismatch"));
            }
            fs::remove_file(path).map_err(|e| CaduceusError::unavailable("staff-socket-cleanup-remove").with_wire_message(format!("staff-socket-cleanup-remove: {e}")).caused_by(e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CaduceusError::unavailable("staff-socket-cleanup-metadata").with_wire_message(format!("staff-socket-cleanup-metadata: {e}")).caused_by(e)),
    }
}

pub async fn serve_staff_connection(stream: UnixStream, app: Router) -> Result<(), CaduceusError> {
    let info = peer_credentials(&stream)?;
    let io = TokioIo::new(stream);
    let service = hyper::service::service_fn(move |mut req| {
        let svc = app.clone();
        async move {
            req.extensions_mut().insert(ConnectInfo(info));
            svc.oneshot(req).await
        }
    });
    http1::Builder::new()
        .serve_connection(io, service)
        .await
        .map_err(|e| CaduceusError::unavailable("staff-socket-connection-failed").with_wire_message(e.to_string()).caused_by(e))
}

pub(super) async fn serve_unix(
    listener: UnixListener,
    app: Router,
    mut stop: watch::Receiver<bool>,
) -> Result<(), CaduceusError> {
    let mut connections = JoinSet::new();
    let result = loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break Ok(());
                }
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    eprintln!("caduceus-staff-connection-task-failed: {error}");
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let connection_app = app.clone();
                        connections.spawn(async move {
                            if let Err(error) = serve_staff_connection(stream, connection_app).await {
                                eprintln!("caduceus-staff-connection-failed: {error}");
                            }
                        });
                    }
                    Err(error) => break Err(CaduceusError::unavailable("staff-socket-accept-failed").with_wire_message(error.to_string()).caused_by(error)),
                }
            }
        }
    };
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    result
}
