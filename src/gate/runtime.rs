//! Compile-time dependencies point into the gate; the composition root supplies effects.
use super::CaduceusError;
use axum::Router;
use std::sync::OnceLock;

pub(crate) type RegisterRoutes = fn(Router) -> Result<Router, CaduceusError>;

pub(crate) struct Serve {
    pub(crate) register: RegisterRoutes,
    pub(crate) import_projector_catalog: Option<fn()>,
    pub(crate) start_stats: fn(),
    pub(crate) stop_stats: fn() -> Result<(), CaduceusError>,
    #[cfg(leaf_pid2)]
    pub(crate) reset_pid2: fn() -> Result<bool, String>,
    #[cfg(leaf_pid2)]
    pub(crate) start_pid2: fn() -> tokio::task::JoinHandle<()>,
}

pub(crate) struct RuntimeEffects {
    pub(crate) post_refresh: fn(&str),
    #[cfg(leaf_storage_disk_census)]
    pub(crate) refresh_disk_census: fn(),
    #[cfg(leaf_storage_nas_role_swap)]
    pub(crate) refresh_nas_drives: fn(),
    #[cfg(leaf_pid2)]
    pub(crate) pid2: Pid2Effects,
}

#[cfg(leaf_pid2)]
pub(crate) struct Pid2Effects {
    pub(crate) register_routes: RegisterRoutes,
    pub(crate) notify: fn(),
    pub(crate) hold: fn(&str, bool) -> Result<serde_json::Value, String>,
    pub(crate) release: fn(&str, bool) -> Result<serde_json::Value, String>,
    pub(crate) quiesce: fn(&str, std::time::Instant) -> Result<(), String>,
    pub(crate) pause_for_swap: fn(&str) -> Result<serde_json::Value, String>,
    pub(crate) swap_lease: fn() -> Result<std::fs::File, String>,
}

static EFFECTS: OnceLock<RuntimeEffects> = OnceLock::new();

pub(crate) fn install_runtime_effects(effects: RuntimeEffects) {
    let _ = EFFECTS.set(effects);
}

pub(super) fn effects() -> Option<&'static RuntimeEffects> {
    EFFECTS.get()
}

#[cfg(leaf_pid2)]
pub(super) fn pid2() -> Result<&'static Pid2Effects, String> {
    effects().map(|effects| &effects.pid2)
        .ok_or_else(|| "caduceus-pid2-runtime-unavailable".to_owned())
}
