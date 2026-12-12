pub use crate::shared::attendance::{
    change_pin_json, reset_default_pin_json, set_pin_mode_json, set_sudo_mode_json,
};

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
