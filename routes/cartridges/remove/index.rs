pub use crate::routes::cartridges_shared::{remove, CartridgeError};

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
