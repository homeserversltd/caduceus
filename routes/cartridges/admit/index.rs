pub use crate::routes::cartridges_shared::{admit, Cartridge, CartridgeError};

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
