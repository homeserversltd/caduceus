pub const NAMESPACE: &str = "display/projector/products";
pub use crate::routes::control_projector::*;

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
