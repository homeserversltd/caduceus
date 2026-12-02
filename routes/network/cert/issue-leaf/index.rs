/// Canonical C2 leaf; real handler is owned by the legacy-compatible support band.
pub const NAMESPACE: &str = "network/cert/issue-leaf";
pub use crate::routes::issue_certificate::*;

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
