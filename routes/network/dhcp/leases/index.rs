/// C2 route leaf.
pub const NAMESPACE: &str = "network/dhcp/leases";

/// Canonical registration seam; legacy aliases remain hoisted to the same body.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
