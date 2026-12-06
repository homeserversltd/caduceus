pub const NAMESPACE: &str = "display/projector/scan";
pub use crate::routes::control_projector::*;

pub fn register(router: axum::Router) -> axum::Router {
    router
}
