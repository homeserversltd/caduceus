pub const NAMESPACE: &str = "display/projector/power";
pub use crate::routes::control_projector::*;

pub fn register(router: axum::Router) -> axum::Router {
    router
}
