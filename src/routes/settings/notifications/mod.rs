pub const PANE: &str = "notifications";
pub fn read_json() -> Result<serde_json::Value, String> {
    crate::shared::settings::read_json(PANE).map_err(String::from)
}
pub fn mutate_json(body: serde_json::Value) -> Result<serde_json::Value, String> {
    crate::shared::settings::mutate_json(PANE, body).map_err(String::from)
}

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
