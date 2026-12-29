pub mod attendance;
pub mod command;
pub mod child_wait;
pub mod config;
pub mod harmonia;
pub mod harmonia_posture;
pub mod hermes_assistant;
pub mod hyalos;
pub mod load_trace;
pub mod local_ai_library;
pub(crate) mod os;
pub mod packages_index;
#[cfg(any(
    leaf_display_projector_power,
    leaf_display_projector_products,
    leaf_display_projector_scan
))]
pub mod pjlink;
pub mod paths;
pub mod policy;
pub(crate) mod portals_registry;
pub mod receipts;
pub mod release_identity;
pub mod seat_identity;
pub mod settings;
#[cfg(leaf_face_badge)]
mod face_badge_native;
#[cfg(leaf_face_badge)]
pub(crate) use face_badge_native::read_badge as read_face_badge;
#[cfg(leaf_face_meter)]
pub mod face_meter_native;
pub(crate) mod secret_fields;
