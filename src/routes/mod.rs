// C2 root route canopy.
pub(crate) use crate::protocol::profile_routes;
#[cfg(any(leaf_thyrsus_propose, leaf_thyrsus_admit, leaf_thyrsus_forge_token, leaf_thyrsus_forge))]
pub(crate) mod thyrsus_support;
include!(concat!(env!("OUT_DIR"), "/selected_leaves.rs"));
#[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
pub(crate) mod cartridges_shared;
#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub(crate) mod xenia_support;
#[cfg(leaf_exousia_change_pin)]
pub(crate) use crate::shared::attendance as change_pin;
#[cfg(any(leaf_face_app, leaf_face_bar, leaf_face_dictate, leaf_face_fetch,
    leaf_face_focus, leaf_face_launch, leaf_face_launcher_cache,
    leaf_face_screenshot, leaf_face_volume, leaf_face_workspace))]
mod face_support;
#[cfg(any(
    leaf_display_projector_power,
    leaf_display_projector_products,
    leaf_display_projector_scan
))]
pub(crate) mod control_projector;
pub(crate) mod control_service;
#[cfg(any(
    leaf_appliance_service__colon_service_disable,
    leaf_appliance_service__colon_service_enable,
    leaf_appliance_service__colon_service_restart,
    leaf_appliance_service__colon_service_start,
    leaf_appliance_service__colon_service_status,
    leaf_appliance_service__colon_service_stop
))]
pub(crate) mod appliance_support;
#[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
pub(crate) mod cartridges_route_support;
pub(crate) mod exousia_support;
#[cfg(any(leaf_network_tailscale_up, leaf_network_tailscale_down, leaf_network_tailscale_authkey, leaf_network_tailscale_tailnet))]
pub(crate) mod tailscale_support;
#[cfg(any(
    leaf_network_device_wifi_saved,
    leaf_network_device_wifi_scan,
    leaf_network_device_wifi_status
))]
pub(crate) mod wifi_support;
pub(crate) mod gate_receipts;
pub(crate) mod log_support;
#[cfg(any(
    leaf_storage_backup_drive_card,
    leaf_storage_backup_ledger,
    leaf_storage_categories,
    leaf_storage_categories_scan,
    leaf_storage_nas_prefire
))]
pub(crate) mod storage_support;
pub(crate) mod update_support;
#[cfg(leaf_network_cert_trust)]
pub(crate) use leaf_network_cert_trust as install_trust;
pub(crate) mod cert_dependent_reload;
pub(crate) mod issue_certificate;
#[cfg(leaf_storage_vault_unlock)]
pub(crate) use leaf_storage_vault_unlock as open_vault;
pub(crate) mod read_logs;

pub(crate) mod report_identity;
pub(crate) mod report_profile;
#[cfg(leaf_time)]
pub(crate) mod set_time;
#[cfg(leaf_update_module)]
pub(crate) use leaf_update_module as update_module;
#[cfg(leaf_update_status)]
pub(crate) use leaf_update_status as toggle_harmonia_module;
pub(crate) mod update_appliance;

#[cfg(any(leaf_local_ai_memory, leaf_local_ai_edition))]
pub(crate) mod memory_edition_support;

#[cfg(any(leaf_local_ai_card, leaf_local_ai_library, leaf_local_ai_slot_brain, leaf_local_ai_slot_embed, leaf_local_ai_slot_ear))]
pub(crate) mod memory_card_support;

#[cfg(leaf_network_devices)]
pub(crate) mod unbound_names;

#[cfg(leaf_network_dhcp_status)]
pub(crate) use leaf_network_dhcp_status::network_read_route;
pub(crate) mod network_read;

// Small CLI compatibility adapters retained at the leaf boundary.

#[cfg(any(
    leaf_appliance_restart,
    leaf_settings_ssh_authorized_keys,
    leaf_settings_ssh_config,
    leaf_update_module
))]
pub(crate) mod canopy;

pub(crate) mod harmonia_posture;
pub(crate) mod storage_categories;
#[cfg(leaf_face_badge)]
mod face_badge_native;
#[cfg(leaf_face_badge)]
pub(crate) use face_badge_native::read_badge as read_face_badge;
#[cfg(leaf_face_meter)]
pub(crate) mod face_meter_native;
