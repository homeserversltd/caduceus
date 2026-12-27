// C2 root route canopy.
pub use crate::stats;
pub mod profile_routes {
    include!(concat!(env!("OUT_DIR"), "/profile_routes.rs"));
}
#[cfg(any(leaf_thyrsus_propose, leaf_thyrsus_admit, leaf_thyrsus_forge_token, leaf_thyrsus_forge))]
pub(crate) mod thyrsus_support;
include!(concat!(env!("OUT_DIR"), "/selected_leaves.rs"));
#[cfg(leaf_network_device_annotate)]
pub use leaf_network_device_annotate as annotate_device;
#[cfg(leaf_portals_admit)]
pub use crate::routes::issue_certificate as admit_portal;
#[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
pub mod cartridges_shared;
#[cfg(any(
    leaf_xenia_validate,
    leaf_xenia_admit,
    leaf_xenia__colon_id_observe,
    leaf_xenia__colon_id_run,
    leaf_xenia_remove,
    leaf_xenia_status,
    leaf_xenia_status__colon_id
))]
pub mod xenia_support;
#[cfg(leaf_exousia_change_pin)]
pub use crate::shared::attendance as change_pin;
#[cfg(leaf_network_device_claim)]
pub use leaf_network_device_claim as claim_device_identity;
#[cfg(leaf_settings_appearance)]
pub use leaf_settings_appearance as change_appearance;
#[cfg(leaf_settings_datetime)]
pub use leaf_settings_datetime as change_datetime;
#[cfg(leaf_settings_default_apps)]
pub use leaf_settings_default_apps as change_default_apps;
#[cfg(leaf_settings_display)]
pub use leaf_settings_display as change_display;
#[cfg(leaf_settings_notifications)]
pub use leaf_settings_notifications as change_notifications;
#[cfg(leaf_settings_sound)]
pub use leaf_settings_sound as change_sound;
#[cfg(any(leaf_face_app, leaf_face_badge, leaf_face_bar, leaf_face_dictate, leaf_face_fetch,
    leaf_face_focus, leaf_face_launch, leaf_face_launcher_cache, leaf_face_meter,
    leaf_face_screenshot, leaf_face_volume, leaf_face_workspace))]
#[path = "face/support.rs"]
mod face_support;
pub mod cli;
#[cfg(any(
    leaf_display_projector_power,
    leaf_display_projector_products,
    leaf_display_projector_scan
))]
pub mod control_projector;
#[cfg(leaf_network_dns_status)]
pub use leaf_network_dns_status as control_resolver;
pub mod control_service;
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
pub use crate::gate;
#[cfg(any(leaf_network_tailscale_up, leaf_network_tailscale_down, leaf_network_tailscale_authkey, leaf_network_tailscale_tailnet))]
#[path = "network/tailscale/support.rs"]
pub(crate) mod tailscale_support;
pub mod gate_receipts;
pub(crate) mod log_support;
#[cfg(any(
    leaf_storage_backup_ledger,
    leaf_storage_categories,
    leaf_storage_categories_scan,
    leaf_storage_nas_prefire
))]
pub(crate) mod storage_support;
pub(crate) mod update_support;
#[cfg(leaf_network_cert_trust)]
pub use leaf_network_cert_trust as install_trust;
#[cfg(leaf_storage_disk_census)]
pub use leaf_storage_disk_census as inspect_disks;
pub mod cert_dependent_reload;
pub mod issue_certificate;
#[cfg(leaf_appliance_name)]
pub use leaf_appliance_name as name_device;
#[cfg(leaf_cartridges_list)]
pub use leaf_cartridges_list as list_cartridges;
#[cfg(leaf_network_bandwidth_measure)]
pub use leaf_network_bandwidth_measure as measure_bandwidth;
#[cfg(leaf_network_tailnet)]
pub use leaf_network_tailnet as manage_tailnet;
#[cfg(leaf_network_vpn)]
pub use leaf_network_vpn as manage_vpn;
#[cfg(leaf_local_ai_query)]
pub use leaf_local_ai_query as query_local_ai;
#[cfg(leaf_network_device_pin_address)]
pub use leaf_network_device_pin_address as pin_device_address;
#[cfg(leaf_storage_vault_unlock)]
pub use leaf_storage_vault_unlock as open_vault;
pub mod read_logs;

#[cfg(leaf_appliance_report)]
pub use leaf_appliance_report as report_health;
pub mod report_identity;
pub mod report_profile;
pub mod report_sources;
#[cfg(leaf_time)]
pub mod set_time;
#[cfg(leaf_update_module)]
pub use leaf_update_module as update_module;
#[cfg(leaf_update_now)]
pub use leaf_update_now as sync_sources;
#[cfg(leaf_update_status)]
pub use leaf_update_status as toggle_harmonia_module;
pub mod update_appliance;
#[cfg(leaf_log_write)]
pub use leaf_log_write as write_appliance_log;
#[cfg(leaf_network_device_wake)]
pub use leaf_network_device_wake as wake_device;
#[cfg(leaf_network_device_whitelist)]
pub use leaf_network_device_whitelist as whitelist_device;

#[cfg(any(leaf_local_ai_memory, leaf_local_ai_edition))]
pub(crate) mod memory_edition_support;

#[cfg(any(leaf_local_ai_card, leaf_local_ai_library, leaf_local_ai_slot_brain, leaf_local_ai_slot_embed, leaf_local_ai_slot_ear))]
pub(crate) mod memory_card_support;

pub use crate::gate as serve;
pub use cli as help;
pub use gate_receipts as staff;

#[cfg(leaf_network_device_annotate)]
pub use annotate_device as network_notes;
#[cfg(leaf_network_device_claim)]
pub use claim_device_identity as network_identity;
#[cfg(leaf_network_dns_status)]
pub use control_resolver as dns_control;
#[cfg(leaf_storage_disk_census)]
pub use inspect_disks as disk;
pub mod native_kea_read;
#[cfg(leaf_network_devices)]
pub(crate) mod unbound_names;

#[cfg(leaf_network_dhcp_status)]
pub(crate) use leaf_network_dhcp_status::network_read_route;
pub mod network_read;
pub use network_read as network;
#[cfg(leaf_network_bandwidth_measure)]
pub use measure_bandwidth as speedtest;
#[cfg(leaf_appliance_name)]
pub use name_device as dns;
#[cfg(leaf_network_device_pin_address)]
pub use pin_device_address as dhcp;
#[cfg(leaf_local_ai_query)]
pub use query_local_ai as local_ai;
pub use read_logs as logs;
#[cfg(leaf_appliance_report)]
pub use report_health as health;
pub use report_identity as identity;
pub use report_profile as profile;
pub use report_sources as source_map;
#[cfg(leaf_network_device_whitelist)]
pub use whitelist_device as firewall;
#[cfg(leaf_log_write)]
pub use write_appliance_log as hyalos;

// Small CLI compatibility adapters retained at the leaf boundary.

#[cfg(any(
    leaf_appliance_restart,
    leaf_settings_ssh_authorized_keys,
    leaf_settings_ssh_config,
    leaf_update_module
))]
pub(crate) mod canopy;
