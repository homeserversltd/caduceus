//! Enumerable C2 Rust serve primitive registry.

fn update_headline() -> serde_json::Value {
    use serde_json::{json, Value};

    let status = crate::routes::update_appliance::read_json().unwrap_or(Value::Null);
    let history = crate::routes::leaf_update_history::history_json();
    let (code, body) = crate::shared::harmonia::invoke("interactable_list", &[], false);
    let list = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
    let list_ok = match list.as_object() {
        Some(object) => object.get("ok").map_or(true, |value| value.as_bool() == Some(true)),
        None => false,
    };
    let waiting = if code == 0 && list_ok {
        list.get("interactables").and_then(Value::as_array).map(|rows| {
            rows.iter().filter(|row| {
                row.is_object()
                    && row.get("target_path").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                    && row.get("id").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                    && row.get("silenced").and_then(Value::as_bool) != Some(true)
            }).count()
        })
    } else {
        None
    };
    let runs = if history.get("ok").and_then(Value::as_bool) == Some(true) {
        history.get("runs").and_then(Value::as_array)
    } else {
        None
    };
    let ready = ["ok", "profilePresent", "statePresent", "routePresent"]
        .iter().all(|key| status.get(key).and_then(Value::as_bool) == Some(true));
    let mut newest = None;
    let mut invalid_time = false;
    if let Some(runs) = runs {
        for run in runs {
            let time = run.get("finished_at").and_then(Value::as_str)
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
            match time {
                Some(time) => {
                    if newest.as_ref().is_none_or(|(latest, _)| time > *latest) {
                        newest = Some((time, run));
                    }
                }
                None => invalid_time = true,
            }
        }
    }
    let outcome = newest.and_then(|(_, run)| run.get("outcome"));
    let (state, headline) = if runs.is_some_and(|r| r.is_empty()) {
        ("no-runs", "No update runs recorded yet".to_string())
    } else if !ready || waiting.is_none() || runs.is_none() || invalid_time
        || outcome.is_none_or(Value::is_null)
    {
        ("unavailable", "Update status unavailable".to_string())
    } else if outcome.and_then(Value::as_str) == Some("failed") {
        ("failed", "Last update failed".to_string())
    } else if let Some(count) = waiting.filter(|count| *count > 0) {
        ("waiting", format!("{count} updates waiting"))
    } else {
        ("current", "Up to date".to_string())
    };
    json!({"ok": true, "state": state, "headline": headline, "waiting": waiting, "firstMissingSignal": "none"})
}
// Names are concrete leaf operations, never generic router façades.
pub static RUST_PRIMITIVES: &[&str] = &[
    "storage/nas-ingress-upload-session/start-a-chunked-upload-session-for-a-named-filename-total-size-and-target-directory",
    "storage/nas-ingress-upload-session/remove-an-upload-session-and-its-spool-file-by-its-upload-id",
    "storage/nas-ingress-upload-session/complete-an-upload-session-by-its-upload-id-and-install-its-spool-file-at-its-target",
    "storage/nas-ingress-upload-session/send-one-indexed-chunk-into-an-upload-session-by-its-upload-id-and-by-its-index",
    "appliance/caduceus-carapace/read-the-build-time-carapace-feature-tree-of-one-named-profile-by-its-name",
    "network/ruyi-beam/read-the-beam-identity-of-this-seat-with-its-build-and-stamp-shas",
    "network/ruyi-staff-roster/read-the-identity-of-this-seat-by-its-own-mac-with-optional-stats",
    "network/ruyi-staff-roster/list-the-ruyi-staves-of-the-lan-with-their-trust-by-reading-the-store-and-sweeping-the-peers",
    "network/ruyi-staff-roster/set-the-stored-row-of-a-ruyi-seat-by-its-mac",
    "network/ruyi-staff-roster/remove-the-stored-row-of-a-ruyi-seat-by-its-mac",
    "appliance/household-notification-ledger/list-every-household-notification-in-the-ledger",
    "appliance/household-notification-ledger/list-the-pending-household-notifications-by-reading-the-ledger-or-asking-the-gateway",
    "appliance/household-notification-ledger/admit-one-house-link-up-notification-by-its-id",
    "appliance/household-notification-ledger/set-one-household-notification-hidden-on-by-its-id",
    "appliance/household-notification-ledger/set-one-household-notification-hidden-off-by-its-id",
    "appliance/household-notification-ledger/retire-one-household-notification-from-view-by-its-id",
    "appliance/household-notification-ledger/act-on-one-pending-household-notification-by-its-id-and-verb",
    "storage/backup-box-pairing/add-a-pending-member-for-a-lan-box-that-requests-pairing",
    "storage/backup-box-pairing/ask-one-lan-box-by-its-mac-to-hold-a-backup-drive-checking-its-pin",
    "storage/backup-box-pairing/link-one-lan-box-for-folder-backup",
    "storage/backup-box-pairing/status-one-pair-member-named-by-mac-and-credential-in-the-payload",
    "storage/backup/pair/list",
    "storage/backup/pair/accept",
    "storage/backup/pair/revoke",
    "storage/backup/pair/copy-now",
    "storage/keyman-vault/status-the-keyman-vault-key-state",
    "storage/backup/ledger",
    "storage_backup_drive_card_read",
    "storage_disk_health_cached",
    "storage/nas/prefire",
    "storage/nas/drives",
    "storage/keyman-vault/add-a-new-key-to-a-named-target-of-vault-external-or-both-under-a-named-strategy",
    "storage/keyman-vault/rekey-the-named-device-under-a-named-strategy-with-the-current-password",
    "storage/keyman-vault/set-the-keyman-admin-password-from-an-old-password-to-a-new-password",
    "storage/keyman-vault/set-a-named-value-into-the-keyman-vault-with-an-optional-about-note",
    "storage/disk-census/read-the-filtered-block-device-census-of-this-body-with-its-space-usage",
    "network/lan-devices/list-the-lan-devices-by-joining-the-arp-neighbour-table-with-dhcp-leases-reservations-and-dns-names",
    "appliance/hyalos-appliance-log/add-one-reflection-deed-to-the-appliance-log-by-offering-it",
    "appliance/hyalos-appliance-log/add-one-schema-stamped-channel-event-to-the-appliance-log-by-appending-it",
    "appliance/appliance-stats-sampler/read-the-attended-appliance-stats-admin-sample",
    "network/seat-bandwidth/capture-a-speedtest-of-download-upload-and-latency-from-this-seat",
    "network/ruyi-road-relay/update-one-ruyi-seat-now-by-its-mac-with-its-own-administrative-pin",
    "network/ruyi-road-relay/read-the-backup-drive-card-of-one-ruyi-seat-or-of-every-seat-by-its-mac-or-every",
    "network/ruyi-road-relay/verify-the-backup-drive-legitimacy-of-one-ruyi-seat-or-of-every-seat-by-its-mac-or-every",
    "network/ruyi-road-relay/eject-the-backup-drive-of-one-ruyi-seat-by-its-mac",
    "network/ruyi-road-relay/unlock-the-backup-drive-of-one-ruyi-seat-by-its-mac",
    "network/tailscaled/connect-the-tailscaled-link-to-the-tailnet-with-an-auth-key-read-from-stdin",
    "settings/transmission-vpn-settings/read-the-transmission-vpn-settings-from-the-appliance-config",
    "settings/transmission-vpn-settings/set-the-transmission-vpn-settings-in-the-appliance-config-atomically",
    "network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values",
    "network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon",
    "network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one",
    "network/pjlink-projector-device/list-the-pjlink-projectors-declared-in-the-carapace-profile",
    "network/pjlink-projector-device/verify-the-product-identity-of-a-pjlink-projector-over-the-wire-by-its-device-id",
    "network/pjlink-projector-catalog/list-the-known-projector-products-in-the-catalog-store",
    "network/pjlink-projector-catalog/add-a-scanned-projector-product-to-the-catalog-store-by-its-device-id",
    "network/pjlink-projector-catalog/remove-a-known-projector-product-entry-from-the-catalog-store-by-its-entry-id",
    "network/pjlink-projector-catalog/ingest-the-legacy-known-products-file-into-the-catalog-store-and-unlink-it",
    "network/pjlink-projector-power/read-the-power-state-of-a-pjlink-projector-by-its-device-id",
    "network/pjlink-projector-power/set-the-power-state-of-a-pjlink-projector-to-on-or-off-by-its-device-id",
    "appliance/caduceus-carapace/read-the-active-carapace-profile-with-its-build-identity",
    "appliance/caduceus-carapace/read-installed-binary-release-identity-against-the-wukong-fire-seal",
    "appliance/hermes-agent-processes/status-the-live-hermes-agent-count-by-proc-scan",
    "appliance/caduceus-schema-registry/list-every-schema-seat-id",
    "appliance/caduceus-schema-registry/read-one-schema-seat-by-its-id",
    "network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server",
    "network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server-for-the-local-engine",
    "storage/vault-unlock/open-the-vault-by-its-passphrase-and-mount-it",
    "storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off",
    "appliance/xenia-guest-register/list-all-guest-xenoi-with-runtime-status",
    "appliance/xenia-guest-register/status-one-guest-xenos-runtime-census-by-its-id",
    "appliance/xenia-guest-register/verify-one-guest-xenos-manifest-admissible-without-writing-by-its-manifest-id",
    "appliance/xenia-guest-register/admit-one-guest-xenos-by-its-manifest-id",
    "appliance/xenia-guest-register/set-one-guest-xenos-installed-or-discovered-snapshot-by-its-id",
    "appliance/xenia-guest-register/uninstall-one-guest-xenos-and-drop-its-register-and-tab-rows-by-its-id",
    "appliance/guest-cartridge-registry/add-one-guest-cartridge-by-its-id",
    "appliance/guest-cartridge-registry/list-all-guest-cartridges-from-the-registry-file",
    "appliance/guest-cartridge-registry/remove-one-guest-cartridge-by-its-id",
    "appliance/portal-registry/list-every-portal-entry-from-the-household-config",
    "appliance/portal-registry/list-the-factory-portal-names-from-the-birth-config",
    "appliance/portal-registry/set-one-portal-entry-by-its-slug-from-an-entry-body",
    "appliance/portal-registry/add-one-new-portal-entry-from-an-entry-body-refusing-an-existing-one",
    "appliance/portal-registry/remove-one-portal-entry-by-its-slug",
    "appliance/harmonia-update-engine/verify-one-named-harmonia-module-on-this-appliance-without-applying",
    "appliance/harmonia-update-engine/converge-one-named-harmonia-module-on-this-appliance-now",
    "hermes/kanban-manager/disable-the-kanban-beat-routine-unless-the-asked-position-is-ours",
    "hermes/kanban-manager/enable-the-kanban-beat-routine-when-the-asked-position-is-ours",
    "hermes/update/await-stillness",
    "appliance/appliance-stats-sampler/ask-the-stats-sampler-to-verify-model-lanes-on-its-next-tick",
    "appliance/appliance-identity/read-the-appliance-identity-from-its-profile-file",
    "appliance/appliance-health-report/read-the-appliance-health-report-of-profile-presence",
    "appliance/agathodaimon-staff-library/list-every-staff-library-band-for-the-active-profile",
    "appliance/agathodaimon-staff-library/read-the-staff-library-status-and-one-band-by-its-band-path",
    "appliance/local-ai-runtime/status-the-llama-binaries-route-and-receipt",
    "network/networkmanager-wifi/list-the-saved-wifi-connections-by-name-uuid-and-type",
    "network/networkmanager-wifi/list-the-visible-wifi-networks-from-a-radio-scan",
    "network/networkmanager-wifi/status-the-wifi-link-of-this-seat",
    "network/transmission-vpn-tunnel/status-the-openvpn-and-transmission-processes-and-the-vpn-unit-enabled-flag",
    "network/transmission-vpn-tunnel/verify-the-transmission-vpn-tunnel-now-through-its-status-look",
    "network/lan-device-notes/read-the-free-text-notes-of-network-devices-from-the-state-file",
    "network/lan-device-notes/set-the-free-text-note-of-a-network-device-by-its-mac",
    "network/kea-dhcp/list-the-dhcp-doorways-from-the-kea-configuration",
    "network/kea-dhcp/list-the-dhcp-leases-from-the-kea-lease-file",
    "network/kea-dhcp/list-the-dhcp-reservations-from-the-kea-configuration",
    "appliance/harmonia-update-engine/verify-whether-a-harmonia-update-is-available-and-record-the-check",
    "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now",
    "appliance/harmonia-pending-interactables/list-every-pending-harmonia-interactable",
    "appliance/harmonia-pending-interactables/run-one-pending-harmonia-interactable-by-its-id",
    "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-on-by-its-id",
    "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-off-by-its-id",
    "appliance/harmonia-update-engine/list-every-harmonia-update-history-entry",
    "appliance/harmonia-update-engine/read-the-update-headline-from-the-pending-interactable-files-and-the-last-run",
    "appliance/tab-visibility-lkg/read-the-last-known-good-visible-elements-of-one-tab",
    "appliance/tab-visibility-lkg/set-the-last-known-good-visible-elements-of-one-tab",
    "appliance/tab-visibility-lkg/clear-the-last-known-good-visible-elements-of-one-tab",
    "appliance/power-calibration/read-the-power-calibration-factor-and-its-allowed-range",
    "appliance/power-calibration/set-the-power-calibration-factor-by-its-value",
    "appliance/power-calibration/reset-the-power-calibration-factor-to-the-processor-default",
    "appliance/exousia-attendance/read-the-attendance-inactivity-limit-in-seconds",
    "appliance/harmonia-module-profile/list-all-modules-with-enabled-state-and-metadata",
    "appliance/household-config/set-one-household-config-value-by-its-path",
    "appliance/household-config/set-many-household-config-values-by-merging-a-patch",
    "appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id",
    "appliance/exousia-attendance/hold-the-current-exousia-attendance-open-by-touching-it",
    "appliance/exousia-attendance/reset-the-exousia-attendance-posture-by-ending-the-current-attendance",
    "appliance/exousia-attendance/validate-the-current-exousia-attendance-without-touching-it",
    "appliance/exousia-attendance/change-the-household-pin-under-the-current-exousia-attendance",
    "appliance/exousia-attendance/reset-the-household-pin-to-the-factory-default",
    "appliance/exousia-attendance/set-the-pin-required-flag-by-its-pin-required",
    "appliance/household-config/read-the-household-config-device-path-and-profile",
    "appliance/household-config/read-the-whole-public-household-config",
    "appliance/household-config/read-one-public-household-config-value-by-its-path",
    "appliance/exousia-attendance/read-exousia-posture-bound-or-unbound",
    "appliance/exousia-attendance/status-vault-unlock-and-pin-required-in-one-read",
    "appliance/exousia-attendance/read-the-pin-required-flag",
    "appliance/hyalos-appliance-log/set-the-appliance-log-level",
    "log/clear",
    "appliance/hyalos-appliance-log/read-the-appliance-log-level",
    "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit",
    "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok",
    "appliance/appliance-stats-sampler/list-the-appliance-stats-history-samples-by-tier-and-time-window",
    "appliance/harmonia-update-engine/read-the-harmonia-update-profile-state-and-route-presence",
    "appliance/appliance-stats-sampler/read-the-latest-appliance-stats-sample-with-model-lanes-and-last-update-check",
    "network/seat-tunnels/status-whether-the-openvpn-port-forwarding-and-tailscale-tunnels-are-up-on-this-seat",
    "appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs",
    "appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope",
    "appliance/caduceus-pid2-routines/disable-one-routine-by-its-routine-id",
    "appliance/caduceus-pid2-routines/release-one-held-routine-by-its-routine-id",
    "appliance/caduceus-pid2-routines/set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name",
    "appliance/caduceus-pid2-unit-programs/start-one-unit-by-queuing-its-run-intent-by-its-unit-name",
    "appliance/caduceus-pid2-unit-programs/stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name",
    "appliance/caduceus-pid2-unit-programs/restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name",
    "appliance/caduceus-pid2-schedules/list-all-schedules",
    "appliance/caduceus-pid2-schedules/status-one-schedule-and-its-last-fire-by-its-schedule-id",
    "appliance/caduceus-pid2-schedules/set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope",
    "appliance/caduceus-pid2-schedules/enable-one-schedule-by-its-schedule-id",
    "appliance/caduceus-pid2-schedules/disable-one-schedule-by-its-schedule-id",
    "appliance/caduceus-pid2-schedules/set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id",
    "appliance/caduceus-pid2-schedules/run-one-schedule-by-queuing-one-fire-by-its-schedule-id",
    "appliance/nas-sync-actuator/status-the-nas-sync-job-by-its-job-handle-through-its-actuator",
    "appliance/caduceus-pid2-routines/hold-one-routine-by-its-routine-id",
    "appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id",
    "appliance/caduceus-doors/read-the-door-route-list-of-the-active-profile",
    "settings/packages/search-available-debian-packages-by-query",
    "settings/packages/list-installed-debian-packages-by-tier",
    "settings/packages/read-one-debian-package-details-by-name",
    "face_meter_read",
];
pub fn contains(name: &str) -> bool {
    RUST_PRIMITIVES.contains(&name)
}

enum NativeCommand {
    #[cfg(leaf_portals_deploy)]
    UploadSessionStart,
    #[cfg(leaf_portals_deploy)]
    UploadSessionRemove,
    #[cfg(leaf_portals_deploy)]
    UploadSessionComplete,
    #[cfg(leaf_portals_deploy)]
    UploadChunk,
    #[cfg(leaf_beam)]
    RuyiBeam,
    #[cfg(leaf_ruyi)]
    RuyiSeat,
    #[cfg(leaf_ruyi)]
    RuyiList,
    #[cfg(leaf_ruyi)]
    RuyiPut,
    #[cfg(leaf_ruyi)]
    RuyiRemove,
    #[cfg(leaf_notifications)]
    NotificationList,
    #[cfg(leaf_notifications)]
    NotificationListPending,
    #[cfg(leaf_notifications)]
    NotificationAdmit,
    #[cfg(leaf_notifications)]
    NotificationHide,
    #[cfg(leaf_notifications)]
    NotificationUnhide,
    #[cfg(leaf_notifications)]
    NotificationRetire,
    #[cfg(leaf_notifications)]
    NotificationAct,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairRequest,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairAsk,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairLinkFolder,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairStatus,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairList,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairAccept,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairRevoke,
    #[cfg(leaf_storage_backup_pair)]
    BackupPairCopyNow,
    #[cfg(leaf_keyman_key_status)]
    KeymanStatus,
    #[cfg(leaf_storage_backup_ledger)]
    BackupLedger,
    #[cfg(leaf_storage_backup_drive_card)]
    BackupDriveCardRead,
    #[cfg(leaf_storage_disk_health)]
    DiskHealthCached,
    #[cfg(leaf_storage_nas_prefire)]
    NasPrefire,
    #[cfg(leaf_keyman_create_key)]
    KeymanCreate,
    #[cfg(leaf_keyman_update_key)]
    KeymanUpdate,
    #[cfg(leaf_keyman_admin_password)]
    KeymanAdminPassword,
    #[cfg(leaf_keyman_secret)]
    KeymanSecretSet,
    #[cfg(leaf_storage_disk_census)]
    DiskCensusRead,
    NasDrivesRead,
    #[cfg(leaf_network_devices)]
    LanDevicesList,
    #[cfg(leaf_log_reflect)]
    HyalosReflectAdd,
    #[cfg(leaf_log_write)]
    HyalosChannelEventAdd,
    #[cfg(leaf_appliance_stats_admin)]
    StatsAdminRead,
    #[cfg(leaf_network_bandwidth_measure)]
    BandwidthCapture,
    #[cfg(leaf_ruyi)]
    RuyiRoadUpdate,
    #[cfg(leaf_ruyi)]
    RuyiRoadBackupDrive,
    #[cfg(leaf_ruyi)]
    RuyiRoadBackupDriveVerify,
    #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
    RuyiRoadDriveEject,
    #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
    RuyiRoadDriveUnlock,
    #[cfg(leaf_network_tailscale_authkey)]
    TailscaleAuthkey,
    #[cfg(leaf_transmission_vpn_settings)]
    TransmissionVpnSettingsRead,
    #[cfg(leaf_transmission_vpn_settings)]
    TransmissionVpnSettingsSet,
    PackagesSearch,
    PackagesList,
    PackagesDetails,
    #[cfg(leaf_transmission_keys)]
    TransmissionKeysStatus,
    #[cfg(leaf_transmission_keys_replace)]
    TransmissionKeysReplace,
    #[cfg(leaf_transmission_keys_rotate)]
    TransmissionKeysRotate,
    PjDevices,
    PjScan,
    PjProducts,
    PjAdd,
    PjRemove,
    PjImport,
    PjPowerRead,
    PjPowerSet,
    CarapaceRead,
    FireSealReleaseIdentityRead,
    CarapaceTree,
    #[cfg(leaf_hermes)]
    HermesAlive,
    SchemaList,
    SchemaRead,
    #[cfg(leaf_network_cert_trust)]
    HouseCaTrustFetch,
    #[cfg(leaf_network_cert_trust)]
    HouseCaTrustFetchLocal,
    #[cfg(leaf_storage_vault_unlock)]
    VaultUnlockOpen,
    #[cfg(leaf_storage_vault_unlock)]
    VaultAutoUnlock,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaList,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaStatus,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaValidate,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaAdmit,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaObserve,
    #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
    XeniaRemove,
    #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
    CartridgeAdd,
    #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
    CartridgeList,
    #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
    CartridgeRemove,
    #[cfg(leaf_portals)]
    PortalRegistryList,
    #[cfg(leaf_portals)]
    PortalRegistryFactoryNames,
    #[cfg(leaf_portals)]
    PortalRegistrySet,
    #[cfg(leaf_portals)]
    PortalRegistryAdd,
    #[cfg(leaf_portals)]
    PortalRegistryRemove,
    #[cfg(leaf_update_module)]
    ModuleVerify,
    #[cfg(leaf_update_module)]
    ModuleConverge,
    KanbanBeatOff,
    KanbanBeatOn,
    HermesUpdateAwaitStillness,
    ModelLanePulse,
    ApplianceIdentity,
    ApplianceHealth,
    StaffLibraryList,
    StaffLibraryStatus,
    LlamaRuntimeStatus,
    #[cfg(leaf_network_device_wifi_saved)]
    WifiSaved,
    #[cfg(leaf_network_device_wifi_scan)]
    WifiScan,
    #[cfg(leaf_network_device_wifi_status)]
    WifiStatus,
    TransmissionVpnStatus,
    #[cfg(leaf_transmission_status_look)]
    TransmissionVpnLook,
    NetworkNotesRead,
    NetworkNotesWrite,
    KeaDoorways,
    KeaLeases,
    KeaReservations,
    UpdateCheck,
    UpdateNow,
    InteractableList,
    InteractableRun,
    InteractableSilence,
    InteractableUnsilence,
    UpdateHistory,
    UpdateHeadline,
    TabVisibilityLkgRead,
    TabVisibilityLkgSet,
    TabVisibilityLkgClear,
    PowerCalibrationRead,
    PowerCalibrationSet,
    PowerCalibrationReset,
    AttendanceLimitRead,
    ModulesList,
    ConfigSet,
    ConfigPatch,
    ExousiaOpen,
    ExousiaTouch,
    ExousiaInvalidate,
    ExousiaValidate,
    ExousiaChangePin,
    ExousiaResetDefaultPin,
    SetPinRequiredFlag,
    ConfigPath,
    ConfigShow,
    ConfigGet,
    ExousiaPosture,
    #[cfg(leaf_access_gate)]
    GateStatus,
    PinRequiredFlag,
    SetLogLevel,
    #[cfg(leaf_log_clear)]
    LogClear,
    ReadLogLevel,
    ReadLogPage,
    ReadLogTail,
    #[cfg(leaf_face_meter)]
    FaceMeter,
    DoorsList,
    StatsHistory,
    UpdateState,
    StatsLatest,
    SeatTunnels,
    #[cfg(leaf_pid2)]
    RoutineList,
    #[cfg(leaf_pid2)]
    RoutineEnable,
    #[cfg(leaf_pid2)]
    RoutineDisable,
    #[cfg(leaf_pid2)]
    RoutineRelease,
    #[cfg(leaf_pid2)]
    RoutineOwnerAnswer,
    #[cfg(leaf_pid2)]
    UnitStart,
    #[cfg(leaf_pid2)]
    UnitStop,
    #[cfg(leaf_pid2)]
    UnitRestart,
    #[cfg(leaf_pid2)]
    ScheduleList,
    #[cfg(leaf_pid2)]
    ScheduleStatus,
    #[cfg(leaf_pid2)]
    ScheduleRegister,
    #[cfg(leaf_pid2)]
    ScheduleEnable,
    #[cfg(leaf_pid2)]
    ScheduleDisable,
    #[cfg(leaf_pid2)]
    ScheduleUpdate,
    #[cfg(leaf_pid2)]
    ScheduleRun,
    #[cfg(leaf_pid2)]
    NasSyncActuatorStatus,
    #[cfg(leaf_pid2)]
    RoutineStatus,
    #[cfg(leaf_pid2)]
    RoutineHold,
}

const POWER_CALIBRATION_MIN: f64 = 0.1;
const POWER_CALIBRATION_MAX: f64 = 10.0;

mod power_calibration_table {
    include!(concat!(env!("OUT_DIR"), "/power_calibration_table.rs"));
}

pub(crate) fn processor_power_calibration_default() -> (&'static str, f64, bool) {
    use std::sync::OnceLock;

    static TABLE: OnceLock<serde_json::Value> = OnceLock::new();
    static PROCESSOR: OnceLock<String> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        serde_json::from_str(power_calibration_table::POWER_CALIBRATION_TABLE_JSON)
            .expect("build validated the power calibration table")
    });
    let processor = PROCESSOR.get_or_init(|| {
        std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|data| {
                data.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key.trim() == "model name").then(|| value.trim().to_owned())
                })
            })
            .unwrap_or_default()
    });
    match table["processors"][processor.as_str()].as_f64() {
        Some(factor) => (processor, factor, true),
        None => (
            processor,
            table["default"]
                .as_f64()
                .expect("build validated the power calibration default"),
            false,
        ),
    }
}

#[derive(serde::Serialize)]
pub(crate) struct PowerCalibrationSnapshot {
    pub(crate) factor: f64,
    default: f64,
    processor: &'static str,
    known: bool,
    overridden: bool,
    minimum: f64,
    maximum: f64,
}

fn compose_power_calibration(override_factor: Option<f64>) -> PowerCalibrationSnapshot {
    let (processor, default, known) =
        crate::shared::primitives::processor_power_calibration_default();
    let override_factor = override_factor.filter(|factor| {
        factor.is_finite() && (POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(factor)
    });
    PowerCalibrationSnapshot {
        factor: override_factor.unwrap_or(default),
        default,
        processor,
        known,
        overridden: override_factor.is_some(),
        minimum: POWER_CALIBRATION_MIN,
        maximum: POWER_CALIBRATION_MAX,
    }
}

pub(crate) fn declared_gpu_power_source(spec: &serde_json::Value) -> Option<&str> {
    // Explicit machine Revs return before the maker fallback's appliance gate.
    // Keep those Revs' other metrics, but enforce the same policy for power.
    if !power_calibration_table::GPU_POWER_ENABLED {
        return None;
    }
    spec.get("power_source")?.as_str()
}

fn gpu_power_calibration_default(hardware: Option<&serde_json::Value>) -> (&str, f64, bool, bool) {
    use serde_json::Value;
    static TABLE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        serde_json::from_str(power_calibration_table::GPU_POWER_CALIBRATION_TABLE_JSON)
            .expect("build validated the GPU power calibration table")
    });
    let rev = hardware.and_then(|hardware| hardware["rev"].as_str()).unwrap_or_default();
    let active = hardware
        .and_then(|hardware| hardware["gpus"].as_array())
        .is_some_and(|gpus| gpus.iter().any(|gpu| declared_gpu_power_source(gpu).is_some()));
    let factors = &table["gpus"];
    let factor = factors[rev].as_f64().or_else(|| {
        let (_, cards) = rev.split_once('.')?;
        factors[cards].as_f64()
    });
    let default = factor.unwrap_or_else(|| {
        table["default"].as_f64().expect("build validated the GPU power calibration default")
    });
    (rev, default, factor.is_some(), active)
}

#[derive(serde::Serialize)]
pub(crate) struct GpuPowerCalibrationSnapshot<'a> {
    pub(crate) factor: f64,
    default: f64,
    rev: &'a str,
    known: bool,
    overridden: bool,
    minimum: f64,
    maximum: f64,
    active: bool,
}

fn compose_gpu_power_calibration(
    hardware: Option<&serde_json::Value>,
    override_factor: Option<f64>,
) -> GpuPowerCalibrationSnapshot<'_> {
    let (rev, default, known, active) = gpu_power_calibration_default(hardware);
    let override_factor = override_factor.filter(|factor| {
        factor.is_finite() && (POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(factor)
    });
    GpuPowerCalibrationSnapshot {
        factor: override_factor.unwrap_or(default),
        default,
        rev,
        known,
        overridden: override_factor.is_some(),
        minimum: POWER_CALIBRATION_MIN,
        maximum: POWER_CALIBRATION_MAX,
        active,
    }
}

pub(crate) fn gpu_power_calibration_snapshot(
    hardware: Option<&serde_json::Value>,
) -> GpuPowerCalibrationSnapshot<'_> {
    let factor = crate::stats::gpu_power_calibration_override_read().ok().flatten();
    compose_gpu_power_calibration(hardware, factor)
}

pub(crate) fn power_calibration_snapshot() -> (PowerCalibrationSnapshot, bool) {
    match crate::stats::power_calibration_override_read() {
        Ok(factor) => (compose_power_calibration(factor), true),
        Err(_) => (compose_power_calibration(None), false),
    }
}

fn power_calibration_read() -> serde_json::Value {
    use serde_json::json;

    let (snapshot, store_readable) = power_calibration_snapshot();
    let hardware = crate::shared::config::hardware_for_profile();
    let mut answer = json!(snapshot);
    answer["gpu"] = json!(gpu_power_calibration_snapshot(hardware.as_ref()));
    answer["ok"] = json!(store_readable);
    if store_readable {
        answer["firstMissingSignal"] = json!("none");
    } else {
        answer["firstMissingSignal"] = json!("caduceus-stats-store-unavailable");
        answer["outcome"] = json!("failed");
    }
    answer
}

fn power_calibration_store_unavailable() -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "firstMissingSignal": "caduceus-stats-store-unavailable",
        "outcome": "failed"
    })
}

fn power_calibration_write_answer(
    write: Result<(), String>,
    override_factor: Option<f64>,
) -> serde_json::Value {
    use serde_json::json;

    if write.is_err() {
        return power_calibration_store_unavailable();
    }
    let snapshot = compose_power_calibration(override_factor);
    json!({
        "ok": true,
        "factor": snapshot.factor,
        "default": snapshot.default,
        "processor": snapshot.processor,
        "known": snapshot.known,
        "overridden": snapshot.overridden,
        "firstMissingSignal": "none"
    })
}

fn gpu_power_calibration_write_answer(
    write: Result<(), String>,
    override_factor: Option<f64>,
) -> serde_json::Value {
    use serde_json::json;
    if write.is_err() {
        return power_calibration_store_unavailable();
    }
    let hardware = crate::shared::config::hardware_for_profile();
    let snapshot = compose_gpu_power_calibration(hardware.as_ref(), override_factor);
    json!({
        "ok": true,
        "target": "gpu",
        "factor": snapshot.factor,
        "default": snapshot.default,
        "rev": snapshot.rev,
        "known": snapshot.known,
        "overridden": snapshot.overridden,
        "gpu": snapshot,
        "firstMissingSignal": "none"
    })
}

enum PowerCalibrationTarget {
    Cpu,
    Gpu,
}

fn power_calibration_target(envelope: &serde_json::Value) -> Option<PowerCalibrationTarget> {
    use serde_json::Value;
    match envelope.pointer("/payload/target") {
        None | Some(Value::Null) => Some(PowerCalibrationTarget::Cpu),
        Some(Value::String(target)) if target == "cpu" => Some(PowerCalibrationTarget::Cpu),
        Some(Value::String(target)) if target == "gpu" => Some(PowerCalibrationTarget::Gpu),
        _ => None,
    }
}

fn power_calibration_payload_invalid() -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": "power-calibration-payload-invalid", "outcome": "request-invalid"})
}

fn power_calibration_set(envelope: &serde_json::Value) -> serde_json::Value {
    let Some(target) = power_calibration_target(envelope) else {
        return power_calibration_payload_invalid();
    };
    let value = envelope.pointer("/payload/factor");
    let Some(number) = value.and_then(serde_json::Value::as_f64).filter(|n| n.is_finite()) else {
        return power_calibration_payload_invalid();
    };
    if !(POWER_CALIBRATION_MIN..=POWER_CALIBRATION_MAX).contains(&number) {
        return serde_json::json!({"ok": false, "firstMissingSignal": "power-calibration-factor-out-of-range", "outcome": "request-invalid"});
    }
    match target {
        PowerCalibrationTarget::Cpu => power_calibration_write_answer(
            crate::stats::power_calibration_override_set(number),
            Some(number),
        ),
        PowerCalibrationTarget::Gpu => gpu_power_calibration_write_answer(
            crate::stats::gpu_power_calibration_override_set(number),
            Some(number),
        ),
    }
}

fn power_calibration_reset(envelope: &serde_json::Value) -> serde_json::Value {
    match power_calibration_target(envelope) {
        Some(PowerCalibrationTarget::Cpu) => {
            power_calibration_write_answer(crate::stats::power_calibration_override_reset(), None)
        }
        Some(PowerCalibrationTarget::Gpu) => {
            gpu_power_calibration_write_answer(crate::stats::gpu_power_calibration_override_reset(), None)
        }
        None => power_calibration_payload_invalid(),
    }
}

fn tab_visibility_lkg(command: NativeCommand, envelope: &serde_json::Value) -> serde_json::Value {
    use serde_json::{json, Value};
    let tab = envelope.pointer("/payload/tab").and_then(Value::as_str)
        .filter(|tab| !tab.is_empty() && tab.len() <= 64
            && tab.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'));
    let Some(tab) = tab else {
        return native_error("tab-visibility-lkg-tab-invalid", "request-invalid");
    };
    match command {
        NativeCommand::TabVisibilityLkgRead => match crate::stats::tab_visibility_lkg_read(tab) {
            Ok(row) => json!({"ok": true, "tab": tab, "present": row.is_some(), "elements": row.unwrap_or_default(), "firstMissingSignal": "none"}),
            Err(_) => power_calibration_store_unavailable(),
        },
        NativeCommand::TabVisibilityLkgSet => {
            let Some(values) = envelope.pointer("/payload/elements").and_then(Value::as_array).filter(|v| !v.is_empty()) else {
                return native_error("tab-visibility-lkg-elements-invalid", "request-invalid");
            };
            let mut elements = Vec::new();
            for value in values {
                let Some(element) = value.as_str().filter(|s| !s.is_empty() && s.trim() == *s && !s.contains(['.', '/', '\\'])) else {
                    return native_error("tab-visibility-lkg-elements-invalid", "request-invalid");
                };
                if !elements.iter().any(|seen| seen == element) { elements.push(element.to_owned()); }
            }
            let start = std::time::Instant::now();
            let result = crate::stats::tab_visibility_lkg_set(tab, &elements);
            tab_visibility_lkg_deed("set", tab, start, result.is_ok());
            match result {
                Ok(()) => json!({"ok": true, "tab": tab, "elements": elements, "firstMissingSignal": "none"}),
                Err(_) => power_calibration_store_unavailable(),
            }
        }
        NativeCommand::TabVisibilityLkgClear => {
            let start = std::time::Instant::now();
            let result = crate::stats::tab_visibility_lkg_clear(tab);
            if !matches!(result, Ok(false)) { tab_visibility_lkg_deed("clear", tab, start, result.is_ok()); }
            match result {
                Ok(cleared) => json!({"ok": true, "tab": tab, "cleared": cleared, "firstMissingSignal": "none"}),
                Err(_) => power_calibration_store_unavailable(),
            }
        }
        _ => unreachable!(),
    }
}

fn tab_visibility_lkg_deed(verb: &str, tab: &str, started: std::time::Instant, ok: bool) {
    let _ = crate::shared::hyalos::reflect_json_with_stderr_fallback(serde_json::json!({
        "organ": "caduceus", "kind": "tab-visibility-lkg", "ok": ok,
        "level": if ok { "info" } else { "error" }, "message": "tab visibility snapshot deed",
        "attributes_redacted": {"who": "owner", "verb": verb, "target": tab,
            "outcome": if ok { "success" } else { "failed" },
            "signal": if ok { "none" } else { "caduceus-stats-store-unavailable" },
            "duration_ms": started.elapsed().as_millis().min(u64::MAX as u128) as u64}
    }));
}

fn command(name: &str) -> Option<NativeCommand> {
    match name {
        #[cfg(leaf_portals_deploy)]
        "storage/nas-ingress-upload-session/start-a-chunked-upload-session-for-a-named-filename-total-size-and-target-directory" => Some(NativeCommand::UploadSessionStart),
        #[cfg(leaf_portals_deploy)]
        "storage/nas-ingress-upload-session/remove-an-upload-session-and-its-spool-file-by-its-upload-id" => Some(NativeCommand::UploadSessionRemove),
        #[cfg(leaf_portals_deploy)]
        "storage/nas-ingress-upload-session/complete-an-upload-session-by-its-upload-id-and-install-its-spool-file-at-its-target" => Some(NativeCommand::UploadSessionComplete),
        #[cfg(leaf_portals_deploy)]
        "storage/nas-ingress-upload-session/send-one-indexed-chunk-into-an-upload-session-by-its-upload-id-and-by-its-index" => Some(NativeCommand::UploadChunk),
        #[cfg(leaf_beam)]
        "network/ruyi-beam/read-the-beam-identity-of-this-seat-with-its-build-and-stamp-shas" => Some(NativeCommand::RuyiBeam),
        #[cfg(leaf_ruyi)]
        "network/ruyi-staff-roster/read-the-identity-of-this-seat-by-its-own-mac-with-optional-stats" => Some(NativeCommand::RuyiSeat),
        #[cfg(leaf_ruyi)]
        "network/ruyi-staff-roster/list-the-ruyi-staves-of-the-lan-with-their-trust-by-reading-the-store-and-sweeping-the-peers" => Some(NativeCommand::RuyiList),
        #[cfg(leaf_ruyi)]
        "network/ruyi-staff-roster/set-the-stored-row-of-a-ruyi-seat-by-its-mac" => Some(NativeCommand::RuyiPut),
        #[cfg(leaf_ruyi)]
        "network/ruyi-staff-roster/remove-the-stored-row-of-a-ruyi-seat-by-its-mac" => Some(NativeCommand::RuyiRemove),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/list-every-household-notification-in-the-ledger" => Some(NativeCommand::NotificationList),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/list-the-pending-household-notifications-by-reading-the-ledger-or-asking-the-gateway" => Some(NativeCommand::NotificationListPending),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/admit-one-house-link-up-notification-by-its-id" => Some(NativeCommand::NotificationAdmit),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/set-one-household-notification-hidden-on-by-its-id" => Some(NativeCommand::NotificationHide),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/set-one-household-notification-hidden-off-by-its-id" => Some(NativeCommand::NotificationUnhide),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/retire-one-household-notification-from-view-by-its-id" => Some(NativeCommand::NotificationRetire),
        #[cfg(leaf_notifications)]
        "appliance/household-notification-ledger/act-on-one-pending-household-notification-by-its-id-and-verb" => Some(NativeCommand::NotificationAct),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup-box-pairing/add-a-pending-member-for-a-lan-box-that-requests-pairing" => Some(NativeCommand::BackupPairRequest),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup-box-pairing/ask-one-lan-box-by-its-mac-to-hold-a-backup-drive-checking-its-pin" => Some(NativeCommand::BackupPairAsk),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup-box-pairing/link-one-lan-box-for-folder-backup" => Some(NativeCommand::BackupPairLinkFolder),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup-box-pairing/status-one-pair-member-named-by-mac-and-credential-in-the-payload" => Some(NativeCommand::BackupPairStatus),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup/pair/list" => Some(NativeCommand::BackupPairList),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup/pair/accept" => Some(NativeCommand::BackupPairAccept),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup/pair/revoke" => Some(NativeCommand::BackupPairRevoke),
        #[cfg(leaf_storage_backup_pair)]
        "storage/backup/pair/copy-now" => Some(NativeCommand::BackupPairCopyNow),
        #[cfg(leaf_keyman_key_status)]
        "storage/keyman-vault/status-the-keyman-vault-key-state" => Some(NativeCommand::KeymanStatus),
        #[cfg(leaf_storage_backup_ledger)]
        "storage/backup/ledger" => Some(NativeCommand::BackupLedger),
        #[cfg(leaf_storage_backup_drive_card)]
        "storage_backup_drive_card_read" => Some(NativeCommand::BackupDriveCardRead),
        #[cfg(leaf_storage_disk_health)]
        "storage_disk_health_cached" => Some(NativeCommand::DiskHealthCached),
        #[cfg(leaf_storage_nas_prefire)]
        "storage/nas/prefire" => Some(NativeCommand::NasPrefire),
        #[cfg(leaf_keyman_create_key)]
        "storage/keyman-vault/add-a-new-key-to-a-named-target-of-vault-external-or-both-under-a-named-strategy" => Some(NativeCommand::KeymanCreate),
        #[cfg(leaf_keyman_update_key)]
        "storage/keyman-vault/rekey-the-named-device-under-a-named-strategy-with-the-current-password" => Some(NativeCommand::KeymanUpdate),
        #[cfg(leaf_keyman_admin_password)]
        "storage/keyman-vault/set-the-keyman-admin-password-from-an-old-password-to-a-new-password" => Some(NativeCommand::KeymanAdminPassword),
        #[cfg(leaf_keyman_secret)]
        "storage/keyman-vault/set-a-named-value-into-the-keyman-vault-with-an-optional-about-note" => Some(NativeCommand::KeymanSecretSet),
        #[cfg(leaf_storage_disk_census)]
        "storage/disk-census/read-the-filtered-block-device-census-of-this-body-with-its-space-usage" => Some(NativeCommand::DiskCensusRead),
        "storage/nas/drives" => Some(NativeCommand::NasDrivesRead),
        #[cfg(leaf_network_devices)]
        "network/lan-devices/list-the-lan-devices-by-joining-the-arp-neighbour-table-with-dhcp-leases-reservations-and-dns-names" => Some(NativeCommand::LanDevicesList),
        #[cfg(leaf_log_reflect)]
        "appliance/hyalos-appliance-log/add-one-reflection-deed-to-the-appliance-log-by-offering-it" => Some(NativeCommand::HyalosReflectAdd),
        #[cfg(leaf_log_write)]
        "appliance/hyalos-appliance-log/add-one-schema-stamped-channel-event-to-the-appliance-log-by-appending-it" => Some(NativeCommand::HyalosChannelEventAdd),
        #[cfg(leaf_appliance_stats_admin)]
        "appliance/appliance-stats-sampler/read-the-attended-appliance-stats-admin-sample" => Some(NativeCommand::StatsAdminRead),
        #[cfg(leaf_network_bandwidth_measure)]
        "network/seat-bandwidth/capture-a-speedtest-of-download-upload-and-latency-from-this-seat" => Some(NativeCommand::BandwidthCapture),
        #[cfg(leaf_ruyi)]
        "network/ruyi-road-relay/update-one-ruyi-seat-now-by-its-mac-with-its-own-administrative-pin" => Some(NativeCommand::RuyiRoadUpdate),
        #[cfg(leaf_ruyi)]
        "network/ruyi-road-relay/read-the-backup-drive-card-of-one-ruyi-seat-or-of-every-seat-by-its-mac-or-every" => Some(NativeCommand::RuyiRoadBackupDrive),
        #[cfg(leaf_ruyi)]
        "network/ruyi-road-relay/verify-the-backup-drive-legitimacy-of-one-ruyi-seat-or-of-every-seat-by-its-mac-or-every" => Some(NativeCommand::RuyiRoadBackupDriveVerify),
        #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
        "network/ruyi-road-relay/eject-the-backup-drive-of-one-ruyi-seat-by-its-mac" => Some(NativeCommand::RuyiRoadDriveEject),
        #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
        "network/ruyi-road-relay/unlock-the-backup-drive-of-one-ruyi-seat-by-its-mac" => Some(NativeCommand::RuyiRoadDriveUnlock),
        #[cfg(leaf_network_tailscale_authkey)]
        "network/tailscaled/connect-the-tailscaled-link-to-the-tailnet-with-an-auth-key-read-from-stdin" => Some(NativeCommand::TailscaleAuthkey),
        #[cfg(leaf_transmission_vpn_settings)]
        "settings/transmission-vpn-settings/read-the-transmission-vpn-settings-from-the-appliance-config" => Some(NativeCommand::TransmissionVpnSettingsRead),
        #[cfg(leaf_transmission_vpn_settings)]
        "settings/transmission-vpn-settings/set-the-transmission-vpn-settings-in-the-appliance-config-atomically" => Some(NativeCommand::TransmissionVpnSettingsSet),
        "settings/packages/search-available-debian-packages-by-query" => Some(NativeCommand::PackagesSearch),
        "settings/packages/list-installed-debian-packages-by-tier" => Some(NativeCommand::PackagesList),
        "settings/packages/read-one-debian-package-details-by-name" => Some(NativeCommand::PackagesDetails),
        #[cfg(leaf_transmission_keys)]
        "network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values" => Some(NativeCommand::TransmissionKeysStatus),
        #[cfg(leaf_transmission_keys_replace)]
        "network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon" => Some(NativeCommand::TransmissionKeysReplace),
        #[cfg(leaf_transmission_keys_rotate)]
        "network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one" => Some(NativeCommand::TransmissionKeysRotate),
        "network/pjlink-projector-device/list-the-pjlink-projectors-declared-in-the-carapace-profile" => Some(NativeCommand::PjDevices),
        "network/pjlink-projector-device/verify-the-product-identity-of-a-pjlink-projector-over-the-wire-by-its-device-id" => Some(NativeCommand::PjScan),
        "network/pjlink-projector-catalog/list-the-known-projector-products-in-the-catalog-store" => Some(NativeCommand::PjProducts),
        "network/pjlink-projector-catalog/add-a-scanned-projector-product-to-the-catalog-store-by-its-device-id" => Some(NativeCommand::PjAdd),
        "network/pjlink-projector-catalog/remove-a-known-projector-product-entry-from-the-catalog-store-by-its-entry-id" => Some(NativeCommand::PjRemove),
        "network/pjlink-projector-catalog/ingest-the-legacy-known-products-file-into-the-catalog-store-and-unlink-it" => Some(NativeCommand::PjImport),
        "network/pjlink-projector-power/read-the-power-state-of-a-pjlink-projector-by-its-device-id" => Some(NativeCommand::PjPowerRead),
        "network/pjlink-projector-power/set-the-power-state-of-a-pjlink-projector-to-on-or-off-by-its-device-id" => Some(NativeCommand::PjPowerSet),
        "appliance/caduceus-carapace/read-the-active-carapace-profile-with-its-build-identity" => Some(NativeCommand::CarapaceRead),
        "appliance/caduceus-carapace/read-installed-binary-release-identity-against-the-wukong-fire-seal" => Some(NativeCommand::FireSealReleaseIdentityRead),
        "appliance/caduceus-carapace/read-the-build-time-carapace-feature-tree-of-one-named-profile-by-its-name" => Some(NativeCommand::CarapaceTree),
        #[cfg(leaf_hermes)]
        "appliance/hermes-agent-processes/status-the-live-hermes-agent-count-by-proc-scan" => Some(NativeCommand::HermesAlive),
        "appliance/caduceus-schema-registry/list-every-schema-seat-id" => Some(NativeCommand::SchemaList),
        "appliance/caduceus-schema-registry/read-one-schema-seat-by-its-id" => Some(NativeCommand::SchemaRead),
        #[cfg(leaf_network_cert_trust)]
        "network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server" => Some(NativeCommand::HouseCaTrustFetch),
        #[cfg(leaf_network_cert_trust)]
        "network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server-for-the-local-engine" => Some(NativeCommand::HouseCaTrustFetchLocal),
        #[cfg(leaf_storage_vault_unlock)]
        "storage/vault-unlock/open-the-vault-by-its-passphrase-and-mount-it" => Some(NativeCommand::VaultUnlockOpen),
        #[cfg(leaf_storage_vault_unlock)]
        "storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off" => Some(NativeCommand::VaultAutoUnlock),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/list-all-guest-xenoi-with-runtime-status" => Some(NativeCommand::XeniaList),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/status-one-guest-xenos-runtime-census-by-its-id" => Some(NativeCommand::XeniaStatus),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/verify-one-guest-xenos-manifest-admissible-without-writing-by-its-manifest-id" => Some(NativeCommand::XeniaValidate),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/admit-one-guest-xenos-by-its-manifest-id" => Some(NativeCommand::XeniaAdmit),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/set-one-guest-xenos-installed-or-discovered-snapshot-by-its-id" => Some(NativeCommand::XeniaObserve),
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        "appliance/xenia-guest-register/uninstall-one-guest-xenos-and-drop-its-register-and-tab-rows-by-its-id" => Some(NativeCommand::XeniaRemove),
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        "appliance/guest-cartridge-registry/add-one-guest-cartridge-by-its-id" => Some(NativeCommand::CartridgeAdd),
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        "appliance/guest-cartridge-registry/list-all-guest-cartridges-from-the-registry-file" => Some(NativeCommand::CartridgeList),
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        "appliance/guest-cartridge-registry/remove-one-guest-cartridge-by-its-id" => Some(NativeCommand::CartridgeRemove),
        #[cfg(leaf_portals)]
        "appliance/portal-registry/list-every-portal-entry-from-the-household-config" => Some(NativeCommand::PortalRegistryList),
        #[cfg(leaf_portals)]
        "appliance/portal-registry/list-the-factory-portal-names-from-the-birth-config" => Some(NativeCommand::PortalRegistryFactoryNames),
        #[cfg(leaf_portals)]
        "appliance/portal-registry/set-one-portal-entry-by-its-slug-from-an-entry-body" => Some(NativeCommand::PortalRegistrySet),
        #[cfg(leaf_portals)]
        "appliance/portal-registry/add-one-new-portal-entry-from-an-entry-body-refusing-an-existing-one" => Some(NativeCommand::PortalRegistryAdd),
        #[cfg(leaf_portals)]
        "appliance/portal-registry/remove-one-portal-entry-by-its-slug" => Some(NativeCommand::PortalRegistryRemove),
        #[cfg(leaf_update_module)]
        "appliance/harmonia-update-engine/verify-one-named-harmonia-module-on-this-appliance-without-applying" => Some(NativeCommand::ModuleVerify),
        #[cfg(leaf_update_module)]
        "appliance/harmonia-update-engine/converge-one-named-harmonia-module-on-this-appliance-now" => Some(NativeCommand::ModuleConverge),
        "hermes/kanban-manager/disable-the-kanban-beat-routine-unless-the-asked-position-is-ours" => Some(NativeCommand::KanbanBeatOff),
        "hermes/kanban-manager/enable-the-kanban-beat-routine-when-the-asked-position-is-ours" => Some(NativeCommand::KanbanBeatOn),
        "hermes/update/await-stillness" => Some(NativeCommand::HermesUpdateAwaitStillness),
        "appliance/appliance-stats-sampler/ask-the-stats-sampler-to-verify-model-lanes-on-its-next-tick" => Some(NativeCommand::ModelLanePulse),
        "appliance/appliance-identity/read-the-appliance-identity-from-its-profile-file" => Some(NativeCommand::ApplianceIdentity),
        "appliance/appliance-health-report/read-the-appliance-health-report-of-profile-presence" => Some(NativeCommand::ApplianceHealth),
        "appliance/agathodaimon-staff-library/list-every-staff-library-band-for-the-active-profile" => Some(NativeCommand::StaffLibraryList),
        "appliance/agathodaimon-staff-library/read-the-staff-library-status-and-one-band-by-its-band-path" => Some(NativeCommand::StaffLibraryStatus),
        "appliance/local-ai-runtime/status-the-llama-binaries-route-and-receipt" => Some(NativeCommand::LlamaRuntimeStatus),
        #[cfg(leaf_network_device_wifi_saved)]
        "network/networkmanager-wifi/list-the-saved-wifi-connections-by-name-uuid-and-type" => Some(NativeCommand::WifiSaved),
        #[cfg(leaf_network_device_wifi_scan)]
        "network/networkmanager-wifi/list-the-visible-wifi-networks-from-a-radio-scan" => Some(NativeCommand::WifiScan),
        #[cfg(leaf_network_device_wifi_status)]
        "network/networkmanager-wifi/status-the-wifi-link-of-this-seat" => Some(NativeCommand::WifiStatus),
        "network/transmission-vpn-tunnel/status-the-openvpn-and-transmission-processes-and-the-vpn-unit-enabled-flag" => Some(NativeCommand::TransmissionVpnStatus),
        #[cfg(leaf_transmission_status_look)]
        "network/transmission-vpn-tunnel/verify-the-transmission-vpn-tunnel-now-through-its-status-look" => Some(NativeCommand::TransmissionVpnLook),
        "network/lan-device-notes/read-the-free-text-notes-of-network-devices-from-the-state-file" => Some(NativeCommand::NetworkNotesRead),
        "network/lan-device-notes/set-the-free-text-note-of-a-network-device-by-its-mac" => Some(NativeCommand::NetworkNotesWrite),
        "network/kea-dhcp/list-the-dhcp-doorways-from-the-kea-configuration" => Some(NativeCommand::KeaDoorways),
        "network/kea-dhcp/list-the-dhcp-leases-from-the-kea-lease-file" => Some(NativeCommand::KeaLeases),
        "network/kea-dhcp/list-the-dhcp-reservations-from-the-kea-configuration" => Some(NativeCommand::KeaReservations),
        "appliance/harmonia-update-engine/verify-whether-a-harmonia-update-is-available-and-record-the-check" => Some(NativeCommand::UpdateCheck),
        "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now" => Some(NativeCommand::UpdateNow),
        "appliance/harmonia-pending-interactables/list-every-pending-harmonia-interactable" => Some(NativeCommand::InteractableList),
        "appliance/harmonia-pending-interactables/run-one-pending-harmonia-interactable-by-its-id" => Some(NativeCommand::InteractableRun),
        "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-on-by-its-id" => Some(NativeCommand::InteractableSilence),
        "appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-off-by-its-id" => Some(NativeCommand::InteractableUnsilence),
        "appliance/harmonia-update-engine/list-every-harmonia-update-history-entry" => Some(NativeCommand::UpdateHistory),
        "appliance/harmonia-update-engine/read-the-update-headline-from-the-pending-interactable-files-and-the-last-run" => Some(NativeCommand::UpdateHeadline),
        "appliance/tab-visibility-lkg/read-the-last-known-good-visible-elements-of-one-tab" => Some(NativeCommand::TabVisibilityLkgRead),
        "appliance/tab-visibility-lkg/set-the-last-known-good-visible-elements-of-one-tab" => Some(NativeCommand::TabVisibilityLkgSet),
        "appliance/tab-visibility-lkg/clear-the-last-known-good-visible-elements-of-one-tab" => Some(NativeCommand::TabVisibilityLkgClear),
        "appliance/power-calibration/read-the-power-calibration-factor-and-its-allowed-range" => Some(NativeCommand::PowerCalibrationRead),
        "appliance/power-calibration/set-the-power-calibration-factor-by-its-value" => Some(NativeCommand::PowerCalibrationSet),
        "appliance/power-calibration/reset-the-power-calibration-factor-to-the-processor-default" => Some(NativeCommand::PowerCalibrationReset),
        "appliance/exousia-attendance/read-the-attendance-inactivity-limit-in-seconds" => Some(NativeCommand::AttendanceLimitRead),
        "appliance/harmonia-module-profile/list-all-modules-with-enabled-state-and-metadata" => Some(NativeCommand::ModulesList),
        "appliance/household-config/set-one-household-config-value-by-its-path" => Some(NativeCommand::ConfigSet),
        "appliance/household-config/set-many-household-config-values-by-merging-a-patch" => Some(NativeCommand::ConfigPatch),
        "appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id" => Some(NativeCommand::ExousiaOpen),
        "appliance/exousia-attendance/hold-the-current-exousia-attendance-open-by-touching-it" => Some(NativeCommand::ExousiaTouch),
        "appliance/exousia-attendance/reset-the-exousia-attendance-posture-by-ending-the-current-attendance" => Some(NativeCommand::ExousiaInvalidate),
        "appliance/exousia-attendance/validate-the-current-exousia-attendance-without-touching-it" => Some(NativeCommand::ExousiaValidate),
        "appliance/exousia-attendance/change-the-household-pin-under-the-current-exousia-attendance" => Some(NativeCommand::ExousiaChangePin),
        "appliance/exousia-attendance/reset-the-household-pin-to-the-factory-default" => Some(NativeCommand::ExousiaResetDefaultPin),
        "appliance/exousia-attendance/set-the-pin-required-flag-by-its-pin-required" => Some(NativeCommand::SetPinRequiredFlag),
        "appliance/household-config/read-the-household-config-device-path-and-profile" => Some(NativeCommand::ConfigPath),
        "appliance/household-config/read-the-whole-public-household-config" => Some(NativeCommand::ConfigShow),
        "appliance/household-config/read-one-public-household-config-value-by-its-path" => Some(NativeCommand::ConfigGet),
        "appliance/exousia-attendance/read-exousia-posture-bound-or-unbound" => Some(NativeCommand::ExousiaPosture),
        #[cfg(leaf_access_gate)]
        "appliance/exousia-attendance/status-vault-unlock-and-pin-required-in-one-read" => Some(NativeCommand::GateStatus),
        "appliance/exousia-attendance/read-the-pin-required-flag" => Some(NativeCommand::PinRequiredFlag),
        "appliance/hyalos-appliance-log/set-the-appliance-log-level" => Some(NativeCommand::SetLogLevel),
        #[cfg(leaf_log_clear)]
        "log/clear" => Some(NativeCommand::LogClear),
        "appliance/hyalos-appliance-log/read-the-appliance-log-level" => Some(NativeCommand::ReadLogLevel),
        "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit" => Some(NativeCommand::ReadLogPage),
        "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok" => Some(NativeCommand::ReadLogTail),
        #[cfg(leaf_face_meter)]
        "face_meter_read" => Some(NativeCommand::FaceMeter),
        "appliance/caduceus-doors/read-the-door-route-list-of-the-active-profile" => Some(NativeCommand::DoorsList),
        "appliance/appliance-stats-sampler/list-the-appliance-stats-history-samples-by-tier-and-time-window" => Some(NativeCommand::StatsHistory),
        "appliance/harmonia-update-engine/read-the-harmonia-update-profile-state-and-route-presence" => Some(NativeCommand::UpdateState),
        "appliance/appliance-stats-sampler/read-the-latest-appliance-stats-sample-with-model-lanes-and-last-update-check" => Some(NativeCommand::StatsLatest),
        "network/seat-tunnels/status-whether-the-openvpn-port-forwarding-and-tailscale-tunnels-are-up-on-this-seat" => Some(NativeCommand::SeatTunnels),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs" => Some(NativeCommand::RoutineList),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope" => Some(NativeCommand::RoutineEnable),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/disable-one-routine-by-its-routine-id" => Some(NativeCommand::RoutineDisable),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/release-one-held-routine-by-its-routine-id" => Some(NativeCommand::RoutineRelease),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name" => Some(NativeCommand::RoutineOwnerAnswer),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-unit-programs/start-one-unit-by-queuing-its-run-intent-by-its-unit-name" => Some(NativeCommand::UnitStart),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-unit-programs/stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name" => Some(NativeCommand::UnitStop),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-unit-programs/restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name" => Some(NativeCommand::UnitRestart),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/list-all-schedules" => Some(NativeCommand::ScheduleList),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/status-one-schedule-and-its-last-fire-by-its-schedule-id" => Some(NativeCommand::ScheduleStatus),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope" => Some(NativeCommand::ScheduleRegister),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/enable-one-schedule-by-its-schedule-id" => Some(NativeCommand::ScheduleEnable),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/disable-one-schedule-by-its-schedule-id" => Some(NativeCommand::ScheduleDisable),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id" => Some(NativeCommand::ScheduleUpdate),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-schedules/run-one-schedule-by-queuing-one-fire-by-its-schedule-id" => Some(NativeCommand::ScheduleRun),
        #[cfg(leaf_pid2)]
        "appliance/nas-sync-actuator/status-the-nas-sync-job-by-its-job-handle-through-its-actuator" => Some(NativeCommand::NasSyncActuatorStatus),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id" => Some(NativeCommand::RoutineStatus),
        #[cfg(leaf_pid2)]
        "appliance/caduceus-pid2-routines/hold-one-routine-by-its-routine-id" => Some(NativeCommand::RoutineHold),
        _ => None,
    }
}

pub(crate) fn has_command(name: &str) -> bool {
    command(name).is_some()
}

fn native_error(signal: &str, outcome: &str) -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome})
}

fn package_index_receipt(
    mut value: serde_json::Value,
    name: &str,
) -> Result<serde_json::Value, String> {
    let object = value.as_object_mut().ok_or_else(|| "caduceus-native-response-invalid".to_owned())?;
    if object.get("ok").and_then(serde_json::Value::as_bool).is_none()
        || object.get("firstMissingSignal").and_then(serde_json::Value::as_str).is_none()
    {
        return Err("caduceus-native-response-invalid".to_owned());
    }
    let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
    crate::shared::load_trace::stamp_receipt_fields(object, false, (noun, verb));
    Ok(value)
}

#[cfg(any(leaf_keyman_key_status, leaf_network_devices, leaf_transmission_status_look))]
fn stamp_own_stop(mut value: serde_json::Value, noun: &str, verb: &str) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        object.insert("stop".into(), serde_json::json!({"noun": noun, "verb": verb}));
    }
    value
}

#[cfg(any(leaf_portals, leaf_log_clear, leaf_keyman_secret, leaf_network_cert_trust, leaf_transmission_status_look, leaf_portals_deploy, leaf_notifications, leaf_storage_backup_pair, leaf_beam, leaf_ruyi, leaf_docs, leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove, leaf_network_tailscale_authkey, leaf_transmission_keys, leaf_transmission_keys_replace, leaf_transmission_keys_rotate))]
async fn response_to_primitive_value(response: axum::response::Response) -> Result<serde_json::Value, String> {
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await
        .map_err(|_| "caduceus-native-response-body-unreadable".to_owned())?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "caduceus-native-response-invalid".to_owned())?;
    let outcome = match status {
        200..=299 if value.get("outcome").is_some() => return Ok(value),
        200..=299 => "ok", 400 => "request-invalid", 401 => "unauthorized",
        403 => "forbidden", 404 => "not-found", 409 => "conflict",
        502 => "bad-gateway", _ => "failed",
    };
    let object = value.as_object_mut().ok_or("caduceus-native-response-invalid")?;
    object.insert("outcome".into(), serde_json::json!(outcome));
    Ok(value)
}

#[cfg(any(leaf_beam, leaf_ruyi))]
fn ruyi_error_response(
    (status, axum::Json(error)): (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>),
    name: &str,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
    (status, axum::Json(serde_json::json!({
        "ok": error.ok,
        "command": error.command,
        "firstMissingSignal": error.first_missing_signal,
        "stop": {"noun": noun, "verb": verb}
    }))).into_response()
}

fn native_api_error((status, axum::Json(error)): (axum::http::StatusCode, axum::Json<crate::gate::ApiErrorBody>)) -> serde_json::Value {
    let outcome = match status.as_u16() { 400 => "request-invalid", 403 => "forbidden", _ => "failed" };
    serde_json::json!({"ok": error.ok, "command": error.command, "firstMissingSignal": error.first_missing_signal, "outcome": outcome})
}

#[cfg(any(leaf_keyman_key_status, leaf_keyman_create_key, leaf_keyman_update_key, leaf_keyman_admin_password))]
async fn execute_keyman(
    namespace: &str,
    command: &'static str,
    verb: &'static str,
    payload: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let deadline = crate::routes::selected_declaration(namespace)
        .and_then(|source| serde_json::from_str::<serde_json::Value>(source).ok())
        .and_then(|leaf| leaf.get("deadline_seconds").and_then(serde_json::Value::as_u64))
        .filter(|seconds| *seconds > 0)
        .map(std::time::Duration::from_secs)
        .ok_or_else(|| "caduceus-generic-deadline-invalid".to_owned())?;
    match crate::gate::blocking_task(command, move || crate::gate::keyman::execute(verb, &payload, deadline)).await {
        Ok(Ok(mut receipt)) => {
            if receipt.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
                || receipt.get("converged").and_then(serde_json::Value::as_bool) == Some(false) {
                receipt["outcome"] = serde_json::json!("failed");
            }
            Ok(receipt)
        }
        Ok(Err(signal)) => Ok(native_error(&signal, "failed")),
        Err(error) => Ok(native_api_error(error)),
    }
}

fn native_read_failure(error: &str) -> serde_json::Value {
    serde_json::json!({"ok": false, "firstMissingSignal": crate::gate::missing_signal(error), "outcome": "failed"})
}

fn kea_read_answer(mut value: serde_json::Value) -> Result<serde_json::Value, String> {
    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        value["outcome"] = serde_json::json!(if crate::routes::network_read::is_not_the_gateway_refusal(&value) {
            "not-the-gateway"
        } else {
            "failed"
        });
    }
    crate::shared::load_trace::enrich_json(&mut value);
    Ok(value)
}

#[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
fn xenia_answer((status, axum::Json(mut value)): (axum::http::StatusCode, axum::Json<serde_json::Value>)) -> Result<serde_json::Value, String> {
    if status != axum::http::StatusCode::OK {
        value["outcome"] = serde_json::json!(match status.as_u16() {
            403 => "forbidden",
            422 => "unprocessable",
            _ => "failed",
        });
    }
    Ok(value)
}

#[cfg(leaf_network_cert_trust)]
async fn execute_house_ca_trust_fetch(envelope: &serde_json::Value) -> Result<serde_json::Value, String> {
    use axum::response::IntoResponse;
    let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
    let Some(server) = payload.get("server").and_then(serde_json::Value::as_str) else {
        return Ok(native_error("caduceus-cert-trust-fetch-server-invalid", "request-invalid"));
    };
    let platform = payload.get("platform").and_then(serde_json::Value::as_str).unwrap_or("linux");
    let renew = payload.get("renew").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let response = match crate::routes::leaf_network_cert_trust::trust_fetch_values(server.to_owned(), platform.to_owned(), renew).await {
        Ok(value) => value.into_response(),
        Err(error) => error.into_response(),
    };
    response_to_primitive_value(response).await
}

pub async fn execute(name: &str, envelope: &serde_json::Value) -> Result<serde_json::Value, String> {
    match command(name) {
        #[cfg(leaf_portals_deploy)]
        Some(NativeCommand::UploadChunk) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let Some(upload_id) = payload.get("upload_id").and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-one-name-required-field-missing", "request-invalid"));
            };
            let Some(index) = payload.get("index").and_then(serde_json::Value::as_u64) else {
                return Ok(native_error("caduceus-file-ingress-chunk-offset-invalid", "request-invalid"));
            };
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let body = caller.raw_body.as_ref().and_then(|body| body.lock().ok()?.take());
            let Some(body) = body else {
                return Ok(native_error("caduceus-file-ingress-chunk-read-failed", "request-invalid"));
            };
            let response = crate::routes::leaf_portals_deploy::file_ingress_chunk_named(caller.headers, upload_id.to_owned(), index, body).await;
            let status = response.status();
            let mut value = response_to_primitive_value(response).await?;
            let ok = status.is_success();
            let object = value.as_object_mut().ok_or("caduceus-native-response-invalid")?;
            object.remove("stop");
            object.insert("ok".into(), serde_json::json!(ok));
            for (key, default) in [("schema", serde_json::json!("caduceus.staff.receipt.v1")),
                ("observed", serde_json::Value::Null), ("could_change_to", serde_json::Value::Null),
                ("attempt", serde_json::Value::Null)] {
                object.entry(key).or_insert(default);
            }
            object.entry("final_receipt").or_insert_with(|| serde_json::json!({"ok": ok}));
            if let Some(outcome) = match status.as_u16() {
                413 => Some("too-large"), 415 => Some("unsupported-media"), 500 => Some("internal"), _ => None,
            } { object.insert("outcome".into(), serde_json::json!(outcome)); }
            Ok(value)
        }
        #[cfg(leaf_portals_deploy)]
        Some(action @ (NativeCommand::UploadSessionStart | NativeCommand::UploadSessionRemove | NativeCommand::UploadSessionComplete)) => {
            use axum::response::IntoResponse;
            let mut payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let headers = crate::gate::door::current_caller().unwrap_or_default().headers;
            let response = match action {
                NativeCommand::UploadSessionStart => {
                    if let (Some(object), Some(flags)) = (payload.as_object_mut(), envelope.get("flags")) {
                        object.insert("flags".into(), flags.clone());
                    }
                    crate::routes::leaf_portals_deploy::start_session(headers, payload).await
                }
                NativeCommand::UploadSessionRemove | NativeCommand::UploadSessionComplete => {
                    match payload.get("upload_id").and_then(serde_json::Value::as_str).map(str::to_owned) {
                        Some(id) => match action {
                            NativeCommand::UploadSessionRemove => crate::routes::leaf_portals_deploy::remove_session(headers, id).await,
                            _ => crate::routes::leaf_portals_deploy::complete_session(headers, id).await,
                        },
                        None => (axum::http::StatusCode::BAD_REQUEST, axum::Json(native_error("caduceus-file-ingress-request-invalid", "request-invalid"))).into_response(),
                    }
                }
                _ => unreachable!(),
            };
            let success = response.status().is_success();
            let internal = response.status() == axum::http::StatusCode::INTERNAL_SERVER_ERROR;
            let mut value = response_to_primitive_value(response).await?;
            if internal { value["outcome"] = serde_json::json!("internal"); }
            let object = value.as_object_mut().ok_or("caduceus-native-response-invalid")?;
            let (noun, verb) = name.rsplit_once('/').unwrap_or((name, ""));
            object.insert("schema".into(), serde_json::json!("caduceus.staff.receipt.v1"));
            object.insert("stop".into(), serde_json::json!({"noun": noun, "verb": verb}));
            object.entry("ok").or_insert(serde_json::json!(success));
            for field in ["observed", "could_change_to", "attempt", "final_receipt"] {
                object.entry(field).or_insert(serde_json::Value::Null);
            }
            Ok(value)
        }
        Some(NativeCommand::CarapaceTree) => {
            let Some(profile) = envelope.get("payload").and_then(|v| v.get("profile")).and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-one-name-required-field-missing", "request-invalid"));
            };
            match crate::routes::profile_routes::tree_for(profile) {
                Some(tree) => Ok(serde_json::json!({"ok":true,"profile":profile,"tree":tree,"outcome":"ok"})),
                None => Ok(serde_json::json!({"ok":false,"profile":profile,"firstMissingSignal":"caduceus-profile-unknown","outcome":"not-found"})),
            }
        }
        #[cfg(leaf_beam)]
        Some(NativeCommand::RuyiBeam) => {
            use axum::response::IntoResponse;
            let response = match crate::routes::leaf_beam::beam_body().await {
                Ok(body) => axum::Json(body).into_response(),
                Err(error) => ruyi_error_response(error, name),
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_ruyi)]
        Some(cmd @ (NativeCommand::RuyiSeat | NativeCommand::RuyiList | NativeCommand::RuyiPut | NativeCommand::RuyiRemove)) => {
            use axum::response::IntoResponse;
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let invalid = || native_error("caduceus-ruyi-row-invalid", "request-invalid");
            let response = match cmd {
                NativeCommand::RuyiSeat | NativeCommand::RuyiList => {
                    let seat = matches!(cmd, NativeCommand::RuyiSeat);
                    if seat && payload.get("seat").and_then(serde_json::Value::as_str) != Some("1") { return Ok(invalid()); }
                    let stats = payload.get("stats").and_then(serde_json::Value::as_str) == Some("1");
                    match crate::routes::leaf_ruyi::list_roster(seat, stats, false).await { Ok(value) => value, Err(error) => ruyi_error_response(error, name) }
                }
                NativeCommand::RuyiPut => {
                    if payload.get("schema").and_then(serde_json::Value::as_str) != Some("caduceus.ruyi.v1") { return Ok(invalid()); }
                    let Some(mac) = payload.get("mac").and_then(serde_json::Value::as_str).map(str::to_owned) else { return Ok(invalid()); };
                    match crate::routes::leaf_ruyi::put_row(mac, payload).await { Ok(value) => value.into_response(), Err(error) => ruyi_error_response(error, name) }
                }
                _ => {
                    let Some(mac) = payload.get("mac").and_then(serde_json::Value::as_str).map(str::to_owned) else { return Ok(invalid()); };
                    match crate::routes::leaf_ruyi::remove_row(mac).await { Ok(value) => value.into_response(), Err(error) => ruyi_error_response(error, name) }
                }
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_notifications)]
        Some(NativeCommand::NotificationList) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            if payload.get("all").and_then(serde_json::Value::as_str) != Some("1") {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            }
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            response_to_primitive_value(crate::routes::leaf_notifications::list_all_named(caller.headers).await).await
        }
        #[cfg(leaf_notifications)]
        Some(NativeCommand::NotificationListPending) => {
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            response_to_primitive_value(crate::routes::leaf_notifications::list_pending_named(caller.headers).await).await
        }
        #[cfg(leaf_notifications)]
        Some(cmd @ (NativeCommand::NotificationAdmit | NativeCommand::NotificationHide | NativeCommand::NotificationUnhide | NativeCommand::NotificationRetire)) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let Some(id) = payload.get("id").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let response = match cmd {
                NativeCommand::NotificationAdmit => {
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    crate::routes::leaf_notifications::accept_named(id, caller.headers, payload).await
                }
                NativeCommand::NotificationHide => crate::routes::leaf_notifications::set_hidden_named(id, true).await,
                NativeCommand::NotificationRetire => {
                    let caller = crate::gate::door::current_caller().unwrap_or_default();
                    crate::routes::leaf_notifications::dismiss_named(id, caller.headers).await
                }
                _ => crate::routes::leaf_notifications::set_hidden_named(id, false).await,
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_notifications)]
        Some(NativeCommand::NotificationAct) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let Some(id) = payload.get("id").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let Some(verb) = payload.get("verb").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned) else {
                return Ok(serde_json::json!({"schema":"caduceus.notifications.v1","ok":false,"firstMissingSignal":"notification-row-invalid","outcome":"request-invalid"}));
            };
            let fields = payload.get("fields").filter(|v| v.is_object()).cloned().unwrap_or_else(|| serde_json::json!({}));
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            response_to_primitive_value(crate::routes::leaf_notifications::act_named(id, verb, caller.headers, fields).await).await
        }
        #[cfg(leaf_storage_backup_pair)]
        Some(cmd @ (NativeCommand::BackupPairRequest | NativeCommand::BackupPairStatus)) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let (verb, peer) = match cmd {
                NativeCommand::BackupPairRequest => ("request", crate::gate::door::current_caller().unwrap_or_default().peer.map(axum::extract::ConnectInfo)),
                _ => ("status", None),
            };
            response_to_primitive_value(crate::routes::leaf_storage_backup_pair::handle_named(verb, peer, payload).await).await
        }
        #[cfg(leaf_storage_backup_pair)]
        Some(cmd @ (NativeCommand::BackupPairAsk | NativeCommand::BackupPairLinkFolder | NativeCommand::BackupPairList | NativeCommand::BackupPairAccept | NativeCommand::BackupPairRevoke | NativeCommand::BackupPairCopyNow)) => {
            let mut body = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            if let (Some(object), Some(flags)) = (body.as_object_mut(), envelope.get("flags")) {
                object.insert("flags".into(), flags.clone());
            }
            let verb = match cmd {
                NativeCommand::BackupPairAsk => "ask",
                NativeCommand::BackupPairLinkFolder => "link-folder-box",
                NativeCommand::BackupPairList => "list",
                NativeCommand::BackupPairAccept => "accept",
                NativeCommand::BackupPairRevoke => "revoke",
                _ => "copy-now",
            };
            let peer = if verb == "link-folder-box" {
                crate::gate::door::current_caller().unwrap_or_default().peer.map(axum::extract::ConnectInfo)
            } else { None };
            let mut value = response_to_primitive_value(crate::routes::leaf_storage_backup_pair::handle_named(verb, peer, body).await).await?;
            // Success uses the route's `ok` status alias; only refusals need the adapter's outcome.
            if verb == "link-folder-box" && value["ok"] == true {
                if let Some(object) = value.as_object_mut() { object.remove("outcome"); }
            }
            Ok(value)
        }
        #[cfg(leaf_keyman_key_status)]
        Some(NativeCommand::KeymanStatus) => execute_keyman(name, "keyman key-status", "key-status", envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null)).await.map(|value| stamp_own_stop(value, "storage/keyman-vault", "status-the-keyman-vault-key-state")),
        #[cfg(leaf_storage_backup_ledger)]
        Some(NativeCommand::BackupLedger) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let result = crate::gate::blocking_task("storage backup ledger", move || crate::routes::storage_support::ledger_native(payload)).await;
            let (status, mut value) = match result {
                Ok(result) => result,
                Err((status, axum::Json(error))) => {
                    let signal = error.first_missing_signal;
                    (status, serde_json::json!({
                        "schema": "caduceus.staff.receipt.v1",
                        "stop": {"noun": "storage/backup", "verb": "ledger"},
                        "ok": false, "rows": [], "next": null, "firstMissingSignal": signal,
                        "observed": null, "could_change_to": null, "attempt": {"attempted": true},
                        "final_receipt": {"ok": false, "firstMissingSignal": signal}
                    }))
                },
            };
            value["outcome"] = serde_json::json!(match status.as_u16() { 200 => "ok", 400 => "request-invalid", 403 => "forbidden", _ => "failed" });
            Ok(value)
        }
        #[cfg(leaf_storage_backup_drive_card)]
        Some(NativeCommand::BackupDriveCardRead) => crate::gate::blocking_task(
            "storage backup drive card",
            crate::routes::leaf_storage_backup_drive_card::read_card,
        ).await.map_err(|_| "caduceus-native-task-failed".to_owned()),
        #[cfg(leaf_storage_disk_health)]
        Some(NativeCommand::DiskHealthCached) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            crate::gate::blocking_task("storage disk health", move || -> Result<serde_json::Value, String> {
                let crossed = crate::gate::snake::crossing_path_with_timeout("storage/disk/health", &payload, std::time::Duration::from_secs(60))?;
                let mut receipt = crossed.get("receiptPayload").cloned().filter(serde_json::Value::is_object)
                    .ok_or_else(|| "caduceus-staff-invalid-receipt".to_string())?;
                if !crate::routes::leaf_schema::bound(&receipt, "storage/disk/health") {
                    return Err("caduceus-staff-invalid-receipt".into());
                }
                if crossed["ok"].as_bool() != Some(true) {
                    if receipt["ok"].as_bool() == Some(false) {
                        return Ok(receipt);
                    }
                    return Err("caduceus-agathodaimon-refused".to_string());
                }
                if receipt["ok"].as_bool() == Some(true) {
                    receipt["checkedAt"] = serde_json::json!(crate::stats::disk_health::record(&receipt));
                }
                Ok(receipt)
            }).await.map_err(|_| "caduceus-native-task-failed".to_owned())?
        }
        #[cfg(leaf_storage_nas_prefire)]
        Some(NativeCommand::NasPrefire) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let device = payload.get("device").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
            let role = payload.get("role").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
            let mut value = crate::gate::blocking_task("storage nas prefire", move || crate::routes::storage_support::judge(&device, &role)).await
                .unwrap_or_else(|_| crate::routes::storage_support::answer("nas-prefire-unavailable"));
            value["outcome"] = serde_json::json!("ok");
            Ok(value)
        }
        #[cfg(leaf_keyman_create_key)]
        Some(NativeCommand::KeymanCreate) => execute_keyman(name, "keyman create-key", "create-key", envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null)).await,
        #[cfg(leaf_keyman_update_key)]
        Some(NativeCommand::KeymanUpdate) => execute_keyman(name, "keyman update-key", "update-key", envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null)).await,
        #[cfg(leaf_keyman_admin_password)]
        Some(NativeCommand::KeymanAdminPassword) => execute_keyman(name, "keyman admin-password", "admin-password", envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null)).await,
        #[cfg(leaf_keyman_secret)]
        Some(NativeCommand::KeymanSecretSet) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let mut answer = response_to_primitive_value(crate::routes::leaf_keyman_secret::put_value(payload).await).await?;
            if let Some(object) = answer.as_object_mut() {
                object.remove("stop");
            }
            Ok(answer)
        },
        #[cfg(leaf_storage_disk_census)]
        Some(NativeCommand::DiskCensusRead) => {
            match crate::gate::blocking_task("disk census", crate::routes::leaf_storage_disk_census::census_json).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => Ok(native_error(crate::gate::missing_signal(&error), "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        Some(NativeCommand::NasDrivesRead) => {
            match crate::gate::blocking_task("nas drives", crate::stats::nas_drives::current_or_collect).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => Ok(native_error(&error, "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_network_devices)]
        Some(NativeCommand::LanDevicesList) => Ok(stamp_own_stop(crate::routes::leaf_network_devices::answer_json().await, "network/lan-devices", "list-the-lan-devices-by-joining-the-arp-neighbour-table-with-dhcp-leases-reservations-and-dns-names")),
        #[cfg(leaf_log_reflect)]
        Some(NativeCommand::HyalosReflectAdd) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task("hyalos reflect", move || crate::routes::hyalos::reflect_json(payload)).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(signal)) => {
                    let outcome = if matches!(signal.as_str(), "hyalos-reflection-invalid" | "hyalos-level-invalid" | "hyalos-reflection-required-field-missing") { "request-invalid" } else { "forbidden" };
                    Ok(native_error(&signal, outcome))
                }
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_log_write)]
        Some(NativeCommand::HyalosChannelEventAdd) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::gate::blocking_task("hyalos append", move || crate::routes::hyalos::append_json(payload)).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(signal)) => Ok(native_error(&signal, "forbidden")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_appliance_stats_admin)]
        Some(NativeCommand::StatsAdminRead) => {
            match crate::gate::blocking_task("appliance stats admin", crate::stats::current_admin).await {
                Ok(Ok(body)) => match serde_json::from_str(&body) {
                    Ok(value) => Ok(value),
                    Err(_) => Ok(native_error("caduceus-operation-failed", "failed")),
                },
                Ok(Err(error)) => Ok(native_error(crate::gate::missing_signal(&error), "failed")),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(leaf_network_bandwidth_measure)]
        Some(NativeCommand::BandwidthCapture) => match crate::gate::gated_json("network speedtest", crate::routes::leaf_network_bandwidth_measure::run_json).await {
            Ok(axum::Json(value)) => Ok(value),
            Err(error) => Ok(native_api_error(error)),
        },
        #[cfg(leaf_ruyi)]
        Some(NativeCommand::RuyiRoadUpdate) => {
            use axum::response::IntoResponse;
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let pin = envelope.pointer("/flags/exousia/pin").and_then(serde_json::Value::as_str);
            let mut request = serde_json::json!({"schema": crate::routes::leaf_schema::row_schema(), "target": target, "thing": "update-now", "flags": {"exousia": {}}});
            if let Some(pin) = pin { request["flags"]["exousia"]["pin"] = serde_json::json!(pin); }
            let identity = crate::routes::leaf_ruyi::current_identity();
            let is_self = target.zip(identity.mac.as_deref())
                .is_some_and(|(target, mac)| target.eq_ignore_ascii_case(mac));
            let caller = crate::gate::door::current_caller().unwrap_or_default();
            let document = caller.headers.get("x-caduceus-document").and_then(|v| v.to_str().ok()).unwrap_or("");
            let token = caller.headers.get("x-caduceus-attendance").and_then(|v| v.to_str().ok());
            let attended = is_self && crate::gate::document_attendance_admits(document, token).is_ok();
            let result = if attended {
                crate::routes::leaf_ruyi::road::update_self(identity.mac.as_deref().unwrap_or_default()).await
            } else {
                crate::routes::leaf_ruyi::road::post_value(request).await
            };
            let response = match result {
                Ok(answer) => answer.into_response(),
                Err(error) => ruyi_error_response(error, name),
            };
            let accepted = response.status() == axum::http::StatusCode::ACCEPTED;
            let mut value = response_to_primitive_value(response).await?;
            if accepted { value["outcome"] = serde_json::json!("accepted"); }
            let tag = if is_self { crate::shared::seat_identity::local_hostname() } else { target.unwrap_or("unknown").to_owned() };
            crate::routes::leaf_ruyi::road::project_update(&mut value, &tag);
            Ok(value)
        }
        #[cfg(leaf_ruyi)]
        Some(NativeCommand::RuyiRoadBackupDrive) => {
            use axum::response::IntoResponse;
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let response = match crate::routes::leaf_ruyi::road::road_get(target, Some("backup-drive")).await {
                Ok(answer) => answer.into_response(),
                Err(error) => ruyi_error_response(error, name),
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_ruyi)]
        Some(NativeCommand::RuyiRoadBackupDriveVerify) => {
            use axum::response::IntoResponse;
            let target = envelope.pointer("/payload/target").and_then(serde_json::Value::as_str);
            let response = match crate::routes::leaf_ruyi::road::road_get(target, Some("backup-drive-verify")).await {
                Ok(answer) => answer.into_response(),
                Err(error) => ruyi_error_response(error, name),
            };
            response_to_primitive_value(response).await
        }
        #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
        Some(NativeCommand::RuyiRoadDriveEject) | Some(NativeCommand::RuyiRoadDriveUnlock) => {
            let mac = envelope.pointer("/payload/mac").and_then(serde_json::Value::as_str).unwrap_or("");
            let thing = if name.ends_with("eject-the-backup-drive-of-one-ruyi-seat-by-its-mac") {
                "backup-drive-eject"
            } else { "backup-drive-unlock" };
            Ok(crate::routes::leaf_storage_backup_pair::drive_road_action(mac, thing).await)
        }
        #[cfg(leaf_network_tailscale_authkey)]
        Some(NativeCommand::TailscaleAuthkey) => {
            use axum::response::IntoResponse;
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let answer = match Box::pin(crate::routes::leaf_network_tailscale_authkey::tailscale_support::execute_authkey(payload)).await {
                Ok(answer) | Err(answer) => answer,
            };
            response_to_primitive_value(answer.into_response()).await
        }
        #[cfg(leaf_transmission_vpn_settings)]
        Some(NativeCommand::TransmissionVpnSettingsRead) => match crate::routes::leaf_transmission_vpn_settings::read_settings_json().await {
            Ok((_, axum::Json(value))) => Ok(value),
            Err(error) => Ok(native_api_error(error)),
        },
        #[cfg(leaf_transmission_vpn_settings)]
        Some(NativeCommand::TransmissionVpnSettingsSet) => {
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            match crate::routes::leaf_transmission_vpn_settings::set_settings_payload(payload).await {
                Ok((_, axum::Json(value))) => Ok(value),
                Err(error) => Ok(native_api_error(error)),
            }
        }
        Some(NativeCommand::PackagesSearch) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            package_index_receipt(crate::shared::packages_index::search(payload), name)
        }
        Some(NativeCommand::PackagesList) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            package_index_receipt(crate::shared::packages_index::list(payload), name)
        }
        Some(NativeCommand::PackagesDetails) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            package_index_receipt(crate::shared::packages_index::details(payload), name)
        }
        #[cfg(leaf_transmission_keys)]
        Some(NativeCommand::TransmissionKeysStatus) => {
            use axum::response::IntoResponse;
            let response = match crate::routes::leaf_transmission_keys::status_named().await {
                Ok(answer) => answer.into_response(), Err(error) => error.into_response(),
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_transmission_keys_replace)]
        Some(NativeCommand::TransmissionKeysReplace) => {
            use axum::response::IntoResponse;
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let response = match crate::routes::leaf_transmission_keys_replace::replace_named(payload).await {
                Ok(answer) => answer.into_response(), Err(error) => error.into_response(),
            };
            response_to_primitive_value(response).await
        }
        #[cfg(leaf_transmission_keys_rotate)]
        Some(NativeCommand::TransmissionKeysRotate) => {
            use axum::response::IntoResponse;
            let payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let response = match crate::routes::leaf_transmission_keys_rotate::rotate_named(payload).await {
                Ok(answer) => answer.into_response(), Err(error) => error.into_response(),
            };
            response_to_primitive_value(response).await
        }
        Some(action @ (NativeCommand::PjDevices | NativeCommand::PjScan | NativeCommand::PjProducts | NativeCommand::PjAdd | NativeCommand::PjRemove | NativeCommand::PjImport | NativeCommand::PjPowerRead | NativeCommand::PjPowerSet)) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let device_id = payload.get("deviceId").and_then(serde_json::Value::as_str).unwrap_or("");
            let entry_id = payload.get("entry_id").and_then(serde_json::Value::as_str).unwrap_or("");
            let state = payload.get("state").and_then(serde_json::Value::as_str).unwrap_or("");
            let dry_run = payload.get("dryRun").and_then(serde_json::Value::as_bool).unwrap_or(false);
            let from_profile = payload.get("fromProfile").and_then(serde_json::Value::as_bool).unwrap_or(false);
            let result = match action {
                NativeCommand::PjDevices => crate::routes::control_projector::devices_json(),
                NativeCommand::PjScan => crate::routes::control_projector::scan_product_json(device_id, dry_run),
                NativeCommand::PjProducts => crate::routes::control_projector::known_products_json(),
                NativeCommand::PjAdd => crate::routes::control_projector::add_known_product_json(device_id, dry_run, from_profile),
                NativeCommand::PjRemove => crate::routes::control_projector::remove_known_product_json(entry_id),
                NativeCommand::PjImport => crate::routes::control_projector::import_known_catalog_json(),
                NativeCommand::PjPowerRead => crate::routes::control_projector::power_status_json(device_id),
                NativeCommand::PjPowerSet => crate::routes::control_projector::power_json(device_id, state, dry_run),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "forbidden"})),
            }
        }
        Some(NativeCommand::CarapaceRead) => Ok(crate::shared::config::carapace_with_build_identity()),
        Some(NativeCommand::FireSealReleaseIdentityRead) => Ok(crate::shared::release_identity::read_release_identity()),
        #[cfg(leaf_hermes)]
        Some(NativeCommand::HermesAlive) => match crate::routes::leaf_hermes::observation() {
            Ok(value) => Ok(value),
            Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "failed"})),
        },
        Some(NativeCommand::SchemaList) => Ok(crate::routes::leaf_schema::list_json()),
        Some(NativeCommand::SchemaRead) => {
            let Some(id) = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(native_error("caduceus-schema-id-invalid", "request-invalid"));
            };
            Ok(crate::routes::leaf_schema::read_json(id))
        },
        #[cfg(leaf_network_cert_trust)]
        Some(NativeCommand::HouseCaTrustFetch) => execute_house_ca_trust_fetch(envelope).await,
        #[cfg(leaf_network_cert_trust)]
        Some(NativeCommand::HouseCaTrustFetchLocal) => execute_house_ca_trust_fetch(envelope).await,
        #[cfg(leaf_storage_vault_unlock)]
        Some(NativeCommand::VaultAutoUnlock) => {
            let Some(enabled) = envelope.pointer("/payload/enabled").and_then(serde_json::Value::as_bool) else {
                return Ok(native_error("vault-auto-decrypt-enabled-required", "request-invalid"));
            };
            let passphrase = envelope.pointer("/payload/passphrase").and_then(serde_json::Value::as_str).map(str::to_owned);
            crate::gate::blocking_task("vault auto-unlock", move || {
                let mut receipt = crate::routes::open_vault::auto_decrypt_json(enabled, passphrase.as_deref());
                if let Some(object) = receipt.as_object_mut() {
                    object.insert("stop".into(), serde_json::json!({"noun": "storage/vault-unlock", "verb": "set-vault-auto-unlock-posture-on-or-off"}));
                }
                receipt
            }).await.map_err(|_| "vault-auto-decrypt-unavailable".to_string())
        },
        #[cfg(leaf_storage_vault_unlock)]
        Some(NativeCommand::VaultUnlockOpen) => {
            let password = envelope.pointer("/payload/password")
                .and_then(serde_json::Value::as_str)
                .filter(|password| !password.is_empty())
                .map(str::to_owned);
            let context = crate::shared::load_trace::current();
            let task = tokio::spawn(async move {
                crate::gate::blocking_task("vault unlock", move || {
                    crate::shared::load_trace::with_blocking_context(context, || {
                        crate::routes::open_vault::unlock_json(password.as_deref())
                    })
                }).await
            });
            let mut answer = match task.await {
                Ok(Ok(value)) => value,
                _ => serde_json::json!({"success": false, "message": "Unable to unlock the vault."}),
            };
            answer["outcome"] = serde_json::json!("ok");
            Ok(answer)
        },
        #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
        Some(action @ (NativeCommand::XeniaList | NativeCommand::XeniaStatus | NativeCommand::XeniaValidate | NativeCommand::XeniaAdmit | NativeCommand::XeniaObserve | NativeCommand::XeniaRemove)) => {
            use crate::routes::xenia_support::doors;
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let answer = match action {
                NativeCommand::XeniaList => doors::status().await,
                NativeCommand::XeniaStatus => {
                    let id = payload.get("id").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
                    doors::status_id(axum::extract::Path(id)).await
                }
                NativeCommand::XeniaValidate => doors::validate(Ok(axum::Json(payload))).await,
                NativeCommand::XeniaAdmit => doors::admit(Ok(axum::Json(payload))).await,
                NativeCommand::XeniaObserve => {
                    let mut rest = payload.as_object().cloned().unwrap_or_default();
                    let id = rest.remove("id").and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                    doors::observe(axum::extract::Path(id), Ok(axum::Json(serde_json::Value::Object(rest)))).await
                }
                NativeCommand::XeniaRemove => doors::remove(Ok(axum::Json(payload))).await,
                _ => unreachable!(),
            };
            xenia_answer(answer)
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        Some(NativeCommand::CartridgeList) => {
            match crate::routes::cartridges_route_support::cartridges_route().await {
                Ok(response) => {
                    match response_to_primitive_value(response).await {
                        Ok(mut value) => {
                            if let Some(object) = value.as_object_mut() {
                                object.entry("ok").or_insert(serde_json::Value::Bool(true));
                            }
                            Ok(value)
                        }
                        Err(signal) => Ok(native_error(&signal, "failed")),
                    }
                }
                Err(error) => Ok(native_api_error(error)),
            }
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        Some(NativeCommand::CartridgeAdd) => {
            let cartridge = envelope.get("payload").cloned().and_then(|payload| serde_json::from_value::<crate::routes::cartridges_shared::Cartridge>(payload).ok());
            let Some(cartridge) = cartridge else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-cartridge-request-invalid", "outcome": "request-invalid"}));
            };
            match crate::routes::cartridges_shared::admit(cartridge) {
                Ok(value) => Ok(value),
                Err(err) => {
                    let outcome = match err.status { 400 => "request-invalid", 409 => "conflict", _ => "failed" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": err.signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
        Some(NativeCommand::CartridgeRemove) => {
            let Some(id) = envelope.get("payload").and_then(|p| p.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-cartridge-id-invalid", "outcome": "request-invalid"}));
            };
            match crate::routes::cartridges_shared::remove(id) {
                Ok(value) => Ok(value),
                Err(err) => {
                    let outcome = match err.status { 400 => "request-invalid", 404 => "not-found", _ => "failed" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": err.signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(leaf_portals)]
        Some(cmd @ (NativeCommand::PortalRegistryList | NativeCommand::PortalRegistryFactoryNames | NativeCommand::PortalRegistrySet | NativeCommand::PortalRegistryAdd | NativeCommand::PortalRegistryRemove)) => {
            let response = match cmd {
                NativeCommand::PortalRegistryList => crate::routes::leaf_portals::read_named().await,
                NativeCommand::PortalRegistryFactoryNames => crate::routes::leaf_portals::factory_names_named().await,
                NativeCommand::PortalRegistrySet => {
                    let mut payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    let slug = payload.as_object_mut().and_then(|p| p.remove("slug")).and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                    crate::routes::leaf_portals::put_named(slug, Ok(payload), std::time::Instant::now()).await
                }
                NativeCommand::PortalRegistryAdd => {
                    let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    crate::routes::leaf_portals::add_named(Ok(payload), std::time::Instant::now()).await
                }
                _ => {
                    let slug = envelope.get("payload").and_then(|p| p.get("slug")).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
                    crate::routes::leaf_portals::delete_named(slug).await
                }
            };
            let unprocessable = response.status() == axum::http::StatusCode::UNPROCESSABLE_ENTITY;
            let conflict = response.status() == axum::http::StatusCode::CONFLICT;
            let mut value = response_to_primitive_value(response).await?;
            if unprocessable { value["outcome"] = serde_json::json!("unprocessable"); }
            if conflict { value["outcome"] = serde_json::json!("conflict"); }
            Ok(value)
        }
        #[cfg(leaf_update_module)]
        Some(action @ (NativeCommand::ModuleVerify | NativeCommand::ModuleConverge)) => {
            let payload = envelope.get("payload");
            let Some(module) = payload.and_then(|p| p.get("target")).and_then(|t| t.get("module")).and_then(serde_json::Value::as_str).filter(|module| !module.is_empty()) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-update-module-target-missing", "outcome": "request-invalid"}));
            };
            let apply = matches!(action, NativeCommand::ModuleConverge);
            if apply && envelope.get("flags").and_then(|f| f.get("apply"))
                .or_else(|| envelope.get("payload").and_then(|p| p.get("flags")).and_then(|f| f.get("apply")))
                .and_then(serde_json::Value::as_bool) != Some(true) {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-update-module-apply-required", "outcome": "request-invalid"}));
            }
            let raw = serde_json::json!({
                "schema": "caduceus.staff.v1", "intent_id": name, "transition": "update.module",
                "version": "1", "timestamp": "0", "origin_of_intent": "near",
                "target": {"module": module}, "flags": {"apply": apply}
            });
            match crate::routes::update_module::execute_envelope(raw) {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "failed"})),
            }
        }
        Some(action @ (NativeCommand::KanbanBeatOff | NativeCommand::KanbanBeatOn)) => {
            #[cfg(leaf_pid2)]
            {
                let position = envelope.pointer("/payload/position").and_then(serde_json::Value::as_str);
                let result = match (action, position) {
                    (NativeCommand::KanbanBeatOff, Some("theirs" | "none")) => {
                        crate::pid2::disable("hermes-kanban-beat").map(|receipt| (false, receipt))
                    }
                    (NativeCommand::KanbanBeatOn, Some("ours")) => {
                        let home = std::env::var("CADUCEUS_HERMES_KANBAN_HOME")
                            .unwrap_or_else(|_| "/var/lib/hermes-kanban".to_owned());
                        let routine = serde_json::json!({
                            "schema": "caduceus.pid2.routine.v1",
                            "intent_id": envelope.get("intent_id").cloned().unwrap_or(serde_json::json!("hermes-kanban-beat")),
                            "transition": "enable",
                            "version": envelope.get("version").cloned().unwrap_or(serde_json::json!(env!("CARGO_PKG_VERSION"))),
                            "timestamp": envelope.get("timestamp").cloned().unwrap_or(serde_json::json!(chrono::Utc::now().to_rfc3339())),
                            "routine": {"routine_id": "hermes-kanban-beat", "stages": [{"line": "beat", "needs": [{"kind": "observe-kanban", "home": home}], "do": [{"route": "hermes/kanban/beat", "keep": ["ok"]}]}]}
                        });
                        crate::pid2::enable(routine.to_string().as_bytes()).map(|receipt| (true, receipt))
                    }
                    _ => return Ok(serde_json::json!({"ok": true, "changed": false})),
                };
                match result {
                    Ok((enabled, receipt)) => Ok(serde_json::json!({"ok": true, "routine_enabled": enabled, "changed": receipt.get("changed").and_then(serde_json::Value::as_bool)})),
                    Err(_) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": "hermes-kanban-routine-move-failed"})),
                }
            }
            #[cfg(not(leaf_pid2))]
            {
                let _ = (action, envelope);
                Ok(serde_json::json!({"ok": false, "firstMissingSignal": "hermes-kanban-routine-move-failed"}))
            }
        }
        Some(NativeCommand::HermesUpdateAwaitStillness) => {
            const WRITE_FAILED: &str = "hermes-update-queue-write-failed";
            let (filed, attempted) = {
                #[cfg(leaf_pid2)]
                {
                    use serde_json::{json, Value};

                    const ROUTINE: &str = "hermes-stillness";
                    const SCHEDULE: &str = "hermes-update-at-stillness";
                    const LINE: &str = "still";
                    // Serialize concurrent asks through this door. PID 2's own
                    // queue remains the authority for the one active fire.
                    static FILING: std::sync::Mutex<()> = std::sync::Mutex::new(());

                    fn active_state(state: &Value) -> Option<String> {
                        let state = state.as_str()?;
                        matches!(state, "Waiting" | "Queued" | "Running").then(|| state.to_owned())
                    }

                    let mut attempted = false;
                    let filed = (|| {
                        let _filing = FILING.lock().map_err(|_| WRITE_FAILED)?;
                        // Read the account via NSS without spawning a command
                        // or opening the Hermes home.
                        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
                        let mut account = std::ptr::null_mut();
                        let mut buffer = [0u8; 16384];
                        let status = unsafe {
                            libc::getpwnam_r(
                                c"hermes".as_ptr(),
                                &mut pwd,
                                buffer.as_mut_ptr().cast(),
                                buffer.len(),
                                &mut account,
                            )
                        };
                        if status != 0 {
                            return Err(WRITE_FAILED);
                        }
                        if account.is_null() {
                            return Err("hermes-update-hermes-absent");
                        }

                        loop {
                            let status = crate::pid2::schedule::status(SCHEDULE).map_err(|_| WRITE_FAILED)?;
                            let Some(state) = active_state(&status["last_fire"]["state"]) else {
                                break;
                            };
                            if state != "Running" || crate::pid2::schedule::mark_running_reheld(SCHEDULE)
                                .map_err(|_| WRITE_FAILED)?
                            {
                                return Ok((state, false));
                            }
                            // The Running snapshot lost the race to its worker.
                            // Honor an existing Waiting/Queued fire, or file anew
                            // if the worker committed a terminal state.
                        }

                        let timestamp = chrono::Utc::now().to_rfc3339();
                        let routine = json!({
                            "schema": "caduceus.pid2.routine.v1",
                            "intent_id": envelope["intent_id"],
                            "transition": "enable",
                            "version": env!("CARGO_PKG_VERSION"),
                            "timestamp": timestamp,
                            "routine": {"routine_id": ROUTINE, "stages": [
                                {"line": LINE, "needs": [{"kind": "await-hermes-stillness"}]}
                            ]}
                        });
                        let schedule = json!({
                            "schema": "caduceus.pid2.schedule.v1",
                            "intent_id": envelope["intent_id"],
                            "transition": "register",
                            "version": env!("CARGO_PKG_VERSION"),
                            "timestamp": timestamp,
                            "schedule": {
                                "schedule_id": SCHEDULE,
                                "enabled": false,
                                "on_unmet_need": "wait",
                                "needs": [{"routine_id": ROUTINE, "line": LINE}],
                                "job": {
                                    "band": "appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now",
                                    "action": "update-now"
                                }
                            }
                        });
                        attempted = true;
                        crate::pid2::enable(routine.to_string().as_bytes()).map_err(|_| WRITE_FAILED)?;
                        crate::pid2::schedule::register(schedule.to_string().as_bytes()).map_err(|_| WRITE_FAILED)?;
                        let state = match crate::pid2::schedule::queue(SCHEDULE, "owner", None) {
                            Ok(fire) => active_state(&fire["state"]).ok_or(WRITE_FAILED)?,
                            // PID 2 returns this wake error only after committing
                            // a Queued owner fire. The entry was filed; do not
                            // report a write refusal or try to notify again.
                            Err(error) if error.starts_with("pid2-command-wake-persist-failed: ") => "Queued".to_owned(),
                            Err(_) => return Err(WRITE_FAILED),
                        };
                        Ok((state, true))
                    })();
                    (filed, attempted)
                }
                #[cfg(not(leaf_pid2))]
                {
                    (Err::<(String, bool), _>(WRITE_FAILED), false)
                }
            };
            let (state, mutation, signal) = match filed {
                Ok((state, mutation)) => (Some(state), mutation, "none"),
                Err(signal) => (None, false, signal),
            };
            let ok = state.is_some();
            Ok(serde_json::json!({
                "schema": "caduceus.staff.receipt.v1",
                "stop": {"noun": "hermes/update", "verb": "await-stillness"},
                "ok": ok,
                "intent_id": envelope["intent_id"],
                "waiting_entry_present": ok,
                "entry_state": state,
                "mutationPerformed": mutation,
                "firstMissingSignal": signal,
                "observed": {"route": "POST /api/v1/hermes/update/await-stillness"},
                "could_change_to": null,
                "attempt": {"attempted": attempted, "step": name, "outcome": if ok { "success" } else { signal }},
                "final_receipt": {"ok": ok, "firstMissingSignal": signal}
            }))
        }
        Some(NativeCommand::ModelLanePulse) => {
            let mut value = match crate::stats::request_model_lane_pulse() {
                Ok(result) => serde_json::json!({"ok": true, "result": result}),
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::ApplianceIdentity) => {
            let mut value = match crate::routes::report_identity::read_json() {
                Ok(serde_json::Value::Object(mut object)) => {
                    if object.get("ok").and_then(serde_json::Value::as_bool).is_none() {
                        object.insert("ok".into(), serde_json::Value::Bool(true));
                    }
                    if object.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                        object.insert("outcome".into(), serde_json::json!("identity-says-not-ok"));
                    }
                    serde_json::Value::Object(object)
                }
                Ok(_) => native_read_failure("caduceus-identity-profile-invalid"),
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::ApplianceHealth) => {
            let mut value = match crate::routes::leaf_appliance_report::read_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("profile-absent");
                    }
                    value
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::StaffLibraryList) => match crate::gate::snake::list() {
            Ok(value) => Ok(value),
            Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "failed"})),
        },
        Some(NativeCommand::StaffLibraryStatus) => {
            let band = envelope.get("payload").and_then(|payload| payload.get("bandPath")).and_then(serde_json::Value::as_str);
            Ok(crate::gate::snake::status(band))
        }
        Some(NativeCommand::LlamaRuntimeStatus) => {
            let mut value = match crate::routes::leaf_local_ai_query::runtime_status_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("runtime-not-ready");
                    }
                    value
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        #[cfg(leaf_network_device_wifi_saved)]
        Some(NativeCommand::WifiSaved) => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_saved::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        #[cfg(leaf_network_device_wifi_scan)]
        Some(NativeCommand::WifiScan) => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_scan::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        #[cfg(leaf_network_device_wifi_status)]
        Some(NativeCommand::WifiStatus) => {
            let (status, axum::Json(mut value)) = match crate::routes::leaf_network_device_wifi_status::route().await { Ok(answer) | Err(answer) => answer };
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!(if status == axum::http::StatusCode::FORBIDDEN { "refused" } else { "failed" });
            }
            Ok(value)
        }
        Some(NativeCommand::TransmissionVpnStatus) => {
            let mut value = match crate::routes::leaf_network_vpn::status_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("stopped");
                    }
                    value
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        #[cfg(leaf_transmission_status_look)]
        Some(NativeCommand::TransmissionVpnLook) => {
            use axum::response::IntoResponse;
            let response = match crate::routes::leaf_transmission_status_look::look().await {
                Ok(value) => value.into_response(),
                Err(error) => error.into_response(),
            };
            response_to_primitive_value(response).await.map(|value| stamp_own_stop(value, "network/transmission-vpn-tunnel", "verify-the-transmission-vpn-tunnel-now-through-its-status-look"))
        }
        Some(NativeCommand::NetworkNotesRead) => {
            let mut value = match crate::routes::leaf_network_device_annotate::read_json() {
                Ok(value) => value,
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::NetworkNotesWrite) => {
            let payload = envelope.get("payload");
            let mac = payload.and_then(|p| p.get("mac")).and_then(serde_json::Value::as_str);
            let note = payload.and_then(|p| p.get("note")).and_then(serde_json::Value::as_str);
            let (Some(mac), Some(note)) = (mac, note) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-body-invalid", "outcome": "request-invalid"}));
            };
            let context = crate::shared::load_trace::current();
            let invocation = context.as_ref().map(crate::shared::load_trace::begin_invocation);
            let result = crate::routes::leaf_network_device_annotate::write_json(mac, note);
            if let (Some(context), Some(invocation)) = (context, invocation) {
                crate::shared::load_trace::finish_invocation(
                    &context, invocation, "caduceus.network.device.annotate.write", "native",
                    "local-state-file", "not-applicable",
                    if result.is_ok() { "ok" } else { "failed" }, None, false,
                );
            }
            let mut value = match result {
                Ok(value) => value,
                Err(signal) => {
                    let outcome = if signal == "caduceus-network-notes-mac-invalid" || signal == "caduceus-network-notes-note-invalid" { "request-invalid" } else { "failed" };
                    serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome})
                }
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::KeaDoorways) => kea_read_answer(crate::routes::native_kea_read::response(crate::routes::native_kea_read::DOORWAYS_COMMAND)),
        Some(NativeCommand::KeaLeases) => kea_read_answer(crate::routes::native_kea_read::response(crate::routes::native_kea_read::LEASE_COMMAND)),
        Some(NativeCommand::KeaReservations) => kea_read_answer(crate::routes::native_kea_read::response(crate::routes::native_kea_read::RESERVATION_COMMAND)),
        Some(NativeCommand::UpdateNow) => Ok(crate::routes::update_appliance::invoke_now_json(&[])),
        Some(NativeCommand::UpdateCheck) => {
            let mut value = crate::stats::run_update_check();
            if let Some(object) = value.as_object_mut() {
                if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    object.insert("outcome".into(), serde_json::json!("failed"));
                }
            }
            Ok(value)
        }
        Some(NativeCommand::InteractableList) => {
            let (code, body) = crate::shared::harmonia::invoke("interactable_list", &[], false);
            let parsed = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body);
            match (code, parsed) {
                (0, Ok(mut object)) => {
                    object.entry("ok").or_insert(serde_json::Value::Bool(true));
                    if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        object.insert("outcome".into(), serde_json::json!("answered"));
                    }
                    Ok(serde_json::Value::Object(object))
                }
                _ => Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-harmonia-command-failed", "outcome": "refused"})),
            }
        }
        Some(act @ (NativeCommand::InteractableRun | NativeCommand::InteractableSilence | NativeCommand::InteractableUnsilence)) => {
            let Some(id) = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str) else {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-payload-invalid", "outcome": "request-invalid"}));
            };
            let route = match act {
                NativeCommand::InteractableRun => "interactable_run",
                NativeCommand::InteractableSilence => "interactable_silence",
                NativeCommand::InteractableUnsilence => "interactable_unsilence",
                _ => unreachable!(),
            };
            let (code, body) = crate::shared::harmonia::invoke(route, &[id.to_owned()], false);
            crate::shared::harmonia_posture::refresh_now();
            if matches!(act, NativeCommand::InteractableRun) {
                let mut value = crate::shared::harmonia::invoke_body_to_json(route, code, &body);
                if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    value["outcome"] = serde_json::json!("failed");
                }
                Ok(value)
            } else {
                let parsed = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body);
                match (code, parsed) {
                    (0, Ok(mut object)) => {
                        if object.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                            object.insert("outcome".into(), serde_json::json!("answered"));
                        }
                        Ok(serde_json::Value::Object(object))
                    }
                    _ => Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-harmonia-command-failed", "outcome": "refused"})),
                }
            }
        }
        Some(NativeCommand::UpdateState) => {
            let mut value = match crate::routes::update_appliance::read_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("not-ready");
                    }
                    value
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::SeatTunnels) => {
            let mut value = match crate::routes::network::status_json() {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("tunnel-down");
                    }
                    value
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::StatsLatest) => {
            let refresh = ["/refresh_internet", "/flags/refresh_internet", "/target/refresh_internet",
                "/payload/refresh_internet", "/payload/flags/refresh_internet", "/payload/target/refresh_internet"]
                .iter().any(|path| envelope.pointer(path).and_then(serde_json::Value::as_bool) == Some(true));
            let internet_only = ["/internet_only", "/flags/internet_only", "/target/internet_only",
                "/payload/internet_only", "/payload/flags/internet_only", "/payload/target/internet_only",
                // The HTTP route wraps a raw payload in its own payload envelope.
                "/payload/payload/internet_only", "/payload/payload/flags/internet_only", "/payload/payload/target/internet_only"]
                .iter().any(|path| envelope.pointer(path).and_then(serde_json::Value::as_bool) == Some(true));
            if internet_only {
                let internet = if refresh {
                    crate::stats::indicators::refresh_internet().await
                } else {
                    crate::stats::indicators::internet_block()
                };
                let mut value = serde_json::json!({"ok": true, "internet": internet});
                crate::shared::load_trace::enrich_json(&mut value);
                return Ok(value);
            }
            let result = crate::stats::current().and_then(|body| {
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&body)
                    .map_err(|error| error.to_string())
            });
            let mut value = match result {
                Ok(mut object) => {
                    let internet = if refresh {
                        crate::stats::indicators::refresh_internet().await
                    } else {
                        crate::stats::indicators::internet_block()
                    };
                    object.insert("internet".to_owned(), internet);
                    object.entry("ok").or_insert(serde_json::Value::Bool(true));
                    serde_json::Value::Object(object)
                }
                Err(error) => native_read_failure(&error),
            };
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::UpdateHistory) => {
            let mut value = crate::routes::leaf_update_history::history_json();
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!("log-unreadable");
            }
            Ok(value)
        }
        Some(NativeCommand::UpdateHeadline) => Ok(update_headline()),
        Some(command @ (NativeCommand::TabVisibilityLkgRead | NativeCommand::TabVisibilityLkgSet | NativeCommand::TabVisibilityLkgClear)) => Ok(tab_visibility_lkg(command, envelope)),
        Some(NativeCommand::PowerCalibrationRead) => Ok(power_calibration_read()),
        Some(NativeCommand::PowerCalibrationSet) => Ok(power_calibration_set(envelope)),
        Some(NativeCommand::PowerCalibrationReset) => Ok(power_calibration_reset(envelope)),
        Some(NativeCommand::AttendanceLimitRead) => Ok(serde_json::json!({
            "ok": true,
            "seconds": crate::shared::attendance::inactivity_limit_seconds(),
            "firstMissingSignal": "none"
        })),
        Some(NativeCommand::ModulesList) => match crate::routes::leaf_update_modules::modules_json() {
            Ok(value) => Ok(value),
            Err(signal) => {
                let mut value = serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "refused"});
                crate::shared::load_trace::enrich_json(&mut value);
                Ok(value)
            }
        },
        Some(action @ (NativeCommand::ConfigSet | NativeCommand::ConfigPatch)) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let result = match action {
                NativeCommand::ConfigSet => {
                    let Some(path) = payload.get("path").and_then(serde_json::Value::as_str) else {
                        return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-household-config-path-invalid", "outcome": "request-invalid"}));
                    };
                    crate::shared::config::set_json(path, payload.get("value").cloned().unwrap_or(serde_json::Value::Null))
                }
                NativeCommand::ConfigPatch => crate::shared::config::patch_json(payload.get("merge").cloned().unwrap_or(serde_json::Value::Null)),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
                Err(signal) => {
                    let outcome = if signal.contains("config-path-invalid") { "request-invalid" } else { "forbidden" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome}))
                }
            }
        }
        Some(action @ (NativeCommand::ExousiaOpen | NativeCommand::ExousiaTouch | NativeCommand::ExousiaInvalidate)) => {
            let started = std::time::Instant::now();
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let (verb, result) = match action {
                NativeCommand::ExousiaOpen => ("open", crate::shared::attendance::open_request_json(payload)),
                NativeCommand::ExousiaTouch => ("touch", crate::shared::attendance::touch_json(payload)),
                NativeCommand::ExousiaInvalidate => ("invalidate", crate::shared::attendance::invalidate_json(payload)),
                _ => unreachable!(),
            };
            let signal = match &result {
                Ok(value) => value.get("code").and_then(serde_json::Value::as_str).unwrap_or("none").to_owned(),
                Err(signal) => signal.clone(),
            };
            let ok = signal == "none";
            let _ = crate::shared::hyalos::reflect_json(serde_json::json!({
                "organ": "caduceus-attendance", "kind": "admin-admission", "ok": ok,
                "level": if ok { "info" } else { "warn" }, "message": "attendance deed",
                "attributes_redacted": {
                    "who": "caduceus-attendance", "verb": verb, "target": format!("/api/v1/{name}"),
                    "outcome": if ok { "success" } else { "failure" },
                    "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "signal": if ok { serde_json::Value::Null } else { serde_json::Value::String(signal) },
                }
            }));
            match result {
                Ok(value) if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) => Ok(value),
                Ok(value) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused"), "outcome": "forbidden"})),
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "forbidden"})),
            }
        }
        Some(action @ (NativeCommand::ExousiaValidate | NativeCommand::ExousiaChangePin | NativeCommand::ExousiaResetDefaultPin)) => {
            let payload = envelope.get("payload").unwrap_or(&serde_json::Value::Null);
            let result = match action {
                NativeCommand::ExousiaValidate => crate::shared::attendance::validate_json(payload),
                NativeCommand::ExousiaChangePin => crate::shared::attendance::change_pin_json(payload),
                NativeCommand::ExousiaResetDefaultPin => crate::shared::attendance::reset_default_pin_json(payload),
                _ => unreachable!(),
            };
            match result {
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        let signal = value.get("code").and_then(serde_json::Value::as_str).unwrap_or("caduceus-attendance-refused").to_owned();
                        value["firstMissingSignal"] = serde_json::json!(signal);
                        value["outcome"] = serde_json::json!("forbidden");
                    }
                    Ok(value)
                }
                Err(signal) => Ok(serde_json::json!({"ok": false, "code": signal, "firstMissingSignal": signal, "outcome": "forbidden"})),
            }
        }
        Some(NativeCommand::SetPinRequiredFlag) => {
            let mut payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            crate::gate::strip_administrative_flags(&mut payload);
            match crate::shared::attendance::set_pin_mode_json(&payload) {
                Ok(value) => Ok(value),
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "forbidden"})),
            }
        }
        Some(NativeCommand::ConfigPath | NativeCommand::ConfigShow | NativeCommand::ConfigGet) => {
            let result = match command(name) {
                Some(NativeCommand::ConfigPath) => crate::shared::config::path_json(),
                Some(NativeCommand::ConfigShow) => crate::shared::config::show_public_json(),
                Some(NativeCommand::ConfigGet) => envelope.get("payload")
                    .and_then(|payload| payload.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "caduceus-household-config-path-invalid".to_string())
                    .and_then(crate::shared::config::get_public_json),
                _ => unreachable!(),
            };
            match result {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if signal == "caduceus-household-config-path-invalid" { "request-invalid" } else { "refused" };
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome});
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(value)
                }
            }
        }
        #[cfg(leaf_access_gate)]
        Some(NativeCommand::GateStatus) => Ok(crate::routes::leaf_access_gate::gate_status_json()),
        Some(NativeCommand::ExousiaPosture) => {
            let mut value = crate::shared::attendance::posture_json()?;
            crate::shared::load_trace::enrich_json(&mut value);
            Ok(value)
        }
        Some(NativeCommand::PinRequiredFlag) => Ok(crate::shared::attendance::pin_mode_json()),
        Some(NativeCommand::SetLogLevel) => {
            let payload = envelope.get("payload");
            if payload.and_then(|p| p.get("level")).and_then(serde_json::Value::as_i64).is_none() {
                return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-hyalos-level-invalid", "outcome": "request-invalid"}));
            }
            match crate::shared::hyalos::set_level_json(payload.unwrap()) {
                Err(signal) => Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": "request-invalid"})),
                Ok(mut value) => {
                    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                        value["outcome"] = serde_json::json!("failed");
                    }
                    Ok(value)
                }
            }
        }
        #[cfg(leaf_log_clear)]
        Some(NativeCommand::LogClear) => {
            use axum::response::IntoResponse;
            let mut body = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            if let (Some(flags), Some(object)) = (envelope.get("flags"), body.as_object_mut()) {
                object.insert("flags".into(), flags.clone());
            }
            let (status, value) = crate::gate::blocking_task("hyalos clear", move || crate::routes::log_support::clear_native(body))
                .await.map_err(|_| "caduceus-native-task-failed".to_owned())?;
            response_to_primitive_value((status, axum::Json(value)).into_response()).await
        }
        Some(NativeCommand::ReadLogLevel) => {
            let mut value = crate::shared::hyalos::level_json();
            if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                value["outcome"] = serde_json::json!("failed");
            }
            Ok(value)
        }
        Some(NativeCommand::ReadLogPage) => {
            let payload = envelope.get("payload");
            let field = |name: &str| payload.and_then(|p| p.get(name));
            let number = |name: &str, default: usize| field(name)
                .and_then(|v| v.as_u64().and_then(|n| usize::try_from(n).ok())
                    .or_else(|| v.as_str().and_then(|s| s.parse::<usize>().ok())))
                .unwrap_or(default);
            let string = |name: &str| field(name).and_then(serde_json::Value::as_str).map(str::to_owned);
            let level = match field("level") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => match value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse().ok())) {
                    Some(level) => Some(level),
                    None => return Ok(serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-hyalos-read-level-invalid", "outcome": "request-invalid"})),
                },
            };
            let filters = crate::shared::hyalos::LogFilters {
                kind: string("kind"), organ: string("organ"), verb: string("verb"), level, since: string("since"),
            };
            let mut value = crate::routes::logs::read_filtered(number("offset", 0), number("limit", crate::routes::logs::DEFAULT_LIMIT), filters);
            if crate::routes::logs::is_failure(&value) { value["outcome"] = serde_json::json!("failed"); }
            Ok(value)
        }
        Some(NativeCommand::ReadLogTail) => {
            let payload = envelope.get("payload");
            let field = |name: &str| payload.and_then(|p| p.get(name));
            let string = |name: &str| field(name).and_then(serde_json::Value::as_str).map(str::to_owned);
            let filters = crate::shared::hyalos::TailFilters {
                count: field("count").and_then(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()).or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(20),
                kind: string("kind"), organ: string("organ"), world: string("world"),
                correlation_id: string("correlation_id").or_else(|| string("correlationId")),
                level: field("level").and_then(|v| v.as_str().map(str::to_owned).or_else(|| v.as_i64().map(|n| n.to_string())).or_else(|| v.as_u64().map(|n| n.to_string()))),
                ok: field("ok").and_then(|v| v.as_bool().or_else(|| v.as_str().and_then(|s| s.parse::<bool>().ok()))),
            };
            match crate::routes::hyalos::tail_json(filters) {
                Ok(value) => Ok(value),
                Err(signal) => {
                    let outcome = if matches!(signal.as_str(), "hyalos-tail-level-invalid" | "hyalos-tail-world-unavailable") { "request-invalid" } else { "failed" };
                    Ok(serde_json::json!({"ok": false, "firstMissingSignal": signal, "outcome": outcome}))
                }
            }
        }
        #[cfg(leaf_face_meter)]
        Some(NativeCommand::FaceMeter) => Ok(crate::shared::face_meter_native::read_meter(envelope).await),
        Some(NativeCommand::DoorsList) => Ok(crate::gate::doors_readback()),
        Some(NativeCommand::StatsHistory) => {
            let payload = envelope.get("payload").cloned().unwrap_or_else(|| serde_json::json!({}));
            let has_null_field = ["tier", "since", "until", "limit"].iter().any(|field| payload.get(*field).is_some_and(serde_json::Value::is_null));
            let query = serde_json::from_value::<crate::stats::HistoryQuery>(payload);
            let query = match query {
                Ok(_) if has_null_field => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-query-invalid", "outcome": "request-invalid"});
                    crate::shared::load_trace::enrich_json(&mut value);
                    return Ok(value);
                }
                Ok(query) => query,
                Err(_) => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": "caduceus-request-query-invalid", "outcome": "request-invalid"});
                    crate::shared::load_trace::enrich_json(&mut value);
                    return Ok(value);
                }
            };
            match crate::routes::leaf_appliance_stats::history_read(query).await {
                Ok(Ok(body)) => {
                    let mut value: serde_json::Value = serde_json::from_str(&body).map_err(|_| "caduceus-stats-history-invalid-json".to_owned())?;
                    if let Some(object) = value.as_object_mut() {
                        object.entry("ok").or_insert(serde_json::Value::Bool(true));
                        crate::shared::load_trace::stamp_receipt_fields(
                            object,
                            true,
                            (
                                "appliance/appliance-stats-sampler",
                                "list-the-appliance-stats-history-samples-by-tier-and-time-window",
                            ),
                        );
                    }
                    Ok(value)
                }
                Ok(Err(error)) => {
                    let mut value = serde_json::json!({"ok": false, "firstMissingSignal": crate::gate::missing_signal(&error)});
                    crate::shared::load_trace::enrich_json(&mut value);
                    Ok(value)
                }
                Err(_) => Err("caduceus-blocking-task-join-failed".into()),
            }
        }
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineList) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "list-all-routine-registrations-and-unit-programs";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/list-all-routine-registrations-and-unit-programs";
            let receipt = match crate::routes::leaf_pid2::list_read(noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineEnable) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "enable-one-routine-registration-from-its-envelope";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::enable_payload(payload, noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineDisable) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "disable-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/disable-one-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("disable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineRelease) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "release-one-held-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/release-one-held-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("release".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineOwnerAnswer) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/set-one-owner-answer-on-a-routine-line-by-its-routine-id-and-line-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("answer".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::UnitStart) => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "start-one-unit-by-queuing-its-run-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/start-one-unit-by-queuing-its-run-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("start".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::UnitStop) => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/stop-one-unit-by-queuing-its-stop-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("stop".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::UnitRestart) => {
            let noun = "appliance/caduceus-pid2-unit-programs";
            let verb = "restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name";
            let route = "POST /api/v1/appliance/caduceus-pid2-unit-programs/restart-one-unit-by-queuing-its-restart-intent-by-its-unit-name";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("restart".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleList) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "list-all-schedules";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/list-all-schedules";
            let receipt = match crate::routes::leaf_pid2::schedule_list_read(noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleStatus) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "status-one-schedule-and-its-last-fire-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/status-one-schedule-and-its-last-fire-by-its-schedule-id";
            let id = envelope.get("payload").and_then(|p| p.get("id")).and_then(serde_json::Value::as_str).filter(|id| !id.is_empty());
            let Some(id) = id else {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("caduceus-one-name-path-field-missing".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            };
            let receipt = match crate::routes::leaf_pid2::schedule_status_read(id.to_owned(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleRegister) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/set-one-schedule-row-by-its-schedule-id-from-a-stdin-envelope";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("register".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleEnable) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "enable-one-schedule-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/enable-one-schedule-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("enable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleDisable) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "disable-one-schedule-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/disable-one-schedule-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("disable".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleUpdate) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/set-one-schedule-calendar-and-enabled-state-from-a-patch-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("update".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::ScheduleRun) => {
            let noun = "appliance/caduceus-pid2-schedules";
            let verb = "run-one-schedule-by-queuing-one-fire-by-its-schedule-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-schedules/run-one-schedule-by-queuing-one-fire-by-its-schedule-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::schedule_command_payload("run".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::NasSyncActuatorStatus) => {
            let noun = "appliance/nas-sync-actuator";
            let verb = "status-the-nas-sync-job-by-its-job-handle-through-its-actuator";
            let route = "POST /api/v1/appliance/nas-sync-actuator/status-the-nas-sync-job-by-its-job-handle-through-its-actuator";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            if payload.get("action").and_then(serde_json::Value::as_str) != Some("sync-job-status") {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("pid2-schedule-invalid".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            }
            let receipt = match crate::routes::leaf_pid2::schedule_actuator_payload(payload, noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        },
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineStatus) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "status-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id";
            let id = envelope.get("payload").and_then(|payload| payload.get("id")).and_then(serde_json::Value::as_str).filter(|id| !id.is_empty());
            let Some(id) = id else {
                let (_, axum::Json(mut receipt)) = crate::routes::leaf_pid2::refusal("caduceus-one-name-path-field-missing".into(), noun, verb, route, Some(false));
                receipt["outcome"] = serde_json::json!("request-invalid");
                return Ok(receipt);
            };
            let receipt = match crate::routes::leaf_pid2::status_read(id.to_owned(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        }
        #[cfg(leaf_pid2)]
        Some(NativeCommand::RoutineHold) => {
            let noun = "appliance/caduceus-pid2-routines";
            let verb = "hold-one-routine-by-its-routine-id";
            let route = "POST /api/v1/appliance/caduceus-pid2-routines/hold-one-routine-by-its-routine-id";
            let payload = envelope.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            let receipt = match crate::routes::leaf_pid2::command_payload("hold".to_owned(), payload, envelope.clone(), noun, verb, route).await {
                Ok(axum::Json(receipt)) | Err((_, axum::Json(receipt))) => receipt,
            };
            Ok(receipt)
        }
        None => Err("caduceus-serve-rust-primitive-unavailable".to_string()),
    }
}
