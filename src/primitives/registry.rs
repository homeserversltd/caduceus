pub(super) enum NativeCommand {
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
    #[cfg(leaf_storage_keyman_vault_evict_the_factory_skeleton_key_and_flip_the_ownership_breaker)]
    KeymanFlipBreaker,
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
    ExousiaCheckPin,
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
    LogClear,
    ReadLogLevel,
    ReadLogPage,
    ReadLogTail,
    #[cfg(leaf_face_badge)]
    FaceBadge,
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

#[derive(Clone, Copy)]
pub(super) enum Domain {
    Uploads,
    RuyiNotifications,
    Storage,
    NetworkAdmin,
    PackageProjector,
    CoreReads,
    HouseCa,
    VaultGuestsPortals,
    Hermes,
    NetworkStatus,
    HarmoniaUpdate,
    TabVisibility,
    PowerCalibration,
    ConfigAttendanceLogs,
    StatsPid2,
}

impl NativeCommand {
    pub(super) fn domain(&self) -> Domain {
        match self {
            #[cfg(leaf_portals_deploy)]
            Self::UploadSessionStart => Domain::Uploads,
            #[cfg(leaf_portals_deploy)]
            Self::UploadSessionRemove => Domain::Uploads,
            #[cfg(leaf_portals_deploy)]
            Self::UploadSessionComplete => Domain::Uploads,
            #[cfg(leaf_portals_deploy)]
            Self::UploadChunk => Domain::Uploads,
            #[cfg(leaf_beam)]
            Self::RuyiBeam => Domain::RuyiNotifications,
            #[cfg(leaf_ruyi)]
            Self::RuyiSeat => Domain::RuyiNotifications,
            #[cfg(leaf_ruyi)]
            Self::RuyiList => Domain::RuyiNotifications,
            #[cfg(leaf_ruyi)]
            Self::RuyiPut => Domain::RuyiNotifications,
            #[cfg(leaf_ruyi)]
            Self::RuyiRemove => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationList => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationListPending => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationAdmit => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationHide => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationUnhide => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationRetire => Domain::RuyiNotifications,
            #[cfg(leaf_notifications)]
            Self::NotificationAct => Domain::RuyiNotifications,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairRequest => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairAsk => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairLinkFolder => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairStatus => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairList => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairAccept => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairRevoke => Domain::Storage,
            #[cfg(leaf_storage_backup_pair)]
            Self::BackupPairCopyNow => Domain::Storage,
            #[cfg(leaf_keyman_key_status)]
            Self::KeymanStatus => Domain::Storage,
            #[cfg(leaf_storage_backup_ledger)]
            Self::BackupLedger => Domain::Storage,
            #[cfg(leaf_storage_backup_drive_card)]
            Self::BackupDriveCardRead => Domain::Storage,
            #[cfg(leaf_storage_disk_health)]
            Self::DiskHealthCached => Domain::Storage,
            #[cfg(leaf_storage_nas_prefire)]
            Self::NasPrefire => Domain::Storage,
            #[cfg(leaf_keyman_create_key)]
            Self::KeymanCreate => Domain::Storage,
            #[cfg(leaf_keyman_update_key)]
            Self::KeymanUpdate => Domain::Storage,
            #[cfg(leaf_keyman_admin_password)]
            Self::KeymanAdminPassword => Domain::Storage,
            #[cfg(leaf_storage_keyman_vault_evict_the_factory_skeleton_key_and_flip_the_ownership_breaker)]
            Self::KeymanFlipBreaker => Domain::Storage,
            #[cfg(leaf_keyman_secret)]
            Self::KeymanSecretSet => Domain::Storage,
            #[cfg(leaf_storage_disk_census)]
            Self::DiskCensusRead => Domain::Storage,
            Self::NasDrivesRead => Domain::Storage,
            #[cfg(leaf_network_devices)]
            Self::LanDevicesList => Domain::Storage,
            #[cfg(leaf_log_reflect)]
            Self::HyalosReflectAdd => Domain::Storage,
            #[cfg(leaf_log_write)]
            Self::HyalosChannelEventAdd => Domain::Storage,
            #[cfg(leaf_appliance_stats_admin)]
            Self::StatsAdminRead => Domain::NetworkAdmin,
            #[cfg(leaf_network_bandwidth_measure)]
            Self::BandwidthCapture => Domain::NetworkAdmin,
            #[cfg(leaf_ruyi)]
            Self::RuyiRoadUpdate => Domain::NetworkAdmin,
            #[cfg(leaf_ruyi)]
            Self::RuyiRoadBackupDrive => Domain::NetworkAdmin,
            #[cfg(leaf_ruyi)]
            Self::RuyiRoadBackupDriveVerify => Domain::NetworkAdmin,
            #[cfg(all(leaf_ruyi, leaf_storage_backup_pair))]
            Self::RuyiRoadDriveEject => Domain::NetworkAdmin,
            #[cfg(leaf_network_tailscale_authkey)]
            Self::TailscaleAuthkey => Domain::NetworkAdmin,
            #[cfg(leaf_transmission_vpn_settings)]
            Self::TransmissionVpnSettingsRead => Domain::NetworkAdmin,
            #[cfg(leaf_transmission_vpn_settings)]
            Self::TransmissionVpnSettingsSet => Domain::NetworkAdmin,
            Self::PackagesSearch => Domain::PackageProjector,
            Self::PackagesList => Domain::PackageProjector,
            Self::PackagesDetails => Domain::PackageProjector,
            #[cfg(leaf_transmission_keys)]
            Self::TransmissionKeysStatus => Domain::PackageProjector,
            #[cfg(leaf_transmission_keys_replace)]
            Self::TransmissionKeysReplace => Domain::PackageProjector,
            #[cfg(leaf_transmission_keys_rotate)]
            Self::TransmissionKeysRotate => Domain::PackageProjector,
            Self::PjDevices => Domain::PackageProjector,
            Self::PjScan => Domain::PackageProjector,
            Self::PjProducts => Domain::PackageProjector,
            Self::PjAdd => Domain::PackageProjector,
            Self::PjRemove => Domain::PackageProjector,
            Self::PjPowerRead => Domain::PackageProjector,
            Self::PjPowerSet => Domain::PackageProjector,
            Self::CarapaceRead => Domain::CoreReads,
            Self::FireSealReleaseIdentityRead => Domain::CoreReads,
            Self::CarapaceTree => Domain::CoreReads,
            #[cfg(leaf_hermes)]
            Self::HermesAlive => Domain::CoreReads,
            Self::SchemaList => Domain::CoreReads,
            Self::SchemaRead => Domain::CoreReads,
            #[cfg(leaf_network_cert_trust)]
            Self::HouseCaTrustFetch => Domain::HouseCa,
            #[cfg(leaf_network_cert_trust)]
            Self::HouseCaTrustFetchLocal => Domain::HouseCa,
            #[cfg(leaf_storage_vault_unlock)]
            Self::VaultUnlockOpen => Domain::VaultGuestsPortals,
            #[cfg(leaf_storage_vault_unlock)]
            Self::VaultAutoUnlock => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaList => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaStatus => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaValidate => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaAdmit => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaObserve => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_xenia_validate, leaf_xenia_admit, leaf_xenia__colon_id_observe, leaf_xenia__colon_id_run, leaf_xenia_remove, leaf_xenia_status, leaf_xenia_status__colon_id))]
            Self::XeniaRemove => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
            Self::CartridgeAdd => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
            Self::CartridgeList => Domain::VaultGuestsPortals,
            #[cfg(any(leaf_cartridges_admit, leaf_cartridges_list, leaf_cartridges_remove))]
            Self::CartridgeRemove => Domain::VaultGuestsPortals,
            #[cfg(leaf_portals)]
            Self::PortalRegistryList => Domain::VaultGuestsPortals,
            #[cfg(leaf_portals)]
            Self::PortalRegistryFactoryNames => Domain::VaultGuestsPortals,
            #[cfg(leaf_portals)]
            Self::PortalRegistrySet => Domain::VaultGuestsPortals,
            #[cfg(leaf_portals)]
            Self::PortalRegistryAdd => Domain::VaultGuestsPortals,
            #[cfg(leaf_portals)]
            Self::PortalRegistryRemove => Domain::VaultGuestsPortals,
            #[cfg(leaf_update_module)]
            Self::ModuleVerify => Domain::VaultGuestsPortals,
            #[cfg(leaf_update_module)]
            Self::ModuleConverge => Domain::VaultGuestsPortals,
            Self::KanbanBeatOff => Domain::Hermes,
            Self::KanbanBeatOn => Domain::Hermes,
            Self::HermesUpdateAwaitStillness => Domain::Hermes,
            Self::ModelLanePulse => Domain::Hermes,
            Self::ApplianceIdentity => Domain::Hermes,
            Self::ApplianceHealth => Domain::Hermes,
            Self::StaffLibraryList => Domain::Hermes,
            Self::StaffLibraryStatus => Domain::Hermes,
            Self::LlamaRuntimeStatus => Domain::Hermes,
            #[cfg(leaf_network_device_wifi_saved)]
            Self::WifiSaved => Domain::NetworkStatus,
            #[cfg(leaf_network_device_wifi_scan)]
            Self::WifiScan => Domain::NetworkStatus,
            #[cfg(leaf_network_device_wifi_status)]
            Self::WifiStatus => Domain::NetworkStatus,
            Self::TransmissionVpnStatus => Domain::NetworkStatus,
            #[cfg(leaf_transmission_status_look)]
            Self::TransmissionVpnLook => Domain::NetworkStatus,
            Self::NetworkNotesRead => Domain::NetworkStatus,
            Self::NetworkNotesWrite => Domain::NetworkStatus,
            Self::KeaDoorways => Domain::NetworkStatus,
            Self::KeaLeases => Domain::NetworkStatus,
            Self::KeaReservations => Domain::NetworkStatus,
            Self::UpdateCheck => Domain::HarmoniaUpdate,
            Self::UpdateNow => Domain::HarmoniaUpdate,
            Self::InteractableList => Domain::HarmoniaUpdate,
            Self::InteractableRun => Domain::HarmoniaUpdate,
            Self::InteractableSilence => Domain::HarmoniaUpdate,
            Self::InteractableUnsilence => Domain::HarmoniaUpdate,
            Self::UpdateHistory => Domain::HarmoniaUpdate,
            Self::UpdateHeadline => Domain::HarmoniaUpdate,
            Self::TabVisibilityLkgRead => Domain::TabVisibility,
            Self::TabVisibilityLkgSet => Domain::TabVisibility,
            Self::TabVisibilityLkgClear => Domain::TabVisibility,
            Self::PowerCalibrationRead => Domain::PowerCalibration,
            Self::PowerCalibrationSet => Domain::PowerCalibration,
            Self::PowerCalibrationReset => Domain::PowerCalibration,
            Self::AttendanceLimitRead => Domain::ConfigAttendanceLogs,
            Self::ModulesList => Domain::ConfigAttendanceLogs,
            Self::ConfigSet => Domain::ConfigAttendanceLogs,
            Self::ConfigPatch => Domain::ConfigAttendanceLogs,
            Self::ExousiaCheckPin | Self::ExousiaOpen => Domain::ConfigAttendanceLogs,
            Self::ExousiaTouch => Domain::ConfigAttendanceLogs,
            Self::ExousiaInvalidate => Domain::ConfigAttendanceLogs,
            Self::ExousiaValidate => Domain::ConfigAttendanceLogs,
            Self::ExousiaChangePin => Domain::ConfigAttendanceLogs,
            Self::ExousiaResetDefaultPin => Domain::ConfigAttendanceLogs,
            Self::SetPinRequiredFlag => Domain::ConfigAttendanceLogs,
            Self::ConfigPath => Domain::ConfigAttendanceLogs,
            Self::ConfigShow => Domain::ConfigAttendanceLogs,
            Self::ConfigGet => Domain::ConfigAttendanceLogs,
            Self::ExousiaPosture => Domain::ConfigAttendanceLogs,
            #[cfg(leaf_access_gate)]
            Self::GateStatus => Domain::ConfigAttendanceLogs,
            Self::PinRequiredFlag => Domain::ConfigAttendanceLogs,
            Self::SetLogLevel => Domain::ConfigAttendanceLogs,
            Self::LogClear => Domain::ConfigAttendanceLogs,
            Self::ReadLogLevel => Domain::ConfigAttendanceLogs,
            Self::ReadLogPage => Domain::ConfigAttendanceLogs,
            Self::ReadLogTail => Domain::ConfigAttendanceLogs,
            #[cfg(leaf_face_badge)]
            Self::FaceBadge => Domain::ConfigAttendanceLogs,
            #[cfg(leaf_face_meter)]
            Self::FaceMeter => Domain::ConfigAttendanceLogs,
            Self::DoorsList => Domain::ConfigAttendanceLogs,
            Self::StatsHistory => Domain::StatsPid2,
            Self::UpdateState => Domain::HarmoniaUpdate,
            Self::StatsLatest => Domain::HarmoniaUpdate,
            Self::SeatTunnels => Domain::HarmoniaUpdate,
            #[cfg(leaf_pid2)]
            Self::RoutineList => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineEnable => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineDisable => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineRelease => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineOwnerAnswer => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::UnitStart => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::UnitStop => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::UnitRestart => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleList => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleStatus => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleRegister => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleEnable => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleDisable => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleUpdate => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::ScheduleRun => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::NasSyncActuatorStatus => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineStatus => Domain::StatsPid2,
            #[cfg(leaf_pid2)]
            Self::RoutineHold => Domain::StatsPid2,
        }
    }
}

pub(super) fn command(name: &str) -> Option<NativeCommand> {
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
        #[cfg(leaf_storage_keyman_vault_evict_the_factory_skeleton_key_and_flip_the_ownership_breaker)]
        "storage/keyman-vault/evict-the-factory-skeleton-key-and-flip-the-ownership-breaker" => Some(NativeCommand::KeymanFlipBreaker),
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
        "exousia/verify" => Some(NativeCommand::ExousiaCheckPin),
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
        "appliance/hyalos-appliance-log/clear-the-appliance-log-all-or-by-kind-and-verb" => Some(NativeCommand::LogClear),
        "appliance/hyalos-appliance-log/read-the-appliance-log-level" => Some(NativeCommand::ReadLogLevel),
        "appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit" => Some(NativeCommand::ReadLogPage),
        "appliance/hyalos-appliance-log/read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok" => Some(NativeCommand::ReadLogTail),
        #[cfg(leaf_face_badge)]
        "face_badge_read" => Some(NativeCommand::FaceBadge),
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
