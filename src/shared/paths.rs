//! Logical appliance paths. Use `config::path` for rooted filesystem access;
//! host sockets, executables, and wire paths retain their absolute spelling.

pub const APPLIANCE_DIR: &str = "/etc/appliance";
pub const APPLIANCE_CONFIG: &str = "/etc/appliance/config.json";
pub const APPLIANCE_FACTORY_CONFIG: &str = "/etc/appliance/config.factory";
pub const APPLIANCE_PROFILE: &str = "/etc/appliance/profile.json";
pub const CARTRIDGES_REGISTRY: &str = "/etc/appliance/cartridges.json";
pub const RUYI_PERSPECTIVE: &str = "/etc/appliance/ruyi.json";
pub const XENIA_REGISTER: &str = "/etc/appliance/xenia.json";
pub const STATS_DB: &str = "/var/lib/caduceus/stats.sqlite3";
pub const HYALOS_DB: &str = "/var/lib/caduceus/hyalos.sqlite3";
pub const CADUCEUS_RECEIPTS: &str = "/var/lib/caduceus/receipts";
pub const CADUCEUS_BACKUPS: &str = "/var/lib/caduceus/backups";
pub const CADUCEUS_CERTS: &str = "/var/lib/caduceus/certs";
pub const STORAGE_CATEGORIES_STATE: &str = "/var/lib/caduceus/state/storage-categories.json";
pub const CADUCEUS_STATE: &str = "/var/lib/caduceus/state.json";
pub const FILE_INGRESS_SPOOL: &str = "/var/lib/caduceus/spool/file-ingress";
pub const PID2_LOCK: &str = "/var/lib/caduceus/pid2.lock";
pub const PJLINK_LEGACY_CATALOG_STEM: &str = "/var/lib/caduceus/pjlink-known-products";
pub const NETWORK_FIXTURE_DIR: &str = "/var/lib/caduceus/network";
pub const BANDWIDTH_PYTHON: &str = "/var/lib/caduceus/venv/bin/python3";
pub const HARMONIA_TRANSCRIPTS: &str = "/var/lib/caduceus/harmonia-transcripts";
pub const STAFF_SOCKET: &str = "/run/caduceus/staff.sock";
pub const AGATHODAIMON_CROSSING_SOCKET: &str = "/run/agathodaimon-crossing/agathodaimon-crossing.sock";
pub const AGATHODAIMON_CROSSING_SOCKET_LEGACY: &str = "/run/caduceus/agathodaimon-crossing.sock";
pub const HARMONIA_UPDATE_HANDOFF_LOCK: &str = "/run/caduceus/harmonia-update-now-launch.lock";
pub const SCHEMA_DIR: &str = "/opt/caduceus/source/schema";
pub const AGATHODAIMON_CROSSINGS_DIR: &str = "/usr/local/sbin/agathodaimon/crossings";
pub const XENOS_LAUNCHER: &str = "/usr/local/sbin/agathodaimon/caduceus-xenos-run";
pub const HARMONIA_BIN: &str = "/usr/local/bin/harmonia";
pub const CADUCEUS_BIN: &str = "/usr/local/bin/caduceus";
pub const CORONATIO_BIN: &str = "/usr/local/bin/coronatio";
pub const NOESIS_BIN: &str = "/usr/local/bin/noesis";
pub const REBIS_BIN: &str = "/usr/local/bin/rebis";
pub const LLAMA_SERVER_BIN: &str = "/usr/local/bin/llama-server";
pub const LLAMA_CLI_BIN: &str = "/usr/local/bin/llama-cli";
pub const HARMONIA_PROFILES_DIR: &str = "/etc/harmonia/profiles";
pub const HARMONIA_ENGINE_LOCK: &str = "/var/lib/harmonia/engine-run.lock";
pub const HARMONIA_CACHE: &str = "/var/lib/harmonia/cache";
pub const HARMONIA_ARTIFACTS: &str = "/var/lib/harmonia/artifacts";
pub const HARMONIA_RECEIPTS: &str = "/var/lib/harmonia/receipts";
pub const ARCH_GAME_SYNC_MANIFEST: &str = "/var/lib/arch-game-sync/manifest.json";
pub const HARMONIA_SYNC_MANIFEST: &str = "/var/lib/harmonia/state/homeconsole-sync-manifest.json";
pub const LOCAL_AI_RUNTIME_RECEIPT: &str = "/var/lib/harmonia/receipts/local-ai-runtime-latest/run.json";
pub const XENIA_STATE_DIR: &str = "/var/lib/xenia";
pub const CORONATIO_TABS_DIR: &str = "/var/lib/coronatio/tabs";
pub const HOMECONSOLE_SYNC_MANIFEST: &str = "/var/lib/homeconsole-sync/manifest.json";

pub const DOCS_DIR: &str = "/opt/docs/docs";
pub const ARCADIA_MODELS: &str = "/var/lib/arcadia/model-library/models";
pub const ARCADIA_DOWNLOADS: &str = "/var/lib/arcadia/model-downloads";
pub const ARCADIA_PARTIAL_DOWNLOADS: &str = "/var/lib/arcadia/model-downloads/partial";
pub const ARCADIA_CATALOG: &str = "/var/lib/arcadia/model-catalog";
pub const APPLIANCE_LOGS: &str = "/var/log/appliance";

pub(crate) fn receipt_relative(path: &str) -> Option<&str> {
    path.strip_prefix(CADUCEUS_RECEIPTS)?.strip_prefix('/')
}

pub(crate) fn schema_file(id: &str) -> String {
    format!("{SCHEMA_DIR}/{id}.json")
}

pub(crate) fn agathodaimon_crossings(profile: &str) -> String {
    format!("{AGATHODAIMON_CROSSINGS_DIR}/{profile}.json")
}
