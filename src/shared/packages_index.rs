//! Read-only Debian package catalogue, installed-package tiers, and package details.
//!
//! The index is deliberately local: it reads the apt/dpkg/AppStream files already on
//! the appliance and never asks apt to refresh or acquire package metadata.

use crate::shared::paths;
use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STATUS_PATH: &str = "/var/lib/dpkg/status";
const EXTENDED_STATES_PATH: &str = "/var/lib/apt/extended_states";
const APT_LISTS_PATH: &str = "/var/lib/apt/lists";
const SWCATALOG_YAML_PATH: &str = "/var/lib/swcatalog/yaml";
const APP_INFO_YAML_PATH: &str = "/var/lib/app-info/yaml";
const SWCATALOG_ICONS_PATH: &str = "/var/lib/swcatalog/icons";
const MAX_SEARCH_LIMIT: usize = 100;
const DEFAULT_SEARCH_LIMIT: usize = 80;
const MAX_INSTALLED_LIMIT: usize = 500;
const DEFAULT_INSTALLED_LIMIT: usize = 200;

const COMMON_SPINE: &str = "sway swaybg swayidle waybar dunst wofi fuzzel sddm sddm-theme-maldives xdg-desktop-portal xdg-desktop-portal-wlr xdg-desktop-portal-gtk xdg-desktop-portal-kde xdg-user-dirs desktop-file-utils appstream apt-config-icons pipewire wireplumber pipewire-pulse pipewire-alsa rtkit alsa-utils bluez blueman network-manager network-manager-gnome gir1.2-gtk-4.0 gir1.2-adw-1 libgtk-4-1 libadwaita-1-0 libgtk-3-bin libglib2.0-bin libnotify-bin python3-gi breeze breeze-icon-theme breeze-cursor-theme breeze-gtk-theme kde-style-breeze plasma-integration qt6-wayland kwallet6 polkit-kde-agent-1 power-profiles-daemon openssh-server openssl ca-certificates curl git sudo python3 python3-apt apt apt-utils dpkg systemd systemd-sysv systemd-timesyncd udev dbus dbus-bin dbus-user-session xwayland xfsprogs rsync util-linux procps wayvnc wl-clipboard wtype autotiling playerctl libgl1-mesa-dri mesa-vulkan-drivers libvulkan1 libva2 libva-drm2 intel-media-va-driver-non-free grub-efi-amd64 grub-pc grub2-common initramfs-tools locales zsh bash \
    at-spi2-core gir1.2-atspi-2.0 busybox atuin bat btop eza fastfetch grim slurp satty swappy kitty tailscale \
    firmware-intel-graphics firmware-amd-graphics firmware-iwlwifi firmware-realtek firmware-mediatek \
    intel-microcode amd64-microcode \
    console-setup dosfstools gdisk installation-report laptop-detect libfdisk1 libfuse2t64 \
    libtext-iconv-perl linux-image-amd64 make micro os-prober python3-pip python3-venv shim-signed \
    systemd-cryptsetup task-english task-laptop tasksel zsh-autosuggestions zsh-syntax-highlighting \
    systemd-resolved eatmydata pulseaudio-utils zoxide";
// These factory packages are shared by HomeTV and HomeSI, but not by Specula.
// List explicitly shipped QML modules by name; required dependencies enter through spine_closure.
const HOMETV_HOMESI_SPINE: &str = "nftables avahi-daemon fonts-dejavu-core fonts-noto-core fonts-noto-cjk fonts-noto-color-emoji \
    golang-go qml6-module-org-kde-coreaddons qml6-module-org-kde-desktop \
    7zip ark brightnessctl chromium cliphist cryptsetup cups cups-filters cups-pk-helper dbus-x11 \
    dolphin efibootmgr exfatprogs ffmpegthumbs fonts-cantarell fonts-crosextra-caladea \
    fonts-crosextra-carlito fonts-dejavu fonts-liberation fonts-liberation2 fonts-noto fonts-noto-extra \
    fzf ghostscript gnome-disk-utility gwenview hunspell hunspell-en-us hyphen-en-us jq kate kcalc \
    kdegraphics-thumbnailers kimageformat6-plugins kio-extras konsole libheif1 libnss-mdns \
    libreoffice-calc libreoffice-impress libreoffice-kf6 libreoffice-style-breeze libreoffice-writer \
    mesa-va-drivers mpv mythes-en-us ntfs-3g okular okular-extra-backends pavucontrol plasma-systemmonitor \
    qt6-image-formats-plugins qt6-svg-plugins smartmontools swaylock system-config-printer tmux \
    unrar-free unzip usbmuxd usbutils x11-utils x11-xserver-utils zip zstd";
const HOMETV_SPINE: &str = "moonlight-qt libreoffice-gtk3 fonts-font-awesome vulkan-tools vainfo foot ripgrep fd-find \
    nano less p7zip-full lvm2 dmidecode pciutils lshw ethtool iproute2 iputils-ping dnsutils net-tools wget \
    gnupg openssh-client avahi-utils chrony zram-tools";
const HOMESI_SPINE: &str = "nginx wsdd2 python3-yaml fontconfig \
    sunshine build-essential cargo gcc rustc xfce4-panel xfce4-settings xfce4-terminal xfdesktop4 xfwm4";

static CATALOG: OnceLock<RwLock<Option<CachedCatalog>>> = OnceLock::new();
static CATALOG_BUILD: Mutex<CatalogBuildState> = Mutex::new(CatalogBuildState {
    in_flight: false,
    checked_at: None,
});
static CATALOG_READY: Condvar = Condvar::new();
const FINGERPRINT_TTL: Duration = Duration::from_secs(3);

struct CatalogBuildState {
    in_flight: bool,
    checked_at: Option<Instant>,
}

struct CatalogBuildClaim;

impl Drop for CatalogBuildClaim {
    fn drop(&mut self) {
        let mut state = CATALOG_BUILD.lock().unwrap_or_else(|err| err.into_inner());
        state.in_flight = false;
        CATALOG_READY.notify_all();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FingerprintEntry {
    path: String,
    exists: bool,
    size: u64,
    modified_ns: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint(Vec<FingerprintEntry>);

struct CachedCatalog {
    fingerprint: Fingerprint,
    catalog: Arc<Catalog>,
}

#[derive(Clone)]
struct TranslationOffset {
    path: PathBuf,
    offset: u64,
    compressed: bool,
    description_md5: String,
}

#[derive(Clone, Default)]
struct InstalledState {
    status: String,
    version: String,
    installed_size_kb: u64,
    section: String,
    priority: String,
    essential: bool,
    protected_field: bool,
    important: bool,
    pre_depends: String,
    depends: String,
    provides: String,
    architecture: String,
    multi_arch: String,
}

type InstalledStates = HashMap<String, Vec<InstalledState>>;

impl InstalledState {
    fn is_installed(&self) -> bool {
        self.status.split_whitespace().last() == Some("installed")
    }

    fn is_config_only(&self) -> bool {
        self.status.split_whitespace().last() == Some("config-files")
            && self.status.split_whitespace().next() == Some("deinstall")
    }
}

#[derive(Clone, Default)]
struct AppStreamData {
    app_type: String,
    appstream_origin: Option<String>,
    display_name: String,
    summary: String,
    keywords: Vec<String>,
    desktop_id: Option<String>,
    cached_icon: Option<String>,
    stock_icon: Option<String>,
}

#[derive(Clone)]
struct Package {
    name: String,
    candidate_version: String,
    section: String,
    priority: String,
    source_primary: bool,
    architecture: String,
    origin: String,
    appstream_origin: Option<String>,
    homepage: Option<String>,
    description_md5: String,
    depends: Vec<String>,
    installed_size_kb: u64,
    download_size_bytes: u64,
    available: bool,
    status: String,
    status_version: String,
    installed_version: Option<String>,
    app_type: String,
    display_name: String,
    summary: String,
    desktop_id: Option<String>,
    cached_icon: Option<String>,
    icon_name: Option<String>,
    is_app: bool,
    protected: bool,
    protected_reason: Option<String>,
    tier: String,
    lower_name: String,
    lower_display_name: String,
    name_mask: u128,
    display_mask: u128,
    lower_synopsis: String,
    lower_summary: String,
    lower_keywords: String,
}

struct Catalog {
    icons: IconIndex,
    packages: Vec<Package>,
    search_masks: Vec<u128>,
    by_name: HashMap<String, usize>,
    required_by: HashMap<String, Vec<String>>,
    translations: HashMap<String, Vec<TranslationOffset>>,
    counts: TierCounts,
    orphans_reclaim_kb: u64,
    interrupted_dpkg: bool,
    appstream_available: bool,
    age_seconds: Option<u64>,
    total_available: usize,
}

#[derive(Default)]
struct TierCounts {
    user: usize,
    orphans: usize,
    configs: usize,
    core: usize,
}

#[derive(Clone)]
struct Candidate {
    name: String,
    version: String,
    section: String,
    priority: String,
    source: String,
    architecture: String,
    origin: String,
    homepage: Option<String>,
    synopsis: String,
    description_md5: String,
    essential: bool,
    protected: bool,
    important: bool,
    depends: String,
    installed_size_kb: u64,
    download_size_bytes: u64,
}

fn cache_lock() -> &'static RwLock<Option<CachedCatalog>> {
    CATALOG.get_or_init(|| RwLock::new(None))
}

fn mtime_ns(metadata: &Metadata) -> u128 {
    metadata
        .modified()
        .ok()
        .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |value| value.as_nanos())
}

fn add_fingerprint_entry(entries: &mut Vec<FingerprintEntry>, path: &Path) {
    match fs::metadata(path) {
        Ok(metadata) => entries.push(FingerprintEntry {
            path: path.to_string_lossy().into_owned(),
            exists: true,
            size: metadata.len(),
            modified_ns: mtime_ns(&metadata),
        }),
        Err(_) => entries.push(FingerprintEntry {
            path: path.to_string_lossy().into_owned(),
            exists: false,
            size: 0,
            modified_ns: 0,
        }),
    }
}

fn fingerprint() -> Fingerprint {
    let mut entries = Vec::new();
    for path in [
        STATUS_PATH,
        EXTENDED_STATES_PATH,
        APT_LISTS_PATH,
        SWCATALOG_YAML_PATH,
        SWCATALOG_ICONS_PATH,
        APP_INFO_YAML_PATH,
        paths::APPLIANCE_PROFILE,
        "/var/lib/dpkg/updates",
    ] {
        add_fingerprint_entry(&mut entries, Path::new(path));
    }
    for root in [
        APT_LISTS_PATH,
        SWCATALOG_YAML_PATH,
        APP_INFO_YAML_PATH,
        "/var/lib/dpkg/updates",
    ] {
        let path = Path::new(root);
        let Ok(read_dir) = fs::read_dir(path) else {
            continue;
        };
        let mut children: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|child| child.is_file())
            .collect();
        children.sort();
        for child in children {
            add_fingerprint_entry(&mut entries, &child);
        }
    }
    if let Ok(origins) = fs::read_dir(SWCATALOG_ICONS_PATH) {
        let mut origins: Vec<_> = origins.flatten().map(|entry| entry.path()).collect();
        origins.sort();
        for origin in origins {
            for size in ["64x64", "48x48"] {
                add_fingerprint_entry(&mut entries, &origin.join(size));
            }
        }
    }
    Fingerprint(entries)
}

fn get_catalog() -> Result<Arc<Catalog>, ()> {
    let mut state = CATALOG_BUILD.lock().unwrap_or_else(|err| err.into_inner());
    loop {
        {
            let cached = cache_lock().read().unwrap_or_else(|err| err.into_inner());
            if let Some(cached) = cached.as_ref() {
                if state.in_flight || state.checked_at.is_some_and(|at| at.elapsed() < FINGERPRINT_TTL) {
                    return Ok(Arc::clone(&cached.catalog));
                }
            }
        }
        if !state.in_flight {
            state.in_flight = true;
            break;
        }
        state = CATALOG_READY.wait(state).unwrap_or_else(|err| err.into_inner());
    }
    drop(state);
    let _claim = CatalogBuildClaim;
    let checked_at = Instant::now();
    let wanted = fingerprint();
    let current = {
        let cached = cache_lock().read().unwrap_or_else(|err| err.into_inner());
        cached.as_ref().filter(|entry| entry.fingerprint == wanted)
            .map(|entry| Arc::clone(&entry.catalog))
    };
    let catalog = match current {
        Some(catalog) => catalog,
        None => {
            let catalog = Arc::new(build_catalog()?);
            let old = cache_lock().write().unwrap_or_else(|err| err.into_inner())
                .replace(CachedCatalog { fingerprint: wanted, catalog: Arc::clone(&catalog) });
            drop(old);
            catalog
        }
    };
    CATALOG_BUILD.lock().unwrap_or_else(|err| err.into_inner()).checked_at = Some(checked_at);
    Ok(catalog)
}

fn open_text_reader(path: &Path) -> io::Result<Box<dyn BufRead>> {
    let file = File::open(path)?;
    if path.extension().and_then(|ext| ext.to_str()) == Some("gz") {
        Ok(Box::new(BufReader::new(GzDecoder::new(file))))
    } else {
        Ok(Box::new(BufReader::new(file)))
    }
}

fn visit_control_paragraphs<R: BufRead>(
    mut reader: R,
    mut visit: impl FnMut(HashMap<String, String>),
) -> io::Result<()> {
    let mut fields = HashMap::new();
    let mut active = String::new();
    let mut buffer = String::new();
    loop {
        buffer.clear();
        if reader.read_line(&mut buffer)? == 0 {
            break;
        }
        let line = buffer.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            if !fields.is_empty() {
                visit(std::mem::take(&mut fields));
            }
            active.clear();
        } else if line.starts_with([' ', '\t']) {
            if !active.is_empty() {
                if let Some(value) = fields.get_mut(&active) {
                    value.push('\n');
                    value.push_str(line.trim_start_matches([' ', '\t']));
                }
            }
        } else if let Some((key, value)) = line.split_once(':') {
            active = key.trim().to_owned();
            fields.insert(active.clone(), value.trim_start().to_owned());
        }
    }
    if !fields.is_empty() {
        visit(fields);
    }
    Ok(())
}

fn text_field(fields: &HashMap<String, String>, key: &str) -> String {
    fields.get(key).cloned().unwrap_or_default()
}

fn bool_yes(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("yes")
}

fn first_line(value: &str) -> String {
    value.lines().next().unwrap_or_default().trim().to_owned()
}

fn parse_candidate(fields: &HashMap<String, String>, path: &Path) -> Option<Candidate> {
    let name = text_field(fields, "Package");
    let version = text_field(fields, "Version");
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let source_value = text_field(fields, "Source");
    let source = source_value
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    let origin = text_field(fields, "Origin");
    Some(Candidate {
        name,
        version,
        section: text_field(fields, "Section"),
        priority: text_field(fields, "Priority"),
        source,
        architecture: text_field(fields, "Architecture"),
        origin: if origin.is_empty() {
            infer_origin(path)
        } else {
            origin
        },
        homepage: fields
            .get("Homepage")
            .filter(|value| !value.trim().is_empty())
            .cloned(),
        synopsis: first_line(&text_field(fields, "Description")),
        description_md5: text_field(fields, "Description-md5"),
        essential: bool_yes(&text_field(fields, "Essential")),
        protected: bool_yes(&text_field(fields, "Protected")),
        important: bool_yes(&text_field(fields, "Important")),
        depends: text_field(fields, "Depends"),
        installed_size_kb: text_field(fields, "Installed-Size").parse().unwrap_or(0),
        download_size_bytes: text_field(fields, "Size").parse().unwrap_or(0),
    })
}

fn infer_origin(path: &Path) -> String {
    let text = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if text.contains("debian") {
        return "debian".to_owned();
    }
    if text.contains("ubuntu") {
        return "ubuntu".to_owned();
    }
    let host = text.split('_').next().unwrap_or_default();
    let host = host.strip_prefix("archive.").unwrap_or(host);
    if host.is_empty() {
        "unknown".to_owned()
    } else {
        host.to_owned()
    }
}

fn version_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (left_epoch, left_rest) = split_epoch(left);
    let (right_epoch, right_rest) = split_epoch(right);
    match numeric_string_cmp(left_epoch, right_epoch) {
        Ordering::Equal => {}
        other => return other,
    }
    let (left_upstream, left_revision) = split_revision(left_rest);
    let (right_upstream, right_revision) = split_revision(right_rest);
    match verrevcmp(left_upstream, right_upstream) {
        Ordering::Equal => verrevcmp(left_revision, right_revision),
        other => other,
    }
}

fn split_epoch(version: &str) -> (&str, &str) {
    if let Some((epoch, rest)) = version.split_once(':') {
        if !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit()) {
            return (epoch, rest);
        }
    }
    ("0", version)
}

fn split_revision(version: &str) -> (&str, &str) {
    version
        .rsplit_once('-')
        .map_or((version, "0"), |(upstream, revision)| (upstream, revision))
}

fn numeric_string_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn order_non_digit(byte: Option<u8>) -> i32 {
    match byte {
        Some(b'~') => -1,
        None => 0,
        Some(byte) if byte.is_ascii_digit() => 0,
        Some(byte) if byte.is_ascii_alphabetic() => i32::from(byte),
        Some(byte) => i32::from(byte) + 256,
    }
}

// dpkg's verrevcmp: tilde precedes even end-of-string, then letters, then punctuation.
fn verrevcmp(left: &str, right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let a = left.as_bytes();
    let b = right.as_bytes();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = a.get(i).copied();
            let bc = b.get(j).copied();
            let ordering = order_non_digit(ac).cmp(&order_non_digit(bc));
            if ordering != Ordering::Equal {
                return ordering;
            }
            if ac.is_some_and(|c| !c.is_ascii_digit()) {
                i += 1;
            }
            if bc.is_some_and(|c| !c.is_ascii_digit()) {
                j += 1;
            }
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        let left_start = i;
        let right_start = j;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let left_len = i - left_start;
        let right_len = j - right_start;
        match left_len.cmp(&right_len) {
            Ordering::Equal => {
                let ordering = a[left_start..i].cmp(&b[right_start..j]);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            other => return other,
        }
    }
    Ordering::Equal
}

fn read_candidates() -> HashMap<String, Candidate> {
    let mut paths = Vec::new();
    if let Ok(read_dir) = fs::read_dir(APT_LISTS_PATH) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let filename = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if filename.contains("_Packages")
                && (filename.ends_with("_Packages") || filename.ends_with("_Packages.gz"))
            {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut candidates: HashMap<String, Candidate> = HashMap::new();
    for path in paths {
        let Ok(reader) = open_text_reader(&path) else {
            continue;
        };
        let _ = visit_control_paragraphs(reader, |fields| {
            let Some(candidate) = parse_candidate(&fields, &path) else {
                return;
            };
            let replace = candidates
                .get(&candidate.name)
                .is_none_or(|old| version_cmp(&candidate.version, &old.version).is_gt());
            if replace {
                candidates.insert(candidate.name.clone(), candidate);
            }
        });
    }
    candidates
}

fn read_installed_states() -> (InstalledStates, bool) {
    let Ok(reader) = File::open(STATUS_PATH).map(BufReader::new) else {
        return (HashMap::new(), false);
    };
    let mut states = InstalledStates::new();
    let mut interrupted = false;
    if visit_control_paragraphs(reader, |fields| {
        let name = text_field(&fields, "Package");
        if name.is_empty() {
            return;
        }
        let state = InstalledState {
            status: text_field(&fields, "Status"),
            version: text_field(&fields, "Version"),
            installed_size_kb: text_field(&fields, "Installed-Size").parse().unwrap_or(0),
            section: text_field(&fields, "Section"),
            priority: text_field(&fields, "Priority"),
            essential: bool_yes(&text_field(&fields, "Essential")),
            protected_field: bool_yes(&text_field(&fields, "Protected")),
            important: bool_yes(&text_field(&fields, "Important")),
            pre_depends: text_field(&fields, "Pre-Depends"),
            depends: text_field(&fields, "Depends"),
            provides: text_field(&fields, "Provides"),
            architecture: text_field(&fields, "Architecture"),
            multi_arch: text_field(&fields, "Multi-Arch"),
        };
        let actual = state.status.split_whitespace().last().unwrap_or_default();
        if matches!(
            actual,
            "half-installed"
                | "half-configured"
                | "unpacked"
                | "triggers-awaited"
                | "triggers-pending"
        ) {
            interrupted = true;
        }
        states.entry(name).or_default().push(state);
    })
    .is_err()
    {
        return (HashMap::new(), false);
    }
    if let Ok(updates) = fs::read_dir("/var/lib/dpkg/updates") {
        interrupted |= updates.flatten().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
        });
    }
    (states, interrupted)
}

fn read_auto_installed() -> HashSet<String> {
    let Ok(file) = File::open(EXTENDED_STATES_PATH) else {
        return HashSet::new();
    };
    let mut names = HashSet::new();
    let _ = visit_control_paragraphs(BufReader::new(file), |fields| {
        if text_field(&fields, "Auto-Installed").trim() == "1" {
            let name = text_field(&fields, "Package");
            if !name.is_empty() {
                names.insert(name);
            }
        }
    });
    names
}

fn parse_appstream_file(path: &Path, output: &mut HashMap<String, AppStreamData>) {
    let Ok(reader) = open_text_reader(path) else {
        return;
    };
    let mut current = AppStreamData::default();
    let mut package = String::new();
    let mut file_origin: Option<String> = None;
    let mut group = String::new();
    let mut icon_subgroup = String::new();
    let mut in_keywords = false;
    let mut in_cached = false;
    let mut in_desktop_id = false;
    let mut finish = |package: &mut String, current: &mut AppStreamData| {
        if !package.is_empty() {
            let entry = output.entry(package.clone()).or_default();
            if current.appstream_origin.is_some() {
                entry.appstream_origin = current.appstream_origin.clone();
            }
            if !current.app_type.is_empty() {
                entry.app_type = current.app_type.clone();
            }
            if !current.display_name.is_empty() {
                entry.display_name = current.display_name.clone();
            }
            if !current.summary.is_empty() {
                entry.summary = current.summary.clone();
            }
            if !current.keywords.is_empty() {
                entry.keywords = current.keywords.clone();
            }
            if current.desktop_id.is_some() {
                entry.desktop_id = current.desktop_id.clone();
            }
            if current.cached_icon.is_some() {
                entry.cached_icon = current.cached_icon.clone();
            }
            if current.stock_icon.is_some() {
                entry.stock_icon = current.stock_icon.clone();
            }
        }
        *package = String::new();
        *current = AppStreamData::default();
    };
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed == "---" {
            finish(&mut package, &mut current);
            group.clear();
            icon_subgroup.clear();
            in_keywords = false;
            in_cached = false;
            in_desktop_id = false;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            let Some((key, raw)) = trimmed.split_once(':') else {
                continue;
            };
            let value = raw.trim().trim_matches(['\'', '"']).to_owned();
            group.clear();
            in_keywords = false;
            in_cached = false;
            in_desktop_id = false;
            match key.trim() {
                "Origin" if package.is_empty() => file_origin = nonempty(value),
                "Type" => current.app_type = value,
                "Package" => {
                    current.appstream_origin = file_origin.clone();
                    package = value
                        .split(',')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                }
                "Name.C" => current.display_name = value,
                "Summary.C" => current.summary = value,
                "Keywords.C" => current.keywords = parse_inline_list(&value),
                "Launchable.desktop-id" => current.desktop_id = nonempty(value),
                "Icon.stock" => current.stock_icon = nonempty(value),
                "Icon.cached" => current.cached_icon = nonempty(value),
                "Name" | "Summary" | "Keywords" | "Launchable" | "Icon" => {
                    group = key.trim().to_owned()
                }
                _ => {}
            }
        } else {
            if let Some(item) = trimmed.strip_prefix('-') {
                let item = item.trim();
                if group == "Icon" && in_cached && icon_subgroup == "cached" {
                    if let Some(("name", value)) = item.split_once(':') {
                        if current.cached_icon.is_none() {
                            current.cached_icon = nonempty(clean_yaml_scalar(value));
                        }
                    }
                } else if group == "Keywords" && in_keywords {
                    if let Some(value) = nonempty(clean_yaml_scalar(item)) {
                        current.keywords.push(value);
                    }
                } else if group == "Launchable" && in_desktop_id && current.desktop_id.is_none() {
                    current.desktop_id = nonempty(clean_yaml_scalar(item));
                }
                continue;
            }
            let Some((key, raw)) = trimmed.split_once(':') else {
                continue;
            };
            let value = clean_yaml_scalar(raw.trim());
            if indent == 2 {
                if group == "Icon" {
                    in_cached = false;
                    icon_subgroup.clear();
                }
                if group == "Keywords" {
                    in_keywords = false;
                }
                if group == "Launchable" {
                    in_desktop_id = false;
                }
            }
            match (group.as_str(), key.trim()) {
                ("Name", "C") => current.display_name = value,
                ("Summary", "C") => current.summary = value,
                ("Keywords", "C") if indent == 2 => {
                    in_keywords = true;
                    if !value.is_empty() {
                        current.keywords.extend(parse_inline_list(&value));
                    }
                }
                ("Launchable", "desktop-id") if indent == 2 => {
                    if current.desktop_id.is_none() {
                        current.desktop_id = nonempty(value);
                    }
                    in_desktop_id = true;
                }
                ("Icon", "cached") if indent == 2 => {
                    icon_subgroup = "cached".to_owned();
                    in_cached = true;
                }
                ("Icon", "stock") if indent == 2 => current.stock_icon = nonempty(value),
                _ => {}
            }
        }
    }
    finish(&mut package, &mut current);
}

fn clean_yaml_scalar(raw: &str) -> String {
    raw.trim().trim_matches(['\'', '"']).trim().to_owned()
}

fn parse_inline_list(value: &str) -> Vec<String> {
    let value = value.trim().trim_start_matches('[').trim_end_matches(']');
    value
        .split(',')
        .map(clean_yaml_scalar)
        .filter(|part| !part.is_empty())
        .collect()
}

fn nonempty(value: String) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.trim().to_owned())
}

fn read_appstream() -> (HashMap<String, AppStreamData>, bool) {
    let primary = Path::new(SWCATALOG_YAML_PATH);
    let mut paths = appstream_paths(primary);
    if paths.is_empty() && primary != Path::new(APP_INFO_YAML_PATH) {
        paths = appstream_paths(Path::new(APP_INFO_YAML_PATH));
    }
    paths.sort();
    let available = !paths.is_empty();
    let mut output = HashMap::new();
    for path in paths {
        parse_appstream_file(&path, &mut output);
    }
    (output, available)
}

fn appstream_paths(root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(read_dir) = fs::read_dir(root) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default();
            if path.is_file()
                && (name.ends_with(".yml.gz")
                    || name.ends_with(".yaml.gz")
                    || name.ends_with(".yml")
                    || name.ends_with(".yaml"))
            {
                paths.push(path);
            }
        }
    }
    paths
}

fn read_translations() -> HashMap<String, Vec<TranslationOffset>> {
    let mut paths = Vec::new();
    if let Ok(read_dir) = fs::read_dir(APT_LISTS_PATH) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            let filename = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if path.is_file()
                && filename.contains("_Translation-en")
                && (filename.ends_with("_Translation-en")
                    || filename.ends_with("_Translation-en.gz"))
            {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut offsets: HashMap<String, Vec<TranslationOffset>> = HashMap::new();
    for path in paths {
        let Ok(mut reader) = open_text_reader(&path) else {
            continue;
        };
        let compressed = path.extension().and_then(|ext| ext.to_str()) == Some("gz");
        let mut position = 0_u64;
        let mut paragraph_start = 0_u64;
        let mut package = None::<String>;
        let mut description_md5 = String::new();
        let mut has_description = false;
        let mut line = Vec::new();
        loop {
            line.clear();
            let Ok(read) = reader.read_until(b'\n', &mut line) else {
                break;
            };
            if read == 0 {
                break;
            }
            let start = position;
            position = position.saturating_add(read as u64);
            let clean = line.strip_suffix(b"\n").unwrap_or(&line);
            let clean = clean.strip_suffix(b"\r").unwrap_or(clean);
            if clean.is_empty() {
                if has_description {
                    if let Some(name) = package.take() {
                        offsets.entry(name).or_default().push(TranslationOffset {
                            path: path.clone(),
                            offset: paragraph_start,
                            compressed,
                            description_md5: std::mem::take(&mut description_md5),
                        });
                    }
                }
                package = None;
                description_md5.clear();
                has_description = false;
                paragraph_start = position;
            } else if !clean.starts_with(b" ") && !clean.starts_with(b"\t") {
                let text = String::from_utf8_lossy(clean);
                if let Some((key, value)) = text.split_once(':') {
                    if key == "Package" {
                        package = Some(value.trim().to_owned());
                    }
                    if key == "Description-md5" {
                        description_md5 = value.trim().to_owned();
                    }
                    if key == "Description-en" {
                        has_description = true;
                    }
                }
            }
            if start == 0 {
                paragraph_start = 0;
            }
        }
        if has_description {
            if let Some(name) = package.take() {
                offsets.entry(name).or_default().push(TranslationOffset {
                    path: path.clone(),
                    offset: paragraph_start,
                    compressed,
                    description_md5,
                });
            }
        }
    }
    offsets
}

fn read_translation(offset: &TranslationOffset) -> Option<String> {
    let mut reader: Box<dyn BufRead> = if offset.compressed {
        open_text_reader(&offset.path).ok()?
    } else {
        let mut file = File::open(&offset.path).ok()?;
        file.seek(SeekFrom::Start(offset.offset)).ok()?;
        Box::new(BufReader::new(file))
    };
    if offset.compressed && offset.offset > 0 {
        let mut skip = (&mut reader).take(offset.offset);
        io::copy(&mut skip, &mut io::sink()).ok()?;
    }
    let mut description = String::new();
    let mut in_description = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        let count = reader.read_until(b'\n', &mut line).ok()?;
        if count == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        let trimmed_line = text.trim_end_matches(['\r', '\n']);
        if trimmed_line.is_empty() {
            break;
        }
        if trimmed_line.starts_with([' ', '\t']) {
            if in_description {
                let part = trimmed_line.trim_start_matches([' ', '\t']);
                if part == "." {
                    description.push('\n');
                } else {
                    if !description.is_empty() && !description.ends_with('\n') {
                        description.push('\n');
                    }
                    description.push_str(part);
                }
            }
        } else if let Some((key, value)) = trimmed_line.split_once(':') {
            in_description = key == "Description-en";
            if in_description {
                description.push_str(value.trim_start());
            }
        }
    }
    Some(description.trim().to_owned())
}

fn read_profile() -> String {
    let Ok(text) = fs::read_to_string(paths::APPLIANCE_PROFILE) else {
        return String::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return String::new();
    };
    for pointer in [
        "/profile",
        "/name",
        "/id",
        "/appliance/profile",
        "/identity/profile",
    ] {
        if let Some(profile) = value
            .pointer(pointer)
            .and_then(Value::as_str)
            .filter(|profile| !profile.is_empty())
        {
            return profile.to_ascii_lowercase();
        }
    }
    String::new()
}

fn spine_set(profile: &str) -> HashSet<&'static str> {
    let mut set: HashSet<&'static str> = HashSet::new();
    if matches!(profile, "hometv" | "homesi" | "specula") {
        set.extend(COMMON_SPINE.split_ascii_whitespace());
    }
    if matches!(profile, "hometv" | "homesi") {
        set.extend(HOMETV_HOMESI_SPINE.split_ascii_whitespace());
    }
    match profile {
        "hometv" => set.extend(HOMETV_SPINE.split_ascii_whitespace()),
        "homesi" => set.extend(HOMESI_SPINE.split_ascii_whitespace()),
        _ => {}
    }
    set
}

fn running_kernel_package() -> Option<String> {
    let value = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()?
        .trim()
        .to_owned();
    (!value.is_empty()).then(|| format!("linux-image-{value}"))
}

fn protection(
    state: Option<&InstalledState>,
    candidate: Option<&Candidate>,
    name: &str,
    spine: &HashSet<&str>,
    kernel: Option<&str>,
) -> (Option<&'static str>, bool) {
    let priority = candidate
        .map(|value| value.priority.as_str())
        .filter(|value| !value.is_empty())
        .or_else(|| state.map(|value| value.priority.as_str()))
        .unwrap_or("");
    let essential = state.is_some_and(|value| value.essential)
        || candidate.is_some_and(|value| value.essential);
    let protected_field = state.is_some_and(|value| value.protected_field)
        || candidate.is_some_and(|value| value.protected);
    let important_field = state.is_some_and(|value| value.important)
        || candidate.is_some_and(|value| value.important);
    let core_priority = ["required", "important", "standard"]
        .iter()
        .any(|value| priority.eq_ignore_ascii_case(value));
    let reason = if essential {
        Some("essential")
    } else if protected_field {
        Some("protected")
    } else if important_field {
        Some("important")
    } else if priority.eq_ignore_ascii_case("required")
        || state.is_some_and(|value| value.priority.eq_ignore_ascii_case("required"))
    {
        Some("priority-required")
    } else if kernel == Some(name) {
        Some("running-kernel")
    } else if spine.contains(name) {
        Some("os-desktop-spine")
    } else {
        None
    };
    let core = reason.is_some() || core_priority;
    (reason, core)
}

fn dependency_name(token: &str) -> &str {
    let end = token
        .find(|ch: char| {
            !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '+' | '.' | '-'))
        })
        .unwrap_or(token.len());
    &token[..end]
}

fn parse_dependency_names(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for alternative in raw.split([',', '|']) {
        let name = dependency_name(alternative.trim_start());
        if !name.is_empty() && !result.iter().any(|existing| existing == name) {
            result.push(name.to_owned());
        }
    }
    result
}

fn version_constraint(clause: &str) -> Option<(&str, &str)> {
    let (_, rest) = clause.split_once('(')?;
    let (constraint, _) = rest.split_once(')')?;
    let constraint = constraint.trim();
    let end = constraint.find(|ch| !matches!(ch, '<' | '=' | '>'))?;
    let (op, version) = constraint.split_at(end);
    Some((op, version.trim()))
}

fn satisfies_version(constraint: Option<(&str, &str)>, version: Option<&str>) -> bool {
    let Some((op, required)) = constraint else {
        return true;
    };
    let Some(order) = version.map(|version| version_cmp(version, required)) else {
        return false;
    };
    match op {
        "<<" => order.is_lt(),
        "<=" => order.is_le(),
        "=" => order.is_eq(),
        ">=" => order.is_ge(),
        ">>" => order.is_gt(),
        _ => false,
    }
}

fn native_debian_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "x86" => "i386",
        "aarch64" => "arm64",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64el",
        arch => arch,
    }
}

fn package_arch(state: &InstalledState) -> &str {
    match state.architecture.as_str() {
        "all" | "" => native_debian_arch(),
        arch => arch,
    }
}

fn installed_satisfiers<'a>(
    clause: &str,
    parent_arch: &str,
    installed: &'a InstalledStates,
    providers: &HashMap<&str, Vec<Provider<'a>>>,
    matches: &mut Vec<(&'a str, &'a InstalledState)>,
) {
    let name = dependency_name(clause);
    if name.is_empty() {
        return;
    }
    let qualifier = clause[name.len()..].strip_prefix(':').and_then(|tail| {
        tail.split(|ch: char| ch.is_whitespace() || ch == '(').next()
    });
    let constraint = version_constraint(clause);
    let eligible = |target: &InstalledState, version| {
        let arch = package_arch(target);
        let matches_arch = match qualifier {
            Some("any") => target.multi_arch == "allowed",
            Some("native") => arch == native_debian_arch(),
            Some(required) => arch == required,
            None => arch == parent_arch || target.multi_arch == "foreign",
        };
        matches_arch && satisfies_version(constraint, version)
    };
    if let Some((package, variants)) = installed.get_key_value(name) {
        if let Some(target) = variants
            .iter()
            .filter(|target| target.is_installed() && eligible(target, Some(&target.version)))
            .min_by_key(|target| {
                let arch = package_arch(target);
                (arch != parent_arch, arch != native_debian_arch(), arch)
            })
        {
            matches.push((package, target));
            return;
        }
    }
    if let Some(options) = providers.get(name) {
        // A virtual name has no recorded provider binding in dpkg status.
        matches.extend(options.iter().filter_map(|&(package, target, version)| {
            eligible(target, version).then_some((package, target))
        }));
    }
}

type Provider<'a> = (&'a str, &'a InstalledState, Option<&'a str>);

fn spine_closure<'a>(
    installed: &'a InstalledStates,
    candidates: &HashMap<String, Candidate>,
    spine: &HashSet<&str>,
    kernel: Option<&str>,
) -> HashMap<&'a str, &'static str> {
    let mut protected = HashMap::new();
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    let mut providers: HashMap<&str, Vec<Provider<'a>>> = HashMap::new();
    for (name, variants) in installed {
        for state in variants.iter().filter(|state| state.is_installed()) {
            let entry = (name.as_str(), state);
            if let (Some(reason), _) = protection(Some(state), candidates.get(name), name, spine, kernel)
            {
                protected.insert(entry.0, reason);
                if seen.insert((entry.0, state.architecture.as_str())) {
                    pending.push(state);
                }
            }
            for clause in state.provides.split(',').map(str::trim) {
                let alias = dependency_name(clause);
                if !alias.is_empty() {
                    let version = version_constraint(clause)
                        .filter(|(op, _)| *op == "=")
                        .map(|(_, version)| version);
                    providers
                        .entry(alias)
                        .or_default()
                        .push((entry.0, state, version));
                }
            }
        }
    }

    let mut matches = Vec::new();
    while let Some(state) = pending.pop() {
        // A comma starts a new required group. Within each group, take the first
        // installed satisfiable term, not every package named after a pipe.
        for group in [&state.pre_depends, &state.depends]
            .into_iter()
            .flat_map(|raw| raw.split(','))
        {
            for clause in group.split('|').map(str::trim) {
                installed_satisfiers(clause, package_arch(state), installed, &providers, &mut matches);
                if !matches.is_empty() {
                    break;
                }
            }
            for (package, target) in matches.drain(..) {
                if seen.insert((package, target.architecture.as_str())) {
                    protected.entry(package).or_insert("os-spine-dependency");
                    pending.push(target);
                }
            }
        }
    }
    protected
}

fn run_read_only_autoremove() -> HashSet<String> {
    let mut command = Command::new("apt-get");
    command.args(["-s", "autoremove"]).env("LC_ALL", "C").env("DEBIAN_FRONTEND", "noninteractive");
    let Ok(output) = super::command::capture_sync(&mut command, None,
        Instant::now() + Duration::from_secs(30), 16 * 1024 * 1024, 0) else {
        return HashSet::new();
    };
    let mut output = output.stdout.as_slice();
    let mut names = HashSet::new();
    let mut line = String::new();
    loop {
        line.clear();
        match output.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if let Some(rest) = line.strip_prefix("Remv ") {
                    let raw = rest.split_whitespace().next().unwrap_or_default();
                    let name = raw.split(':').next().unwrap_or(raw);
                    if !name.is_empty() {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

fn desktop_infos(installed: &InstalledStates) -> HashMap<String, (String, String, String, Option<String>)> {
    let mut owners: HashMap<String, String> = HashMap::new();
    if let Ok(read_dir) = fs::read_dir("/var/lib/dpkg/info") {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("list") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or_default();
            let package = stem.split(':').next().unwrap_or(stem);
            if !installed
                .get(package)
                .is_some_and(|states| states.iter().any(InstalledState::is_installed))
            {
                continue;
            }
            let Ok(file) = File::open(&path) else { continue };
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if line.starts_with("/usr/share/applications/") && line.ends_with(".desktop") {
                    owners.entry(line).or_insert_with(|| package.to_owned());
                }
            }
        }
    }
    let mut result = HashMap::new();
    let Ok(read_dir) = fs::read_dir("/usr/share/applications") else {
        return result;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("desktop") {
            continue;
        }
        let full = path.to_string_lossy().into_owned();
        let Some(package) = owners.get(&full) else {
            continue;
        };
        if !installed
            .get(package)
            .is_some_and(|states| states.iter().any(InstalledState::is_installed))
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let mut name = String::new();
        let mut generic_name = String::new();
        let mut comment = String::new();
        let mut icon = None;
        let mut in_entry = false;
        for line in text.lines() {
            if line.starts_with('[') {
                in_entry = line == "[Desktop Entry]";
                continue;
            }
            if !in_entry {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                match key.trim() {
                    "Name" if name.is_empty() => name = value.trim().to_owned(),
                    "GenericName" if generic_name.is_empty() => {
                        generic_name = value.trim().to_owned()
                    }
                    "Comment" if comment.is_empty() => comment = value.trim().to_owned(),
                    "Icon" if !value.trim().is_empty() => icon = Some(value.trim().to_owned()),
                    _ => {}
                }
            }
        }
        let desktop_id = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_owned();
        let display = if !name.is_empty() {
            name
        } else if !generic_name.is_empty() {
            generic_name
        } else {
            package.clone()
        };
        result
            .entry(package.clone())
            .or_insert((display, comment, desktop_id, icon));
    }
    result
}

#[derive(Default)]
struct IconIndex {
    by_origin: HashMap<String, HashMap<String, String>>,
    fallback: HashMap<String, String>,
}

impl IconIndex {
    fn read() -> Self {
        let mut index = Self::default();
        let Ok(entries) = fs::read_dir(SWCATALOG_ICONS_PATH) else { return index; };
        let mut origins: Vec<_> = entries.flatten().map(|entry| entry.path())
            .filter(|path| path.is_dir()).collect();
        origins.sort();
        for origin in origins {
            let mut icons = HashMap::new();
            for size in ["64x64", "48x48"] {
                let Ok(entries) = fs::read_dir(origin.join(size)) else { continue; };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { continue; };
                    if path.is_file() {
                        icons.entry(name.to_owned()).or_insert_with(|| path.to_string_lossy().into_owned());
                    }
                }
            }
            for (name, path) in &icons {
                index.fallback.entry(name.clone()).or_insert_with(|| path.clone());
            }
            if let Some(name) = origin.file_name().and_then(|name| name.to_str()) {
                index.by_origin.insert(name.to_owned(), icons);
            }
        }
        index
    }
}

fn cached_icon_path<'a>(icons: &'a IconIndex, package: &Package) -> Option<&'a str> {
    let icon = package.cached_icon.as_deref()?.trim_start_matches('/');
    let basename = Path::new(icon).file_name()?.to_str()?;
    for name in package.appstream_origin.as_deref().into_iter().chain(std::iter::once(package.origin.as_str())) {
        if let Some(origin) = Path::new(name).file_name().and_then(|name| name.to_str()) {
            if let Some(path) = icons.by_origin.get(origin).and_then(|entries| entries.get(basename)) {
                return Some(path);
            }
        }
    }
    icons.fallback.get(basename).map(String::as_str)
}

fn build_catalog() -> Result<Catalog, ()> {
    if !Path::new(STATUS_PATH).is_file() {
        return Err(());
    }
    let before = apt_catalog_age();
    let candidates = read_candidates();
    let (installed, interrupted_dpkg) = read_installed_states();
    let auto_installed = read_auto_installed();
    let (appstream, appstream_available) = read_appstream();
    let translations = read_translations();
    let profile = read_profile();
    let spine = spine_set(&profile);
    let kernel = running_kernel_package();
    let protected_spine = spine_closure(&installed, &candidates, &spine, kernel.as_deref());
    let mut orphan_names = run_read_only_autoremove();
    orphan_names.retain(|name| !spine.contains(name.as_str()) && kernel.as_deref() != Some(name));
    let desktop_fallback = desktop_infos(&installed);

    let mut names: HashSet<String> = candidates.keys().cloned().collect();
    names.extend(installed.keys().cloned());
    let mut packages = Vec::with_capacity(names.len());
    for name in names {
        let candidate = candidates.get(&name);
        let variants = installed.get(&name);
        let state = variants.and_then(|states| {
            states
                .iter()
                .rev()
                .find(|state| state.is_installed())
                .or_else(|| states.last())
        });
        let app = appstream.get(&name).cloned().unwrap_or_default();
        let desktop = desktop_fallback.get(&name);
        let status = state.map(|value| value.status.clone()).unwrap_or_default();
        let status_version = state.map(|value| value.version.clone()).unwrap_or_default();
        let installed_now = state.is_some_and(InstalledState::is_installed);
        let config_only = state.is_some_and(InstalledState::is_config_only);
        let (direct_reason, core) = protection(state, candidate, &name, &spine, kernel.as_deref());
        let protected_reason = direct_reason.or_else(|| protected_spine.get(name.as_str()).copied());
        let protected = protected_reason.is_some();
        let tier = if config_only {
            "configs"
        } else if installed_now && (core || protected) {
            "core"
        } else if installed_now && orphan_names.contains(&name) {
            "orphans"
        } else if installed_now && !auto_installed.contains(&name) {
            "user"
        } else if installed_now {
            // Auto-installed dependencies that APT currently needs are neither user-owned
            // nor autoremove orphans, so they are intentionally outside the four views.
            "dependency"
        } else {
            "available"
        };
        let source = candidate
            .map(|value| value.source.clone())
            .unwrap_or_default();
        let section = candidate
            .map(|value| value.section.clone())
            .filter(|value| !value.is_empty())
            .or_else(|| state.map(|value| value.section.clone()))
            .unwrap_or_default();
        let priority = candidate
            .map(|value| value.priority.clone())
            .filter(|value| !value.is_empty())
            .or_else(|| state.map(|value| value.priority.clone()))
            .unwrap_or_default();
        let synopsis = candidate
            .map(|value| value.synopsis.clone())
            .unwrap_or_default();
        let display_name = if !app.display_name.is_empty() {
            app.display_name.clone()
        } else if let Some((name, _, _, _)) = desktop {
            name.clone()
        } else {
            name.clone()
        };
        let summary = if !app.summary.is_empty() {
            app.summary.clone()
        } else if let Some((_, summary, _, _)) = desktop {
            summary.clone()
        } else {
            synopsis.clone()
        };
        let desktop_id = app
            .desktop_id
            .clone()
            .or_else(|| desktop.map(|value| value.2.clone()));
        let stock_icon = app
            .stock_icon
            .clone()
            .or_else(|| desktop.and_then(|value| value.3.clone()));
        let cached_icon = app.cached_icon.clone();
        let icon_name = stock_icon;
        let app_type = app.app_type.clone();
        let is_app = app_type == "desktop-application" || desktop_id.is_some();
        let (installed_size_kb, download_size_bytes) = (
            state
                .filter(|_| installed_now)
                .map(|value| value.installed_size_kb)
                .or_else(|| candidate.map(|value| value.installed_size_kb))
                .unwrap_or(0),
            candidate
                .map(|value| value.download_size_bytes)
                .unwrap_or(0),
        );
        let depends = state
            .filter(|_| installed_now)
            .map(|value| value.depends.as_str())
            .filter(|value| !value.is_empty())
            .or_else(|| candidate.map(|value| value.depends.as_str()))
            .map(parse_dependency_names)
            .unwrap_or_default();
        let candidate_version = candidate
            .map(|value| value.version.clone())
            .unwrap_or_default();
        let installed_version = state
            .filter(|_| installed_now)
            .map(|value| value.version.clone());
        let architecture = candidate
            .map(|value| value.architecture.clone())
            .filter(|value| !value.is_empty())
            .or_else(|| state.map(|value| value.architecture.clone()))
            .unwrap_or_default();
        let origin = candidate
            .map(|value| value.origin.clone())
            .unwrap_or_default();
        let homepage = candidate.and_then(|value| value.homepage.clone());
        let description_md5 = candidate
            .map(|value| value.description_md5.clone())
            .unwrap_or_default();
        let source_primary = source.is_empty() || source == name;
        let lower_name = name.to_ascii_lowercase();
        let lower_display_name = display_name.to_ascii_lowercase();
        let name_mask = byte_mask(&lower_name);
        let display_mask = byte_mask(&lower_display_name);
        let lower_synopsis = synopsis.to_ascii_lowercase();
        let lower_summary = summary.to_ascii_lowercase();
        let lower_keywords = app.keywords.join(" ").to_ascii_lowercase();
        packages.push(Package {
            name,
            candidate_version,
            section,
            priority,
            source_primary,
            architecture,
            origin,
            appstream_origin: app.appstream_origin.clone(),
            homepage,
            description_md5,
            depends,
            installed_size_kb,
            download_size_bytes,
            available: candidate.is_some(),
            status,
            status_version,
            installed_version,
            app_type,
            display_name,
            summary,
            desktop_id,
            cached_icon,
            icon_name,
            is_app,
            protected,
            protected_reason: protected_reason.map(str::to_owned),
            tier: tier.to_owned(),
            lower_name,
            lower_display_name,
            name_mask,
            display_mask,
            lower_synopsis,
            lower_summary,
            lower_keywords,
        });
    }
    packages.sort_by(|left, right| {
        left.lower_name
            .cmp(&right.lower_name)
            .then_with(|| left.name.cmp(&right.name))
    });
    let search_masks = packages.iter().map(|package| {
        package.name_mask | package.display_mask | byte_mask(&package.lower_synopsis)
            | byte_mask(&package.lower_summary) | byte_mask(&package.lower_keywords)
    }).collect();
    let mut by_name = HashMap::with_capacity(packages.len());
    for (index, package) in packages.iter().enumerate() {
        by_name.insert(package.name.clone(), index);
    }

    let mut required_by: HashMap<String, Vec<String>> = HashMap::new();
    for (dependent, variants) in &installed {
        for dependency in variants
            .iter()
            .filter(|state| state.is_installed())
            .flat_map(|state| parse_dependency_names(&state.depends))
        {
            required_by
                .entry(dependency)
                .or_default()
                .push(dependent.clone());
        }
    }
    for values in required_by.values_mut() {
        values.sort();
        values.dedup();
    }

    let mut counts = TierCounts::default();
    let mut orphans_reclaim_kb = 0_u64;
    for package in &packages {
        match package.tier.as_str() {
            "user" => counts.user += 1,
            "orphans" => {
                counts.orphans += 1;
                orphans_reclaim_kb = orphans_reclaim_kb.saturating_add(package.installed_size_kb);
            }
            "configs" => counts.configs += 1,
            "core" => counts.core += 1,
            _ => {}
        }
    }
    let total_available = packages.iter().filter(|package| package.available).count();
    Ok(Catalog {
        icons: IconIndex::read(),
        packages,
        search_masks,
        by_name,
        required_by,
        translations,
        counts,
        orphans_reclaim_kb,
        interrupted_dpkg,
        appstream_available,
        age_seconds: before,
        total_available,
    })
}

fn apt_catalog_age() -> Option<u64> {
    let read_dir = fs::read_dir(APT_LISTS_PATH).ok()?;
    let now = SystemTime::now();
    let newest = read_dir
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default();
            (name.contains("_Packages") && path.is_file())
                .then(|| fs::metadata(path).ok())
                .flatten()
        })
        .filter_map(|metadata| metadata.modified().ok())
        .max()?;
    now.duration_since(newest).ok().map(|age| age.as_secs())
}

fn is_valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(*byte, b'+' | b'.' | b'-')
        })
}

fn failure_search(query: &str, scope: &str) -> Value {
    json!({
        "ok": false, "query": query, "scope": scope,
        "total_indexed": 0, "total_matches": 0, "catalog_age_seconds": null,
        "appstream_available": false, "interrupted_dpkg": false, "items": [],
        "first_missing_signal": "apt-not-available"
    })
}

fn failure_list(tier: &str) -> Value {
    json!({
        "ok": false, "tier": tier,
        "counts": {"user": 0, "orphans": 0, "configs": 0, "core": 0, "orphans_reclaim_kb": 0},
        "total_in_tier": 0, "truncated": false, "interrupted_dpkg": false,
        "items": [], "first_missing_signal": "apt-not-available"
    })
}

fn package_tier(package: &Package) -> &str {
    package.tier.as_str()
}

fn word_boundary(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric() || byte == b'_')
}

fn has_word(value: &str, token: &str) -> bool {
    value.match_indices(token).any(|(index, _)| {
        let before = index
            .checked_sub(1)
            .and_then(|before| value.as_bytes().get(before))
            .copied();
        let after = value.as_bytes().get(index + token.len()).copied();
        before.is_none_or(word_boundary) && after.is_none_or(word_boundary)
    })
}

fn boundary_prefix(value: &str, token: &str) -> bool {
    value.match_indices(token).any(|(index, _)| {
        index > 0
            && value
                .as_bytes()
                .get(index - 1)
                .copied()
                .is_some_and(word_boundary)
    })
}

fn fuzzy_score(value: &str, token: &str) -> Option<i32> {
    if token.len() < 3 {
        return None;
    }
    let mut chars = token.bytes();
    let mut wanted = chars.next()?;
    let mut first = None;
    let mut last = 0;
    let mut found = 0;
    for (index, byte) in value.bytes().enumerate() {
        if byte == wanted {
            first.get_or_insert(index);
            last = index;
            found += 1;
            if let Some(next) = chars.next() {
                wanted = next;
            } else {
                break;
            }
        }
    }
    if found != token.len() {
        return None;
    }
    let span = last.saturating_sub(first?) + 1;
    let compactness = token.len().saturating_mul(100) / span.max(1);
    Some((420 + compactness.min(100) as i32).min(520))
}

fn byte_mask(value: &str) -> u128 {
    value.bytes().filter(|b| *b < 128).fold(0, |mask, b| mask | (1u128 << b))
}

fn token_match_score(package: &Package, token: &str, token_mask: u128) -> Option<i32> {
    if package.lower_name == token {
        return Some(1200);
    }
    if package.lower_display_name == token {
        return Some(1150);
    }
    let name_and_display = [&package.lower_name, &package.lower_display_name];
    if name_and_display
        .iter()
        .any(|value| value.starts_with(token) && value.as_bytes().get(token.len()).copied().is_none_or(word_boundary))
    {
        return Some(1000);
    }
    if name_and_display
        .iter()
        .any(|value| value.starts_with(token))
    {
        return Some(920);
    }
    if name_and_display
        .iter()
        .any(|value| boundary_prefix(value, token))
    {
        return Some(760);
    }
    if name_and_display.iter().any(|value| has_word(value, token)) {
        return Some(600);
    }
    if !package.lower_keywords.is_empty()
        && (package.lower_keywords.starts_with(token)
            || boundary_prefix(&package.lower_keywords, token))
    {
        return Some(540);
    }
    let name_fuzzy = (package.name_mask & token_mask == token_mask)
        .then(|| fuzzy_score(&package.lower_name, token)).flatten();
    let display_fuzzy = (package.display_mask & token_mask == token_mask)
        .then(|| fuzzy_score(&package.lower_display_name, token)).flatten();
    if let Some(score) = name_fuzzy.into_iter().chain(display_fuzzy).max() {
        return Some(score);
    }
    if has_word(&package.lower_synopsis, token) {
        return Some(360);
    }
    if package.lower_synopsis.contains(token)
        || package.lower_summary.contains(token)
        || package.lower_keywords.contains(token)
    {
        return Some(220);
    }
    None
}

fn technical_query(tokens: &[&str]) -> bool {
    tokens.iter().any(|token| {
        token.contains("lib")
            || token.contains("-dev")
            || token.contains("-doc")
            || token.starts_with("python3-")
            || token.starts_with("node-")
            || token.starts_with("golang-")
            || token.starts_with("rust-")
            || token.starts_with("gir1.2")
            || token.contains("l10n")
    })
}

fn is_user_section(section: &str) -> bool {
    [
        "admin",
        "utils",
        "games",
        "graphics",
        "x11",
        "net",
        "sound",
        "video",
        "web",
        "science",
        "education",
        "editors",
        "math",
    ]
    .iter()
    .any(|candidate| ends_with_ascii_case(section, candidate))
}

fn ranking_score(package: &Package, query: &str, tokens: &[(&str, u128)], technical: bool) -> Option<i32> {
    if !package.available {
        return None;
    }
    let mut score = 0_i32;
    for &(token, mask) in tokens {
        score = score.saturating_add(token_match_score(package, token, mask)?);
    }
    if !query.is_empty() {
        if package.lower_name == query {
            score = score.max(1200);
        }
        if package.lower_display_name == query {
            score = score.max(1150);
        }
    }
    score += match package.app_type.as_str() {
        "desktop-application" => 320,
        "console-application" => 220,
        _ => 0,
    };
    if package.source_primary {
        score += 70;
    }
    if is_user_section(&package.section) {
        score += 50;
    }
    let name = package.lower_name.as_str();
    let noise = name.starts_with("lib")
        || name.starts_with("python3-")
        || name.starts_with("node-")
        || name.starts_with("golang-")
        || name.starts_with("rust-")
        || name.starts_with("gir1.2")
        || name.ends_with("-dev")
        || name.ends_with("-doc")
        || name.contains("-l10n-")
        || ends_with_ascii_case(&package.section, "libs")
        || ends_with_ascii_case(&package.section, "libdevel");
    if noise {
        score -= if technical {
            40
        } else if name.starts_with("lib") {
            300
        } else {
            260
        };
    }
    score -= (4 * package.name.len()).min(140) as i32;
    Some(score)
}

fn ends_with_ascii_case(value: &str, suffix: &str) -> bool {
    value
        .get(value.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn scope_matches(package: &Package, scope: &str, empty_query: bool) -> bool {
    match scope {
        "apps" => package.is_app,
        "cli" => {
            package.app_type == "console-application"
                || ["utils", "admin", "devel"]
                    .iter()
                    .any(|section| ends_with_ascii_case(&package.section, section))
        }
        _ if empty_query => package.is_app || package.tier == "user",
        _ => true,
    }
}

struct RankedCandidate<'a> {
    score: i32,
    index: usize,
    display_name: &'a str,
    name: &'a str,
}

fn rank_precedence(left: &RankedCandidate<'_>, right: &RankedCandidate<'_>) -> std::cmp::Ordering {
    left.score
        .cmp(&right.score)
        .then_with(|| right.display_name.cmp(&left.display_name))
        .then_with(|| right.name.cmp(&left.name))
}

impl PartialEq for RankedCandidate<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score && self.index == other.index
    }
}
impl Eq for RankedCandidate<'_> {}
impl PartialOrd for RankedCandidate<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for RankedCandidate<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        rank_precedence(other, self)
    }
}

fn search_item(package: &Package, icons: &IconIndex) -> Value {
    json!({
        "name": package.name,
        "display_name": package.display_name,
        "summary": package.summary,
        "version": if package.installed_version.as_deref().is_some_and(|version| !version.is_empty()) {
            package.installed_version.as_deref().unwrap_or_default()
        } else if !package.candidate_version.is_empty() {
            &package.candidate_version
        } else {
            &package.status_version
        },
        "installed": package.installed_version.is_some(),
        "installed_version": package.installed_version,
        "tier": package_tier(package),
        "protected": package.protected,
        "is_app": package.is_app,
        "section": package.section,
        "installed_size_kb": package.installed_size_kb,
        "download_size_bytes": package.download_size_bytes,
        "icon_path": cached_icon_path(icons, package),
        "icon_name": package.icon_name,
        "desktop_id": package.desktop_id
    })
}

/// Search the local Debian catalog; this function returns only the semantic body.
pub fn search(payload: &Value) -> Value {
    let query = payload
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let scope = payload
        .get("scope")
        .and_then(Value::as_str)
        .filter(|scope| matches!(*scope, "all" | "apps" | "cli"))
        .unwrap_or("all");
    let limit = payload
        .get("limit")
        .and_then(Value::as_u64)
        .map(|limit| limit.min(MAX_SEARCH_LIMIT as u64) as usize)
        .unwrap_or(DEFAULT_SEARCH_LIMIT);
    let Ok(catalog) = get_catalog() else {
        return failure_search(&query, scope);
    };
    let tokens: Vec<&str> = query.split_whitespace().collect();
    let technical = technical_query(&tokens);
    let masked_tokens: Vec<(&str, u128)> = tokens.iter().map(|token| (*token, byte_mask(token))).collect();
    let mut ranked = std::collections::BinaryHeap::with_capacity(limit.min(MAX_SEARCH_LIMIT));
    let mut total_matches = 0_usize;
    for (index, &mask) in catalog.search_masks.iter().enumerate() {
        if masked_tokens.iter().any(|(_, required)| mask & required != *required) {
            continue;
        }
        let package = &catalog.packages[index];
        if !scope_matches(package, scope, tokens.is_empty()) {
            continue;
        }
        let Some(score) = ranking_score(package, &query, &masked_tokens, technical) else {
            continue;
        };
        total_matches += 1;
        if limit == 0 {
            continue;
        }
        let candidate = RankedCandidate {
            score,
            index,
            display_name: &package.lower_display_name,
            name: &package.lower_name,
        };
        if ranked.len() < limit {
            ranked.push(candidate);
        } else if ranked
            .peek()
            .is_some_and(|worst| rank_precedence(&candidate, worst).is_gt())
        {
            ranked.pop();
            ranked.push(candidate);
        }
    }
    let mut ranked = ranked.into_vec();
    ranked.sort_by(|left, right| rank_precedence(right, left));
    let items: Vec<Value> = ranked
        .into_iter()
        .map(|item| search_item(&catalog.packages[item.index], &catalog.icons))
        .collect();
    json!({
        "ok": true,
        "query": query,
        "scope": scope,
        "total_indexed": catalog.total_available,
        "total_matches": total_matches,
        "catalog_age_seconds": catalog.age_seconds,
        "appstream_available": catalog.appstream_available,
        "interrupted_dpkg": catalog.interrupted_dpkg,
        "items": items,
        "first_missing_signal": null
    })
}

fn installed_item(package: &Package, icons: &IconIndex) -> Value {
    json!({
        "name": package.name,
        "display_name": package.display_name,
        "summary": package.summary,
        "version": if package.installed_version.as_deref().is_some_and(|version| !version.is_empty()) {
            package.installed_version.as_deref().unwrap_or_default()
        } else {
            &package.status_version
        },
        "status": package.status,
        "tier": package.tier,
        "protected": package.protected,
        "protected_reason": package.protected_reason,
        "is_app": package.is_app,
        "section": package.section,
        "installed_size_kb": package.installed_size_kb,
        "icon_path": cached_icon_path(icons, package),
        "icon_name": package.icon_name,
        "desktop_id": package.desktop_id
    })
}

/// List one installed-package tier with bounded filtering and results.
pub fn list(payload: &Value) -> Value {
    let tier = payload
        .get("tier")
        .and_then(Value::as_str)
        .unwrap_or("user");
    if !matches!(tier, "user" | "orphans" | "configs" | "core") {
        return json!({
            "ok": false, "tier": tier,
            "counts": {"user": 0, "orphans": 0, "configs": 0, "core": 0, "orphans_reclaim_kb": 0},
            "total_in_tier": 0, "truncated": false, "interrupted_dpkg": false, "items": [],
            "first_missing_signal": "invalid-installed-tier"
        });
    }
    let query = payload
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let limit = payload
        .get("limit")
        .and_then(Value::as_u64)
        .map(|limit| limit.min(MAX_INSTALLED_LIMIT as u64) as usize)
        .unwrap_or(DEFAULT_INSTALLED_LIMIT);
    let Ok(catalog) = get_catalog() else {
        return failure_list(tier);
    };
    let mut matching: Vec<&Package> = catalog
        .packages
        .iter()
        .filter(|package| package.tier == tier)
        .filter(|package| {
            query.is_empty()
                || package.lower_name.contains(&query)
                || package.lower_display_name.contains(&query)
                || package.lower_summary.contains(&query)
        })
        .collect();
    matching.sort_by(|left, right| {
        left.lower_display_name
            .cmp(&right.lower_display_name)
            .then_with(|| left.lower_name.cmp(&right.lower_name))
    });
    let total_in_tier = matching.len();
    let truncated = total_in_tier > limit;
    let items: Vec<Value> = matching
        .into_iter()
        .take(limit)
        .map(|package| installed_item(package, &catalog.icons))
        .collect();
    json!({
        "ok": true,
        "tier": tier,
        "counts": {
            "user": catalog.counts.user,
            "orphans": catalog.counts.orphans,
            "configs": catalog.counts.configs,
            "core": catalog.counts.core,
            "orphans_reclaim_kb": catalog.orphans_reclaim_kb
        },
        "total_in_tier": total_in_tier,
        "truncated": truncated,
        "interrupted_dpkg": catalog.interrupted_dpkg,
        "items": items,
        "first_missing_signal": null
    })
}

fn package_details(package: &Package, catalog: &Catalog, include_files: bool) -> Value {
    let icons = &catalog.icons;
    let description = catalog
        .translations
        .get(&package.name)
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| {
                    !package.description_md5.is_empty()
                        && entry.description_md5 == package.description_md5
                })
                .or_else(|| entries.first())
        })
        .and_then(read_translation)
        .filter(|description| !description.is_empty())
        .unwrap_or_else(|| package.summary.clone());
    let required_by = catalog
        .required_by
        .get(&package.name)
        .cloned()
        .unwrap_or_default();
    let installed_files = if include_files && package.installed_version.is_some() {
        query_installed_files(&package.name)
    } else {
        Vec::new()
    };
    let candidate_version =
        (!package.candidate_version.is_empty()).then(|| package.candidate_version.clone());
    let version = package
        .installed_version
        .as_deref()
        .filter(|version| !version.is_empty())
        .or_else(|| {
            (!package.candidate_version.is_empty()).then_some(package.candidate_version.as_str())
        })
        .unwrap_or(package.status_version.as_str());
    json!({
        "name": package.name,
        "display_name": package.display_name,
        "summary": package.summary,
        "version": version,
        "description": description,
        "candidate_version": candidate_version,
        "origin": package.origin,
        "section": package.section,
        "priority": package.priority,
        "architecture": package.architecture,
        "homepage": package.homepage,
        "installed": package.installed_version.is_some(),
        "installed_version": package.installed_version,
        "status": package.status,
        "tier": package.tier,
        "protected": package.protected,
        "protected_reason": package.protected_reason,
        "is_app": package.is_app,
        "installed_size_kb": package.installed_size_kb,
        "download_size_bytes": package.download_size_bytes,
        "icon_path": cached_icon_path(icons, package),
        "icon_name": package.icon_name,
        "desktop_id": package.desktop_id,
        "depends": package.depends,
        "required_by": required_by,
        "installed_files": installed_files
    })
}

fn query_installed_files(name: &str) -> Vec<String> {
    use super::command::{run_sync, Stream};
    let mut command = Command::new("dpkg-query");
    command.arg("-L").arg(name);
    let Ok(output) = run_sync(&mut command, None, Instant::now() + Duration::from_secs(5),
        Stream::Capture(4 * 1024 * 1024), Stream::Discard) else { return Vec::new(); };
    let Ok(stdout) = output.stdout else { return Vec::new(); };
    let bytes = stdout.as_bytes();
    // If the byte cap was reached, do not treat the final incomplete line as a path.
    let bytes = if stdout.truncated() {
        &bytes[..bytes[..4 * 1024 * 1024].iter().rposition(|&byte| byte == b'\n').map_or(0, |n| n + 1)]
    } else { bytes };
    bytes.lines().map_while(Result::ok)
        .filter(|path| !path.is_empty()).take(500).collect()
}

/// Read one package's candidate, installed state, and optional installed file list.
pub fn details(payload: &Value) -> Value {
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_valid_package_name(name) {
        return json!({"ok": false, "found": false, "package": null, "first_missing_signal": "invalid-package-name"});
    }
    let Ok(catalog) = get_catalog() else {
        return json!({"ok": false, "found": false, "package": null, "first_missing_signal": "apt-not-available"});
    };
    let Some(index) = catalog.by_name.get(name).copied() else {
        return json!({"ok": false, "found": false, "package": null, "first_missing_signal": "package-not-found"});
    };
    let include_files = payload
        .get("include_files")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "ok": true,
        "found": true,
        "package": package_details(&catalog.packages[index], &catalog, include_files),
        "first_missing_signal": null
    })
}
