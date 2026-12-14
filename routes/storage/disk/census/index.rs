// Read-only filtered block-device census for the appliance disk manager.
//
// Collection reads kernel and udev metadata without opening block devices.

use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

const NAS_FILESYSTEMS: &[&str] = &["ext4", "xfs"];
const SYSTEM_CRITICAL_MOUNTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/home",
    "/usr",
    "/var",
    "/etc",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/srv",
    "/tmp",
    "/swap",
    "[SWAP]",
];
const HIDDEN_MOUNTS: &[&str] = &["/vault"];

pub fn census_json() -> Result<Value, String> {
    crate::stats::disk_census::current()
}

// Decode bytes, not individual Unicode characters: both procfs octal and
// udev hex escapes can occur in otherwise UTF-8 names.
fn unescape(input: &str, udev: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let decoded = if udev && bytes[i + 1] == b'x' {
                std::str::from_utf8(&bytes[i + 2..i + 4]).ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
            } else if !udev && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
                std::str::from_utf8(&bytes[i + 1..i + 4]).ok()
                    .and_then(|s| u8::from_str_radix(s, 8).ok())
            } else { None };
            if let Some(byte) = decoded {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Mount {
    device: String,
    path: String,
}

fn read_mounts() -> Result<Vec<Mount>, String> {
    let text = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("caduceus-disk-census-mountinfo:{e}"))?;
    let mut mounts = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6 || !line.contains(" - ") {
            return Err("caduceus-disk-census-mountinfo-invalid".into());
        }
        mounts.push(Mount { device: fields[2].into(), path: unescape(fields[4], false) });
    }
    Ok(mounts)
}

fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn udev_properties(device: &str) -> BTreeMap<String, String> {
    fs::read_to_string(format!("/run/udev/data/b{device}"))
        .unwrap_or_default().lines()
        .filter_map(|line| line.strip_prefix("E:")?.split_once('='))
        .map(|(key, value)| (key.to_owned(), unescape(value, true)))
        .collect()
}

fn property(props: &BTreeMap<String, String>, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| props.get(*name).filter(|s| !s.is_empty()).cloned())
}

fn transport(path: &Path, props: &BTreeMap<String, String>) -> Option<String> {
    let resolved = fs::canonicalize(path).ok().map(|p| p.to_string_lossy().to_lowercase());
    // Udev can identify the ATA drive behind a USB bridge as ID_BUS=ata;
    // lsblk's transport describes the attachment, which is USB in that case.
    if resolved.as_deref().is_some_and(|p| p.split('/').any(|part| part.starts_with("usb"))) {
        return Some("usb".into());
    }
    if let Some(bus) = property(props, &["ID_BUS"]) {
        return Some(if bus == "ata" { "sata".into() } else { bus });
    }
    let path = resolved?;
    for (needle, name) in [("nvme", "nvme"), ("usb", "usb"), ("ata", "sata"),
                           ("virtio", "virtio"), ("mmc", "mmc"), ("scsi", "scsi")] {
        if path.contains(needle) { return Some(name.into()); }
    }
    None
}

struct Block {
    kname: String,
    device: String,
    value: Value,
    parents: Vec<String>,
}

fn make_tree(index: usize, blocks: &[Block], ancestors: &mut BTreeSet<usize>, parent: Option<&str>) -> Value {
    let mut value = blocks[index].value.clone();
    value["pkname"] = json!(parent);
    if !ancestors.insert(index) { return value; }
    let children: Vec<_> = blocks.iter().enumerate()
        .filter(|(_, b)| b.parents.iter().any(|p| p == &blocks[index].kname))
        .filter(|(i, _)| !ancestors.contains(i))
        .map(|(i, _)| make_tree(i, blocks, &mut ancestors.clone(), Some(&blocks[index].kname)))
        .collect();
    ancestors.remove(&index);
    if !children.is_empty() { value["children"] = json!(children); }
    value
}

/// Collector/explicit CLI observation, never called by the HTTP read path.
fn block_devices(mounts: &[Mount]) -> Result<Vec<Value>, String> {
    let swaps = fs::read_to_string("/proc/swaps")
        .map_err(|e| format!("caduceus-disk-census-swaps:{e}"))?;
    let mut swap_devices = BTreeSet::new();
    let mut swap_names = BTreeSet::new();
    for line in swaps.lines().skip(1) {
        if let Some(path) = line.split_whitespace().next() {
            let path = unescape(path, false);
            if let Ok(meta) = fs::metadata(&path) {
                if meta.file_type().is_block_device() {
                    let dev = meta.rdev();
                    swap_devices.insert(format!("{}:{}", libc::major(dev), libc::minor(dev)));
                }
            }
            if let Ok(resolved) = fs::canonicalize(&path) {
                if let Some(name) = resolved.file_name().and_then(|s| s.to_str()) { swap_names.insert(name.to_owned()); }
            }
        }
    }
    let entries = fs::read_dir("/sys/class/block")
        .map_err(|e| format!("caduceus-disk-census-sysfs:{e}"))?;
    let mut blocks = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("caduceus-disk-census-sysfs:{e}"))?;
        let path = entry.path();
        let kname = entry.file_name().to_string_lossy().into_owned();
        let Some(device) = read_trim(path.join("dev")) else { continue; };
        let Some(size) = read_trim(path.join("size")).and_then(|s| s.parse::<u64>().ok()).and_then(|s| s.checked_mul(512)) else { continue; };
        let props = udev_properties(&device);
        let partition = path.join("partition").exists();
        let dm = kname.starts_with("dm-");
        let kind = if dm {
            let uuid = read_trim(path.join("dm/uuid")).unwrap_or_default();
            if uuid.starts_with("CRYPT-") { "crypt" } else if uuid.starts_with("LVM-") { "lvm" } else { "dm" }
        } else if partition { "part" } else if path.join("loop").exists() { "loop" }
        else if read_trim(path.join("device/type")).as_deref() == Some("5") { "rom" } else { "disk" };
        let name = if dm { read_trim(path.join("dm/name")).unwrap_or_else(|| kname.clone()) } else { kname.clone() };
        let mut parents = Vec::new();
        if partition {
            if let Some(parent) = fs::canonicalize(&path).ok().and_then(|p| p.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned())) { parents.push(parent); }
        }
        if let Ok(slaves) = fs::read_dir(path.join("slaves")) {
            parents.extend(slaves.flatten().map(|s| s.file_name().to_string_lossy().into_owned()));
        }
        parents.sort(); parents.dedup();
        let mut points: Vec<String> = mounts.iter().filter(|m| m.device == device).map(|m| m.path.clone()).collect();
        // lsblk reports the most recently mounted target first.
        points.reverse();
        if swap_devices.contains(&device) || swap_names.contains(&kname) { points.push("[SWAP]".into()); }
        let model = property(&props, &["ID_MODEL_ENC", "ID_MODEL"]).or_else(|| read_trim(path.join("device/model")));
        let serial = property(&props, &["ID_SERIAL_SHORT", "ID_SERIAL"]).or_else(|| read_trim(path.join("device/serial")));
        let value = json!({
            "name": name, "kname": kname, "pkname": null, "type": kind, "size": size,
            "fstype": property(&props, &["ID_FS_TYPE"]),
            "label": property(&props, &["ID_FS_LABEL_ENC", "ID_FS_LABEL"]),
            "partlabel": property(&props, &["ID_PART_ENTRY_NAME"]), "mountpoints": points,
            "model": model, "tran": transport(&path, &props), "serial": serial
        });
        blocks.push(Block { kname, device, value, parents });
    }
    blocks.sort_by_key(|b| {
        let mut p = b.device.split(':').filter_map(|n| n.parse::<u64>().ok());
        (p.next().unwrap_or(u64::MAX), p.next().unwrap_or(u64::MAX), b.kname.clone())
    });
    let names: BTreeSet<_> = blocks.iter().map(|b| b.kname.as_str()).collect();
    Ok(blocks.iter().enumerate()
        .filter(|(_, b)| !b.parents.iter().any(|p| names.contains(p.as_str())))
        .map(|(i, _)| make_tree(i, &blocks, &mut BTreeSet::new(), None)).collect())
}

// Adoption needs the real PARTLABEL and its own mount, not the projected
// display label or a different partition's diskMounted flag.
pub(crate) fn mounted_role_disk(partlabel: &str) -> Result<Option<String>, String> {
    let devices = block_devices(&read_mounts()?)?;
    let mut found = None;
    for disk in &devices {
        if string(disk, "type") != Some("disk") { continue; }
        for partition in descendants(disk) {
            if string(partition, "type") != Some("part") || string(partition, "partlabel") != Some(partlabel) { continue; }
            if !descendants(partition).any(|entry| !mountpoints(entry).is_empty()) { continue; }
            let parent = string(partition, "pkname").ok_or("nas-lock-in-parent-missing")?;
            if string(disk, "kname") != Some(parent) && string(disk, "name") != Some(parent) { continue; }
            if parent.is_empty() || parent.len() > 128 || !parent.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) { return Err("nas-lock-in-parent-invalid".into()); }
            if found.is_some() { return Err("nas-lock-in-role-ambiguous".into()); }
            found = Some(format!("/dev/{parent}"));
        }
    }
    Ok(found)
}

pub(crate) fn collect_json() -> Result<Value, String> {
    let mounts = read_mounts()?;
    let devices = block_devices(&mounts)?;
    let space = space_usage(&mounts);
    let census = project_devices(&devices, &space);
    Ok(json!({
        "schema": "caduceus.disk.census.v1",
        "ok": true,
        "readOnly": true,
        "devices": census,
        "firstMissingSignal": "none"
    }))
}

fn project_devices(devices: &[Value], space: &BTreeMap<String, Value>) -> Vec<Value> {
    let mut census = Vec::new();
    for device in devices {
        if excluded_parent(device) {
            continue;
        }
        let before = census.len();
        collect_candidates(device, device, space, &mut census);
        if census.len() != before {
            continue;
        }
        let mut foreign = BTreeSet::new();
        let mut mounted = None;
        let mut hidden = false;
        for entry in descendants(device) {
            let mounts = mountpoints(entry);
            hidden |= mounts.iter().any(|m| HIDDEN_MOUNTS.contains(&m.as_str()));
            if mounted.is_none() {
                mounted = mounts.into_iter().next();
            }
            if (entry == device || string(entry, "type") == Some("part"))
                && string(entry, "fstype").is_some()
            {
                foreign.insert(string(entry, "fstype").unwrap().to_owned());
            }
        }
        if hidden {
            continue;
        }
        if !foreign.is_empty() {
            let mut candidate = receipt(device, device, None, space);
            let fields = candidate
                .as_object_mut()
                .expect("disk census receipt is an object");
            fields.insert(
                "foreign".to_string(),
                json!(foreign.into_iter().collect::<Vec<_>>().join(", ")),
            );
            if let Some(mount) = mounted {
                fields.insert(
                    "space".to_string(),
                    space.get(&mount).cloned().unwrap_or(Value::Null),
                );
                fields.insert("mountpoint".to_string(), json!(mount));
            }
            census.push(candidate);
        } else if mounted.is_none() {
            let mut candidate = receipt(device, device, None, space);
            candidate
                .as_object_mut()
                .expect("disk census receipt is an object")
                .insert("blank".to_string(), json!(true));
            census.push(candidate);
        }
    }
    census
}

pub fn show() -> i32 {
    match collect_json() {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn excluded_parent(device: &Value) -> bool {
    let name = string(device, "name").unwrap_or_default();
    string(device, "type") != Some("disk")
        || name.starts_with("loop")
        || name.starts_with("zram")
        || has_tmpfs(device)
        || descendants(device).any(|entry| {
            mountpoints(entry)
                .iter()
                .any(|mount| SYSTEM_CRITICAL_MOUNTS.contains(&mount.as_str()))
        })
}

fn has_tmpfs(entry: &Value) -> bool {
    string(entry, "fstype") == Some("tmpfs")
        || entry
            .get("children")
            .and_then(Value::as_array)
            .is_some_and(|children| children.iter().any(has_tmpfs))
}

fn descendants(entry: &Value) -> Box<dyn Iterator<Item = &Value> + '_> {
    Box::new(
        std::iter::once(entry).chain(
            entry
                .get("children")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .flat_map(descendants),
        ),
    )
}

fn collect_candidates(
    parent: &Value,
    entry: &Value,
    space: &BTreeMap<String, Value>,
    census: &mut Vec<Value>,
) {
    if mountpoints(entry)
        .iter()
        .any(|mount| HIDDEN_MOUNTS.contains(&mount.as_str()))
    {
        return;
    }
    let fstype = string(entry, "fstype").unwrap_or_default();
    let is_luks = fstype.eq_ignore_ascii_case("crypto_luks");
    let luks_mapper = if is_luks {
        entry
            .get("children")
            .and_then(Value::as_array)
            .and_then(|children| {
                children
                    .iter()
                    .find(|child| string(child, "type") == Some("crypt"))
            })
    } else {
        None
    };
    if luks_mapper.is_some_and(|mapper| {
        mountpoints(mapper)
            .iter()
            .any(|mount| HIDDEN_MOUNTS.contains(&mount.as_str()))
    }) {
        return;
    }
    if NAS_FILESYSTEMS.contains(&fstype) || is_luks {
        census.push(receipt(parent, entry, luks_mapper, space));
        return;
    }

    if let Some(children) = entry.get("children").and_then(Value::as_array) {
        for child in children {
            collect_candidates(parent, child, space, census);
        }
    }
}

fn receipt(
    parent: &Value,
    entry: &Value,
    luks_mapper: Option<&Value>,
    space: &BTreeMap<String, Value>,
) -> Value {
    let filesystem = luks_mapper.unwrap_or(entry);
    let locked_luks = string(entry, "fstype")
        .is_some_and(|fstype| fstype.eq_ignore_ascii_case("crypto_luks"))
        && luks_mapper.is_none();
    let mountpoint = if locked_luks {
        None
    } else {
        mountpoints(filesystem).into_iter().next()
    };
    let mapper = if let Some(mapper) = luks_mapper {
        string(mapper, "name").map(str::to_string)
    } else if string(entry, "type") == Some("crypt") {
        string(entry, "name").map(str::to_string)
    } else {
        None
    };
    let encryption = if locked_luks {
        json!({ "state": "locked", "mapper": Value::Null })
    } else if let Some(mapper) = mapper {
        json!({ "state": "unlocked", "mapper": mapper })
    } else {
        json!({ "state": "none", "mapper": Value::Null })
    };
    let mut value = Map::new();
    value.insert("name".to_string(), json!(string(parent, "name")));
    value.insert(
        "diskMounted".to_string(),
        json!(descendants(parent).any(|device| !mountpoints(device).is_empty())),
    );
    for (field, source) in [
        ("model", "model"),
        ("transport", "tran"),
        ("serial", "serial"),
    ] {
        value.insert(
            field.to_string(),
            json!(string(parent, source)
                .map(str::trim)
                .filter(|s| !s.is_empty())),
        );
    }
    let human = entry.get("size").and_then(Value::as_u64).map(|bytes| {
        let mut size = bytes as f64;
        let mut unit = 0;
        let units = ["B", "KB", "MB", "GB", "TB", "PB"];
        while size >= 1024.0 && unit < units.len() - 1 {
            size /= 1024.0;
            unit += 1;
        }
        format!("{size:.1} {}", units[unit])
    });
    value.insert("sizeHuman".to_string(), json!(human));
    value.insert(
        "partition".to_string(),
        json!((parent != entry).then(|| string(entry, "name")).flatten()),
    );
    value.insert(
        "label".to_string(),
        json!(string(entry, "label").or_else(|| string(entry, "partlabel"))),
    );
    value.insert(
        "sizeBytes".to_string(),
        entry.get("size").cloned().unwrap_or(Value::Null),
    );
    value.insert("fstype".to_string(), json!(string(filesystem, "fstype")));
    value.insert("encryption".to_string(), encryption);
    value.insert("mountpoint".to_string(), json!(mountpoint));
    value.insert(
        "space".to_string(),
        mountpoint
            .as_ref()
            .and_then(|mount| space.get(mount))
            .cloned()
            .unwrap_or(Value::Null),
    );
    Value::Object(value)
}

fn space_usage(mounts: &[Mount]) -> BTreeMap<String, Value> {
    let mut usage = BTreeMap::new();
    for mount in mounts {
        let Ok(path) = CString::new(mount.path.as_bytes()) else { continue; };
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 { continue; }
        let stat = unsafe { stat.assume_init() };
        let unit = stat.f_frsize as u64;
        let Some(size) = (stat.f_blocks as u64).checked_mul(unit) else { continue; };
        let Some(used) = (stat.f_blocks as u64).saturating_sub(stat.f_bfree as u64).checked_mul(unit) else { continue; };
        let Some(available) = (stat.f_bavail as u64).checked_mul(unit) else { continue; };
        if size == 0 { continue; }
        usage.insert(mount.path.clone(), json!({ "sizeBytes": size, "usedBytes": used, "availableBytes": available }));
    }
    usage
}

fn mountpoints(entry: &Value) -> Vec<String> {
    entry
        .get("mountpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|mount| !mount.is_empty())
        .map(str::to_string)
        .collect()
}

fn string<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
    entry
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

pub fn mutation_target_admitted(target: &str) -> Result<(), String> {
    let wanted = target
        .strip_prefix("/dev/")
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 128
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        })
        .ok_or_else(|| "caduceus-disk-device-invalid".to_string())?;
    // Custody must observe the device now, not admit against the UI's held snapshot.
    let census = collect_json()?;
    let admitted = census
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|entry| {
            string(entry, "name") == Some(wanted) || string(entry, "partition") == Some(wanted)
        });
    if admitted {
        Ok(())
    } else {
        Err("caduceus-disk-target-census-excluded".to_string())
    }
}

/// Canonical registration seam for this leaf.
pub fn register(router: axum::Router) -> axum::Router {
    router
}
