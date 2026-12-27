// Read-only filtered block-device census for the appliance disk manager.
//
// Collection reads kernel and udev metadata without opening block devices.

use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::fs;
use std::os::unix::ffi::OsStrExt;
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
    let mut census = crate::stats::disk_census::current()?;
    let health = crate::stats::disk_health::lookup_all();
    if let Some(devices) = census.get_mut("devices").and_then(Value::as_array_mut) {
        for device in devices {
            let path = device.get("name").and_then(Value::as_str).map(|name| format!("/dev/{name}"));
            let last = crate::stats::disk_health::from_map(&health, device.get("serial").and_then(Value::as_str), path.as_deref()).cloned().unwrap_or(Value::Null);
            device["lastHealth"] = last;
        }
    }
    Ok(census)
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

fn unescape_octal_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' && i + 3 < input.len()
            && input[i + 1..i + 4].iter().all(|byte| (b'0'..=b'7').contains(byte))
        {
            let byte = ((input[i + 1] - b'0') as u16) * 64
                + ((input[i + 2] - b'0') as u16) * 8
                + (input[i + 3] - b'0') as u16;
            if byte <= u8::MAX as u16 {
                out.push(byte as u8);
                i += 4;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add((*byte - b'0') as u64)
    })
}

fn parse_device_number(bytes: &[u8]) -> Option<(u32, u32)> {
    let separator = bytes.iter().position(|byte| *byte == b':')?;
    if bytes[separator + 1..].contains(&b':') {
        return None;
    }
    let major = parse_decimal(&bytes[..separator])?;
    let minor = parse_decimal(&bytes[separator + 1..])?;
    if major > u32::MAX as u64 || minor > u32::MAX as u64 {
        return None;
    }
    Some((major as u32, minor as u32))
}

struct Mount {
    mount_ns: Vec<u8>,
    mount_id: u64,
    parent_mount_id: u64,
    major: u32,
    minor: u32,
    target: Vec<u8>,
    fstype: String,
}

fn read_mounts() -> Result<Vec<Mount>, String> {
    let bytes = fs::read("/proc/self/mountinfo")
        .map_err(|e| format!("caduceus-disk-census-mountinfo:{e}"))?;
    let mount_ns = fs::read_link("/proc/self/ns/mnt")
        .ok()
        .map(|path| path.as_os_str().as_bytes().to_vec())
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| b"unknown".to_vec());
    let mut mounts = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
        let fields: Vec<_> = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .collect();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or_else(|| "caduceus-disk-census-mountinfo-invalid".to_string())?;
        if fields.len() < 10 || separator < 6 || fields.len() <= separator + 2 {
            return Err("caduceus-disk-census-mountinfo-invalid".into());
        }
        let mount_id = parse_decimal(fields[0])
            .ok_or_else(|| "caduceus-disk-census-mountinfo-invalid".to_string())?;
        let parent_mount_id = parse_decimal(fields[1])
            .ok_or_else(|| "caduceus-disk-census-mountinfo-invalid".to_string())?;
        let (major, minor) = parse_device_number(fields[2])
            .ok_or_else(|| "caduceus-disk-census-mountinfo-invalid".to_string())?;
        mounts.push(Mount {
            mount_ns: mount_ns.clone(),
            mount_id,
            parent_mount_id,
            major,
            minor,
            target: unescape_octal_bytes(fields[4]),
            fstype: String::from_utf8_lossy(fields[separator + 1]).into_owned(),
        });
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
    let resolved = fs::canonicalize(path)
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_ascii_lowercase());
    // Udev can identify the ATA drive behind a USB bridge as ID_BUS=ata;
    // lsblk's transport describes the attachment, which is USB in that case.
    if resolved.as_deref().is_some_and(|p| {
        p.split(|byte| *byte == b'/').any(|part| part.starts_with(b"usb"))
    }) {
        return Some("usb".into());
    }
    if let Some(bus) = property(props, &["ID_BUS"]) {
        return Some(if bus == "ata" { "sata".into() } else { bus });
    }
    let path = resolved?;
    for (needle, name) in [
        (&b"nvme"[..], "nvme"),
        (&b"usb"[..], "usb"),
        (&b"ata"[..], "sata"),
        (&b"virtio"[..], "virtio"),
        (&b"mmc"[..], "mmc"),
        (&b"scsi"[..], "scsi"),
    ] {
        if path.windows(needle.len()).any(|part| part == needle) { return Some(name.into()); }
    }
    None
}

struct Block {
    kname: Vec<u8>,
    major: u32,
    minor: u32,
    swap: bool,
    value: Value,
    parents: Vec<Parent>,
}

struct Parent {
    kname: Vec<u8>,
    kind: &'static str,
}

fn make_tree(
    index: usize,
    blocks: &[Block],
    ancestors: &mut BTreeSet<usize>,
    parent: Option<&[u8]>,
) -> Value {
    let mut value = blocks[index].value.clone();
    value["pkname"] = json!(parent.map(|name| String::from_utf8_lossy(name).into_owned()));
    if !ancestors.insert(index) { return value; }
    let children: Vec<_> = blocks.iter().enumerate()
        .filter(|(_, b)| b.parents.iter().any(|p| p.kname == blocks[index].kname))
        .filter(|(i, _)| !ancestors.contains(i))
        .map(|(i, _)| make_tree(i, blocks, &mut ancestors.clone(), Some(&blocks[index].kname)))
        .collect();
    ancestors.remove(&index);
    if !children.is_empty() { value["children"] = json!(children); }
    value
}

fn read_blocks(mounts: &[Mount]) -> Result<Vec<Block>, String> {
    let swaps = fs::read("/proc/swaps")
        .map_err(|e| format!("caduceus-disk-census-swaps:{e}"))?;
    let mut swap_devices = BTreeSet::new();
    let mut swap_names: BTreeSet<Vec<u8>> = BTreeSet::new();
    for line in swaps.split(|byte| *byte == b'\n').skip(1) {
        let fields: Vec<_> = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .collect();
        if let Some(path) = fields.first() {
            let path_bytes = unescape_octal_bytes(path);
            let path = Path::new(OsStr::from_bytes(&path_bytes));
            if let Ok(meta) = fs::metadata(path) {
                if meta.file_type().is_block_device() {
                    let dev = meta.rdev();
                    swap_devices.insert((libc::major(dev) as u32, libc::minor(dev) as u32));
                }
            }
            if let Ok(resolved) = fs::canonicalize(path) {
                if let Some(name) = resolved.file_name() {
                    swap_names.insert(name.as_bytes().to_vec());
                }
            }
        }
    }
    let entries = fs::read_dir("/sys/class/block")
        .map_err(|e| format!("caduceus-disk-census-sysfs:{e}"))?;
    let mut blocks = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("caduceus-disk-census-sysfs:{e}"))?;
        let path = entry.path();
        let kname = entry.file_name().as_bytes().to_vec();
        // Hot-unplug may remove a sysfs entry between read_dir and this read.
        // Skip that vanished device, as the previous projection did.
        let Some(device) = read_trim(path.join("dev")) else { continue; };
        let Some((major, minor)) = parse_device_number(device.as_bytes()) else { continue; };
        let size = read_trim(path.join("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|s| s.checked_mul(512));
        let props = udev_properties(&device);
        let partition = path.join("partition").exists();
        let dm = kname.starts_with(b"dm-");
        let kind = if dm {
            let uuid = read_trim(path.join("dm/uuid")).unwrap_or_default();
            if uuid.starts_with("CRYPT-") { "crypt" } else if uuid.starts_with("LVM-") { "lvm" } else { "dm" }
        } else if partition { "part" } else if path.join("loop").exists() { "loop" }
        else if read_trim(path.join("device/type")).as_deref() == Some("5") { "rom" } else { "disk" };
        let kname_json = String::from_utf8_lossy(&kname).into_owned();
        let name = if dm {
            read_trim(path.join("dm/name")).unwrap_or_else(|| kname_json.clone())
        } else {
            kname_json.clone()
        };
        let mut parents = Vec::new();
        if partition {
            if let Some(parent) = fs::canonicalize(&path)
                .ok()
                .and_then(|p| p.parent().and_then(|p| p.file_name()).map(|n| n.as_bytes().to_vec()))
            {
                parents.push(Parent { kname: parent, kind: "partition" });
            }
        }
        if let Ok(slaves) = fs::read_dir(path.join("slaves")) {
            parents.extend(slaves.flatten().map(|slave| Parent {
                kname: slave.file_name().as_bytes().to_vec(),
                kind: "slave",
            }));
        }
        parents.sort_by(|a, b| a.kname.cmp(&b.kname).then_with(|| a.kind.cmp(&b.kind)));
        parents.dedup_by(|a, b| a.kname == b.kname && a.kind == b.kind);
        let mut points: Vec<String> = mounts
            .iter()
            .filter(|mount| mount.major == major && mount.minor == minor)
            .map(|mount| String::from_utf8_lossy(&mount.target).into_owned())
            .collect();
        // lsblk reports the most recently mounted target first.
        points.reverse();
        let swap = swap_devices.contains(&(major, minor)) || swap_names.contains(&kname);
        if swap { points.push("[SWAP]".into()); }
        let model = property(&props, &["ID_MODEL_ENC", "ID_MODEL"]).or_else(|| read_trim(path.join("device/model")));
        let serial = property(&props, &["ID_SERIAL_SHORT", "ID_SERIAL"]).or_else(|| read_trim(path.join("device/serial")));
        let value = json!({
            "name": name, "kname": kname_json, "pkname": null, "type": kind, "size": size,
            "fstype": property(&props, &["ID_FS_TYPE"]),
            "label": property(&props, &["ID_FS_LABEL_ENC", "ID_FS_LABEL"]),
            "partlabel": property(&props, &["ID_PART_ENTRY_NAME"]), "mountpoints": points,
            "model": model, "tran": transport(&path, &props), "serial": serial
        });
        blocks.push(Block { kname, major, minor, swap, value, parents });
    }
    blocks.sort_by(|a, b| {
        (a.major, a.minor, &a.kname).cmp(&(b.major, b.minor, &b.kname))
    });
    Ok(blocks)
}

/// Collector/explicit CLI observation, never called by the HTTP read path.
#[cfg(leaf_storage_nas_locked_in_list)]
fn block_devices(mounts: &[Mount]) -> Result<Vec<Value>, String> {
    let blocks = read_blocks(mounts)?;
    Ok(block_tree(&blocks))
}

fn block_tree(blocks: &[Block]) -> Vec<Value> {
    let names: BTreeSet<Vec<u8>> = blocks.iter().map(|block| block.kname.clone()).collect();
    blocks.iter().enumerate()
        .filter(|(_, block)| !block.parents.iter().any(|parent| names.contains(&parent.kname)))
        .map(|(index, _)| make_tree(index, blocks, &mut BTreeSet::new(), None))
        .collect()
}

fn flat_block_devices(blocks: &[Block]) -> Vec<Value> {
    blocks.iter().map(|block| {
        let mut value = Map::new();
        value.insert("major".into(), json!(block.major));
        value.insert("minor".into(), json!(block.minor));
        for (destination, source) in [
            ("kname", "kname"),
            ("name", "name"),
            ("type", "type"),
            ("fstype", "fstype"),
            ("label", "label"),
            ("partlabel", "partlabel"),
            ("model", "model"),
            ("serial", "serial"),
        ] {
            value.insert(
                destination.into(),
                block.value.get(source).cloned().unwrap_or(Value::Null),
            );
        }
        value.insert("sizeBytes".into(), block.value.get("size").cloned().unwrap_or(Value::Null));
        value.insert("transport".into(), block.value.get("tran").cloned().unwrap_or(Value::Null));
        value.insert("swap".into(), json!(block.swap));
        Value::Object(value)
    }).collect()
}

fn block_relationships(blocks: &[Block]) -> Vec<Value> {
    let identities: BTreeMap<_, _> = blocks
        .iter()
        .map(|block| (block.kname.clone(), (block.major, block.minor)))
        .collect();
    blocks.iter().flat_map(|child| {
        child.parents.iter().filter_map(|parent| {
            let (parent_major, parent_minor) = identities.get(&parent.kname)?;
            Some(json!({
                "parentMajor": parent_major,
                "parentMinor": parent_minor,
                "childMajor": child.major,
                "childMinor": child.minor,
                "kind": parent.kind
            }))
        })
    }).collect()
}

// Adoption needs the real PARTLABEL and its own mount, not the projected
// display label or a different partition's diskMounted flag.
#[cfg(leaf_storage_nas_locked_in_list)]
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
    let blocks = read_blocks(&mounts)?;
    let devices = block_tree(&blocks);
    let block_devices = flat_block_devices(&blocks);
    let relationships = block_relationships(&blocks);
    let (mount_rows, space) = space_usage(&mounts);
    let census = project_devices(&devices, &space);
    Ok(json!({
        "schema": "caduceus.disk.census.v1",
        "ok": true,
        "readOnly": true,
        "devices": census,
        "blockDevices": block_devices,
        "mounts": mount_rows,
        "relationships": relationships,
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
            if entry == device || string(entry, "type") == Some("part") {
                if let Some(fstype) = string(entry, "fstype") {
                    foreign.insert(fstype.to_owned());
                }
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

fn stat_space(target: &[u8]) -> Option<Value> {
    let path = CString::new(target).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    let unit = stat.f_frsize as u64;
    let size = (stat.f_blocks as u64).checked_mul(unit)?;
    let used = (stat.f_blocks as u64)
        .saturating_sub(stat.f_bfree as u64)
        .checked_mul(unit)?;
    let available = (stat.f_bavail as u64).checked_mul(unit)?;
    if size == 0 {
        return None;
    }
    Some(json!({ "sizeBytes": size, "usedBytes": used, "availableBytes": available }))
}

fn space_usage(mounts: &[Mount]) -> (Vec<Value>, BTreeMap<String, Value>) {
    let mut mount_rows = Vec::with_capacity(mounts.len());
    let mut projection: BTreeMap<String, (Vec<u8>, Option<Value>)> = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    for mount in mounts {
        let space = if crate::stats::statvfs_mount_allowed(&mount.fstype) {
            stat_space(&mount.target)
        } else {
            None
        };
        let target = String::from_utf8_lossy(&mount.target).into_owned();
        mount_rows.push(json!({
            "mountNs": String::from_utf8_lossy(&mount.mount_ns).into_owned(),
            "mountId": mount.mount_id,
            "parentMountId": mount.parent_mount_id,
            "major": mount.major,
            "minor": mount.minor,
            "target": target.clone(),
            "space": space.clone().unwrap_or(Value::Null)
        }));

        if ambiguous.contains(&target) {
            continue;
        }
        if let Some((known_target, _)) = projection.get(&target) {
            if known_target != &mount.target {
                projection.remove(&target);
                ambiguous.insert(target);
            }
        } else {
            projection.insert(target, (mount.target.clone(), space));
        }
    }
    let usage = projection
        .into_iter()
        .filter_map(|(target, (_, space))| space.map(|space| (target, space)))
        .collect();
    (mount_rows, usage)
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
