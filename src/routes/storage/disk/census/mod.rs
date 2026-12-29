// Read-only filtered block-device census for the appliance disk manager.
//
// Collection reads kernel and udev metadata without opening block devices.

use serde_json::Value;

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

#[cfg(leaf_storage_nas_locked_in_list)]
pub(crate) fn mounted_role_disk(partlabel: &str) -> Result<Option<String>, String> {
    crate::stats::disk_census::mounted_role_disk(partlabel)
}

pub fn show() -> i32 {
    match crate::stats::disk_census::collect_json() {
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

pub fn mutation_target_admitted(target: &str) -> Result<(), String> {
    crate::stats::disk_census::mutation_target_admitted(target)
}
