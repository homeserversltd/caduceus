use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub mod error {
    include!("src/protocol/error.rs");
}
mod secret_fields {
    include!("src/shared/secret_fields/reference.rs");
}
mod carapace {
    include!("src/carapace/mod.rs");
}
mod profile_id {
    include!("src/protocol/profile_id.rs");
}

fn local_build_env_sha() -> Option<String> {
    fn command_stdout(program: &str, args: &[&str]) -> Option<Vec<u8>> {
        let output = Command::new(program).args(args).output().ok()?;
        if !output.status.success() || std::str::from_utf8(&output.stdout).is_err() {
            return None;
        }
        Some(output.stdout)
    }

    let mut rustc = command_stdout("rustc", &["-Vv"])?;
    let mut cargo = command_stdout("cargo", &["-V"])?;
    while rustc.last() == Some(&b'\n') {
        rustc.pop();
    }
    while cargo.last() == Some(&b'\n') {
        cargo.pop();
    }

    let mut input = rustc;
    input.push(b'\n');
    input.extend_from_slice(&cargo);
    input.extend_from_slice(b"\nx86_64-unknown-linux-gnu\n");

    let mut sha256sum = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    sha256sum.stdin.take()?.write_all(&input).ok()?;
    let output = sha256sum.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let digest = String::from_utf8(output.stdout)
        .ok()?
        .split_whitespace()
        .next()?
        .to_owned();
    (digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, 48..=57 | 97..=102)))
    .then_some(digest)
}

fn local_rustc_version() -> Option<String> {
    let output = Command::new("rustc").arg("-Vv").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    let mut release = None;
    for line in stdout.lines() {
        let Some(value) = line.strip_prefix("release:") else {
            continue;
        };
        if release.is_some() {
            return None;
        }
        let value = value.trim();
        if value.is_empty() || value.chars().any(char::is_whitespace) {
            return None;
        }
        let (core, prerelease) = match value.split_once('-') {
            Some((core, prerelease)) => (core, Some(prerelease)),
            None => (value, None),
        };
        let core_is_valid = core.split('.').count() == 3
            && core.split('.').all(|component| {
                !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
            });
        let prerelease_is_valid = prerelease.map_or(true, |suffix| {
            !suffix.is_empty()
                && suffix.split('.').all(|identifier| !identifier.is_empty())
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        });
        if !core_is_valid || !prerelease_is_valid {
            return None;
        }
        release = Some(value.to_owned());
    }
    release
}

fn caduceus_root() -> PathBuf {
    env::var_os("CADUCEUS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn birth_certificate_path(root: &Path) -> PathBuf {
    root.join("etc/appliance/profile.json")
}

pub(crate) fn resolve_build_profile(explicit: Option<&str>, root: &Path) -> String {
    if let Some(profile) = explicit {
        return profile_id::canonical_profile_id(profile).to_owned();
    }

    let profile = fs::read_to_string(birth_certificate_path(root))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("profile")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    match profile.as_deref().map(profile_id::canonical_profile_id) {
        Some("homeserver") => "homeserver".to_owned(),
        Some("homeconsole") => "homeconsole".to_owned(),
        Some("hometv") => "hometv".to_owned(),
        Some("homesi") => "homesi".to_owned(),
        _ => "specula".to_owned(),
    }
}

fn rust_string(value: &str) -> String {
    serde_json::to_string(value).expect("seat strings must be serializable")
}

fn fire_seal(requested: &str) -> Option<(String, Vec<String>)> {
    let input = env::var("CADUCEUS_WUKONG_FIRE_SEAL").ok()?;
    let line = input.trim();
    if line.is_empty() {
        return None;
    }
    let rest = line.strip_prefix("MGLA1|").expect("Fire Seal must start with MGLA1|");
    let mut fields = BTreeMap::new();
    for field in rest.split('|') {
        let (key, value) = field.split_once('=').expect("Fire Seal field must contain =");
        assert!(!key.is_empty() && fields.insert(key, value).is_none(), "Fire Seal field invalid or duplicated");
    }
    let required = |key: &str| -> &str {
        fields.get(key).copied().filter(|value| !value.is_empty())
            .unwrap_or_else(|| panic!("Fire Seal missing {key}"))
    };
    let product = required("product");
    assert_eq!(product, format!("wukong-fire-{requested}"), "Fire Seal profile mismatch");
    let band = required("band");
    assert!(band.len() == 64 && band.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "Fire Seal band invalid");
    let ordinal_text = required("licensee").strip_prefix(&format!("{product}:"))
        .expect("Fire Seal licensee profile mismatch");
    assert!(!ordinal_text.is_empty() && ordinal_text.bytes().all(|b| b.is_ascii_digit()), "Fire Seal ordinal invalid");
    let ordinal: u64 = ordinal_text.parse().expect("Fire Seal ordinal invalid");
    assert!(ordinal > 0, "Fire Seal ordinal must be positive");
    let issued = required("issued");
    required("sig");
    let mut members = Vec::new();
    let mut found_debian = false;
    for term in required("grant").split(',') {
        let (name, value) = term.split_once(':').expect("Fire Seal grant term invalid");
        assert!(!name.is_empty() && !value.is_empty(), "Fire Seal grant term invalid");
        if name == "debian" {
            found_debian = true;
            break;
        }
        members.push(name.to_owned());
    }
    assert!(found_debian && !members.is_empty(), "Fire Seal requires members before debian");
    let metadata = serde_json::json!({"line": line, "product": product, "ordinal": ordinal,
        "band": band, "issued": issued, "syzygy_members": members});
    Some((metadata.to_string(), members))
}

fn valid_gpu_power_source(row: &serde_json::Value) -> bool {
    matches!(
        (row["source"].as_str(), row["power_source"].as_str()),
        (Some("drm-sysfs" | "i915-rc6"), Some("drm-hwmon"))
            | (Some("nvidia-smi"), Some("nvidia-smi"))
    )
}

fn hardware_makers(path: &Path, profiles: &[&str]) -> serde_json::Value {
    use serde_json::Value;

    fn identifier(word: &str) -> bool {
        !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    }

    fn text(value: &Value) -> bool {
        value.as_str().is_some_and(|s| !s.trim().is_empty() && s.trim() == s)
    }

    fn valid_gpu(row: &Value, discrete: bool) -> bool {
        let (Some(id), Some(vendor)) = (row["id"].as_str(), row["vendor"].as_str()) else {
            return false;
        };
        let Some(hex) = vendor.strip_prefix("0x") else { return false };
        if !identifier(id)
            || hex.len() != 4
            || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || row["card_match"].as_str().and_then(|s| s.strip_prefix("vendor:")) != Some(vendor)
        {
            return false;
        }
        if (discrete && !valid_gpu_power_source(row)) || (!discrete && row.get("power_source").is_some()) {
            return false;
        }
        let fields = row.as_object().map_or(0, |row| row.len());
        let power_fields = usize::from(discrete);
        match row["source"].as_str() {
            Some("drm-sysfs") => fields == 5 + power_fields && row["temperature_labels"]
                .as_array()
                .is_some_and(|labels| !labels.is_empty() && labels.iter().all(text)),
            Some("i915-rc6" | "nvidia-smi") => fields == 4 + power_fields,
            _ => false,
        }
    }

    let source = fs::read_to_string(path).expect("hardware maker table must be readable");
    let makers: Value = serde_json::from_str(&source).expect("hardware maker table must be valid JSON");
    assert!(makers.as_object().is_some_and(|tables| tables.len() == 3),
        "hardware maker table must contain only CPU, card, and appliance tables");
    let rows = |key: &str| {
        makers[key].as_object().filter(|rows| !rows.is_empty())
            .unwrap_or_else(|| panic!("hardware maker table requires a nonempty {key} table"))
    };
    for (maker, row) in rows("cpu_makers") {
        let valid_sensors = row["cpu_temperature"].as_array().is_some_and(|sensors| {
            !sensors.is_empty() && sensors.iter().all(|sensor| {
                sensor.as_object().is_some_and(|fields| fields.len() == 2)
                    && text(&sensor["hwmon_name"]) && text(&sensor["label"])
            })
        });
        assert!(identifier(maker) && row.as_object().is_some_and(|fields| fields.len() == 2)
            && valid_sensors && valid_gpu(&row["chip_graphics"], false), "invalid hardware CPU maker row: {maker}");
    }
    for (maker, row) in rows("card_makers") {
        assert!(identifier(maker) && valid_gpu(row, true), "invalid hardware card maker row: {maker}");
    }
    let appliances = rows("appliances");
    assert!(appliances.contains_key("default"), "hardware maker table requires a default appliance row");
    for (profile, row) in appliances {
        assert!((profile == "default" || profiles.contains(&profile.as_str()))
            && row.as_object().is_some_and(|fields| fields.len() == 1)
            && matches!(row["gpu"].as_str(), Some("card" | "none")), "invalid hardware appliance row: {profile}");
    }
    makers
}

fn module_ident(namespace: &str) -> String {
    let mut ident = String::from("leaf_");
    for byte in namespace.bytes() {
        match byte {
            97..=122 | 65..=90 | 48..=57 => ident.push(byte as char),
            47 | 45 => ident.push(char::from(95)),
            58 => ident.push_str("_colon_"),
            _ => ident.push_str(&format!("_x{byte:02x}_")),
        }
    }
    ident
}

fn feature_cfg_ident(feature: &str) -> String {
    let mut ident = String::from("carapace_feature_");
    for byte in feature.bytes() {
        match byte {
            97..=122 | 48..=57 => ident.push(byte as char),
            _ => ident.push('_'),
        }
    }
    ident
}

fn walk_json_leaves(root: &Path) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let entries = fs::read_dir(root)
        .unwrap_or_else(|error| panic!("route-directory-unreadable:{}:{error}", root.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| {
            panic!("route-directory-entry-unreadable:{}:{error}", root.display())
        });
        let path = entry.path();
        let metadata = fs::metadata(&path)
            .unwrap_or_else(|error| panic!("route-entry-unreadable:{}:{error}", path.display()));
        if metadata.is_dir() {
            out.extend(walk_json_leaves(&path));
        } else if path.file_name().and_then(|n| n.to_str()) == Some("index.json") {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("route-leaf-unreadable:{}:{error}", path.display()));
            let value = serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("route-leaf-invalid:{}:{error}", path.display()));
            out.push(value);
        }
    }
    out
}

fn has_legacy_signal_key(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(fields) => {
            fields.contains_key("first_missing_signal") || fields.values().any(has_legacy_signal_key)
        }
        serde_json::Value::Array(items) => items.iter().any(has_legacy_signal_key),
        _ => false,
    }
}

fn check_intent_signal_keys(root: &Path, visit: &mut impl FnMut(&Json)) {
    // This intent returns the profile's opaque JSON without renaming its fields.
    const OPAQUE_PROFILE: &str = "schema/intents/appliance/appliance-identity/read-the-appliance-identity-from-its-profile-file.json";

    for entry in fs::read_dir(root)
        .unwrap_or_else(|error| panic!("intent-schema-directory:{}:{error}", root.display()))
    {
        let entry = entry.expect("intent schema directory entry readable");
        let path = entry.path();
        if entry.file_type().expect("intent schema entry type readable").is_dir() {
            check_intent_signal_keys(&path, visit);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("intent-schema-unreadable:{}:{error}", path.display()));
            let schema: serde_json::Value = serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("intent-schema-invalid:{}:{error}", path.display()));
            let intent = path.strip_prefix("schema/intents").unwrap().with_extension("");
            let intent = intent.to_str()
                .unwrap_or_else(|| panic!("intent-schema-path-not-utf8:{}", path.display()));
            assert_eq!(
                schema["schema"].as_str(), Some("caduceus.staff.v1"),
                "intent-schema-parent:{}", path.display()
            );
            assert_eq!(
                schema["intent"].as_str(), Some(intent),
                "intent-schema-path-mismatch:{}", path.display()
            );
            assert!(
                schema["exousia"].is_boolean(),
                "intent-schema-exousia:{}: expected a boolean", path.display()
            );
            assert!(
                path == Path::new(OPAQUE_PROFILE) || !has_legacy_signal_key(&schema),
                "intent-schema-canonical-signal:{}: use firstMissingSignal instead of first_missing_signal",
                path.display()
            );
            if let Some(signals) = schema.get("optional_precondition_signals") {
                assert!(
                    signals.as_array().is_some_and(|signals| signals.iter().all(|signal| {
                        signal.as_str().is_some_and(|signal| !signal.trim().is_empty())
                    })),
                    "intent-schema-optional-precondition-signals:{}: expected an array of non-empty strings",
                    path.display()
                );
            }
            visit(&schema);
        }
    }
}

fn defconfig_for_profile(profile: &str) -> (Vec<String>, Option<String>) {
    let path = format!("schema/carapace/{profile}.json");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("carapace-defconfig-unreadable:{path}:{error}"));
    let value: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("carapace-defconfig-invalid:{path}:{error}"));
    let declared = value
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert_eq!(declared, profile, "carapace-defconfig-profile-mismatch:{path}");
    let answers = value
        .get("sclerites")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("carapace-defconfig-sclerites-missing:{path}"))
        .iter()
        .map(|feature| {
            feature
                .as_str()
                .unwrap_or_else(|| panic!("carapace-defconfig-answer-invalid:{path}"))
                .to_owned()
        })
        .collect();
    let gui_face = value
        .get("gui_face")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    (answers, gui_face)
}

struct FaceControl<'a> {
    face: &'a str,
    id: &'a str,
    method: &'a str,
    path: &'a str,
    hold: Option<&'a str>,
    leaf: &'a str,
}

impl FaceControl<'_> {
    fn into_resolved(self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "face": self.face,
            "id": self.id,
            "method": self.method,
            "path": self.path,
            "leaf": self.leaf,
        });
        if let Some(hold) = self.hold {
            value["hold"] = serde_json::json!(hold);
        }
        value
    }
}

fn is_face_http_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    // Allow braces for named route parameters used in sentinel probes.
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let is_hex = |b: u8| b.is_ascii_hexdigit();
            if !bytes.next().is_some_and(is_hex) || !bytes.next().is_some_and(is_hex) {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"/-._~!$&'()*+,;=:@{}".contains(&byte) {
            return false;
        }
    }
    true
}

fn leaf_face_controls<'a>(
    entry: &'a serde_json::Value,
    leaf: &'a str,
) -> impl Iterator<Item = FaceControl<'a>> {
    use serde_json::Value;

    entry
        .get("face_controls")
        .into_iter()
        .flat_map(move |value| {
            value.as_array().unwrap_or_else(|| {
                panic!("carapace-face-control-invalid:{leaf}:face_controls must be an array")
            })
        })
        .enumerate()
        .map(move |(index, row)| {
            let invalid = |reason: &str| -> ! {
                panic!("carapace-face-control-invalid:{leaf}:face_controls[{index}] {reason}")
            };
            let row = row.as_object().unwrap_or_else(|| invalid("must be an object"));
            let required = |key: &str| {
                row.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| invalid(&format!("{key} must be a string")))
            };

            let face = required("face");
            if !matches!(face, "Coronatio" | "Noesis" | "GTK") {
                invalid("face must be Coronatio, Noesis, or GTK");
            }
            let id = required("id");
            let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            if !id.as_bytes().split_first().is_some_and(|(&first, rest)| {
                alnum(first) && rest.iter().all(|&b| alnum(b) || b == b'-')
            }) {
                invalid("id must match [a-z0-9][a-z0-9-]*");
            }
            let method = required("method");
            let path = required("path");
            if face == "GTK" {
                if method != "PLUG" {
                    invalid("method must be PLUG for GTK");
                }
                if !path.strip_prefix("gtk://").is_some_and(|plug| {
                    !plug.is_empty()
                        && plug.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                }) {
                    invalid("path must be gtk:// followed by a plug id");
                }
            } else {
                if !matches!(method, "GET" | "POST" | "PUT") {
                    invalid("method must be GET, POST, or PUT for an HTTP face");
                }
                if !is_face_http_path(path) {
                    invalid("path must be a face-local HTTP path");
                }
            }
            let hold = match row.get("hold") {
                None | Some(Value::Null) => None,
                Some(value) => match value.as_str() {
                    Some(hold @ ("power-off-never-pressed" | "pressed-after-answer")) => Some(hold),
                    _ => invalid("hold must be null, power-off-never-pressed, or pressed-after-answer"),
                },
            };
            if row.contains_key("leaf") {
                invalid("leaf is derived from the owning namespace and must not be declared");
            }
            FaceControl {
                face,
                id,
                method,
                path,
                hold,
                leaf,
            }
        })
}

struct ResolvedProfile {
    routes: Vec<String>,
    commands: Vec<String>,
    sclerites: Vec<String>,
    face_controls: Vec<serde_json::Value>,
}

fn shelf_band_is_indexed(sbin: &Path, wanted: &str) -> bool {
    let root = sbin.join("agathodaimon");
    let read = |path: &Path| -> Option<serde_json::Value> {
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
    };
    fn walk(
        dir: &Path,
        prefix: &str,
        wanted: &str,
        read: &dyn Fn(&Path) -> Option<serde_json::Value>,
    ) -> bool {
        let Some(index) = read(&dir.join("index.json")) else {
            return false;
        };
        let Some(children) = index
            .get("children")
            .or_else(|| index.get("entries"))
            .and_then(serde_json::Value::as_array)
        else {
            return false;
        };
        for child in children {
            let name = match child {
                serde_json::Value::String(s) => s.as_str(),
                serde_json::Value::Object(m) => m
                    .get("path")
                    .or_else(|| m.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
                _ => "",
            };
            let band = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let child_dir = dir.join(name);
            let child_index_path = child_dir.join("index.json");
            let child_index = read(&child_index_path);
            if band == wanted {
                if child_index_path.is_file() && child_index.is_none() {
                    return false;
                }
                // Chords need no face file: the band index or its shared intent supplies the program.
                if child_index.as_ref().is_some_and(|index| index["serve"].is_array())
                    || read(&Path::new("schema/intents").join(format!("{wanted}.json")))
                        .is_some_and(|seat| seat["serve"].is_array())
                {
                    return true;
                }
                let face = child_index
                    .as_ref()
                    .and_then(|index| index.get("face"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("index.py");
                return child_dir.join(face).is_file();
            }
            if child_dir.is_dir()
                && child_index_path.is_file()
                && walk(&child_dir, &band, wanted, read)
            {
                return true;
            }
        }
        false
    }
    walk(&root, "", wanted, &read)
}

fn split_cfg_args(expression: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, character) in expression.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                args.push(expression[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < expression.len() {
        args.push(expression[start..].trim());
    }
    args
}

fn cfg_expression_is_active(expression: &str, active_cfgs: &BTreeSet<String>) -> bool {
    let expression = expression.trim();
    if let Some(inner) = expression.strip_prefix("any(").and_then(|value| value.strip_suffix(')')) {
        return split_cfg_args(inner)
            .into_iter()
            .any(|value| cfg_expression_is_active(value, active_cfgs));
    }
    if let Some(inner) = expression.strip_prefix("all(").and_then(|value| value.strip_suffix(')')) {
        return split_cfg_args(inner)
            .into_iter()
            .all(|value| cfg_expression_is_active(value, active_cfgs));
    }
    if let Some(inner) = expression.strip_prefix("not(").and_then(|value| value.strip_suffix(')')) {
        return !cfg_expression_is_active(inner, active_cfgs);
    }
    active_cfgs.contains(expression)
}

fn read_build_table(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn selected_native_cli_prefixes(active_cfgs: &BTreeSet<String>) -> BTreeSet<String> {
    // These are the guarded legacy dispatch prefixes in src/cli.rs, not
    // commands or HTTP doors. The resolved profile still selects commands.
    let path = "carapace/cli-native-prefixes.json";
    let groups: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(&read_build_table(path))
            .unwrap_or_else(|error| panic!("{path}: {error}"));
    let mut active = BTreeSet::new();
    for (index, mut group) in groups.into_iter().enumerate() {
        let cfg = group.remove("cfg");
        let prefixes: Vec<String> = group
            .remove("prefixes")
            .and_then(|value| serde_json::from_value(value).ok())
            .filter(|prefixes: &Vec<String>| !prefixes.is_empty())
            .unwrap_or_else(|| panic!("{path}: group {index} needs a nonempty string prefix list"));
        assert!(group.is_empty(), "{path}: unknown field in group {index}");
        let enabled = cfg.as_ref().is_none_or(|value| {
            let expression = value
                .as_str()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| panic!("{path}: invalid cfg in group {index}"));
            cfg_expression_is_active(expression, active_cfgs)
        });
        for prefix in prefixes {
            assert!(
                prefix
                    .split(' ')
                    .all(|word| !word.is_empty() && !word.contains(char::is_whitespace)),
                "{path}: invalid command prefix {prefix:?} in group {index}"
            );
            if enabled {
                active.insert(prefix);
            }
        }
    }
    active
}

const PROFILES: [&str; 5] = ["homeserver", "homeconsole", "hometv", "homesi", "specula"];

type Json = serde_json::Value;

fn main() {
    // Profile authority is read before the canopy walk and before code generation.
    let root = caduceus_root();
    let birth_certificate = birth_certificate_path(&root);
    let explicit = env::var("CADUCEUS_PROFILE").ok();
    let requested = resolve_build_profile(explicit.as_deref(), &root);
    assert!(
        PROFILES.contains(&requested.as_str()),
        "unknown CADUCEUS_PROFILE: {requested}"
    );
    let profile_path = format!("schema/carapace/{requested}.json");
    let profile_source = fs::read_to_string(&profile_path)
        .unwrap_or_else(|_| panic!("profile authority must be readable: {profile_path}"));
    let profile_authority: serde_json::Value =
        serde_json::from_str(&profile_source).expect("selected carapace valid JSON");
    let active_gui_face = profile_authority
        .get("gui_face")
        .and_then(serde_json::Value::as_str);
    println!("cargo:rerun-if-env-changed=CADUCEUS_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=CADUCEUS_BUILD_ENV_SHA");
    println!("cargo:rerun-if-env-changed=CADUCEUS_WUKONG_FIRE_SEAL");
    println!("cargo:rerun-if-env-changed=CADUCEUS_PROFILE");
    println!("cargo:rerun-if-env-changed=CADUCEUS_ROOT");
    println!("cargo:rerun-if-changed={}", birth_certificate.display());
    println!("cargo:rerun-if-env-changed=CADUCEUS_SBIN_PATH");
    println!("cargo:rerun-if-changed=schema/caduceus.staff.v1.json");
    println!("cargo:rerun-if-changed=routes");
    println!("cargo:rerun-if-changed=src/routes");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    emit_protocol_seat(&out_dir);
    emit_hyalos_seats(&out_dir);
    emit_hardware_tables(&out_dir, &requested);
    let secrets = emit_public_schemas(&out_dir);
    emit_build_identity();

    let model = load_carapace_model();
    let features = model["features"].as_object().expect("carapace model features must be an object");
    let feature_ids = features.keys().cloned().collect::<BTreeSet<_>>();
    let leaf_entries = walk_json_leaves(Path::new("routes"));
    validate_snake_shelf(&leaf_entries);
    let disabled = http_door_opt_outs(&leaf_entries);
    let registration = |namespace: &str| http_registration(namespace, &disabled);
    validate_chords(&leaf_entries, registration, &secrets);
    validate_leaf_declarations(&leaf_entries, &feature_ids);
    validate_intent_seats(&leaf_entries, registration);

    let mut generated = profile_preamble(&requested, &profile_source, active_gui_face);
    let resolved_profiles = resolve_profiles(&model, features, &leaf_entries, &mut generated);
    check_or_write_resolved(&resolved_profiles);
    let active = resolved_profiles.get(&requested)
        .unwrap_or_else(|| panic!("resolved profile missing: {requested}"));
    emit_profile_rosters(&mut generated, &feature_ids, active);
    emit_selected_leaves(&out_dir, &leaf_entries, active, registration);
    emit_rust_primitives(&out_dir, &leaf_entries);
    fs::write(out_dir.join("profile_routes.rs"), generated)
        .expect("generated profile routes writable");
}

fn emit_protocol_seat(out_dir: &Path) {
    let source = fs::read_to_string("schema/caduceus.staff.v1.json").expect("protocol seat must be readable");
    let seat: serde_json::Value =
        serde_json::from_str(&source).expect("protocol seat must be valid JSON");
    let _schema = seat
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .expect("protocol seat schema must be a string");
    let _kernel_fields = seat["kernel"]["required"]
        .as_array()
        .expect("protocol seat kernel.required must be an array")
        .iter()
        .map(|value| {
            value
                .as_str()
                .expect("protocol seat kernel fields must be strings")
        })
        .collect::<Vec<_>>();
    let serpents_shelf_path = seat["serpents_shelf"]["path"]
        .as_str()
        .expect("protocol seat serpents_shelf.path must be a string");
    let benchmark_families = seat["flags"]["families"]
        .as_object()
        .expect("protocol seat flags.families must be an object");
    let mut benchmark_declaration = None;
    for (name, family) in benchmark_families {
        if let Some(native) = family.get("native_benchmark") {
            assert!(
                benchmark_declaration.is_none(),
                "protocol seat must declare one native benchmark flag family"
            );
            benchmark_declaration = Some((name.as_str(), family, native));
        }
    }
    let (benchmark_flag_name, benchmark_family, native_benchmark) = benchmark_declaration
        .expect("protocol seat native benchmark flag family must be declared");
    assert_eq!(
        benchmark_family.get("shape").and_then(serde_json::Value::as_str),
        Some("boolean"),
        "protocol seat benchmark flag shape must be boolean"
    );
    assert_eq!(
        benchmark_family.get("absent").and_then(serde_json::Value::as_str),
        Some("primitive"),
        "protocol seat absent benchmark flag must select the primitive path"
    );
    let benchmark_seat_bytes = fs::read_to_string("schema/caduceus.benchmark.v1.json")
        .expect("canonical benchmark declaration readable");
    let benchmark_seat: serde_json::Value = serde_json::from_str(&benchmark_seat_bytes)
        .expect("canonical benchmark declaration valid");
    let benchmark_schema = benchmark_seat["schema"]
        .as_str()
        .expect("canonical benchmark declaration schema must be a string");
    assert_eq!(
        native_benchmark["schema"].as_str(),
        Some(benchmark_schema),
        "protocol seat benchmark schema must name the canonical public declaration"
    );
    let event_seat_bytes = fs::read_to_string("schema/hyalos.channel.event.v2.json")
        .expect("canonical Hyalos event declaration readable");
    let event_seat: serde_json::Value = serde_json::from_str(&event_seat_bytes)
        .expect("canonical Hyalos event declaration valid");
    let hyalos_event_schema = event_seat["schema"]
        .as_str()
        .expect("canonical Hyalos event declaration schema must be a string");
    assert_eq!(
        hyalos_event_schema,
        "hyalos.channel.event.v2",
        "canonical Hyalos event declaration must name the v2 channel event"
    );
    let benchmark_serve_locus = native_benchmark["serve_locus"]
        .as_str()
        .expect("protocol seat benchmark serve locus must be a string");
    let benchmark_serve_ordinal_base = native_benchmark["serve_ordinal_base"]
        .as_u64()
        .expect("protocol seat benchmark serve ordinal base must be an unsigned integer");

    let generated = format!("pub const SERPENTS_SHELF_PATH: &str = {serpents_shelf_path};\n         pub const BENCHMARK_FLAG_NAME: &str = {benchmark_flag_name};\n         pub const BENCHMARK_REPORT_SCHEMA: &str = {benchmark_schema};\n         pub const HYALOS_EVENT_SCHEMA: &str = {hyalos_event_schema};\n         pub const BENCHMARK_SERVE_LOCUS: &str = {benchmark_serve_locus};\n         pub const BENCHMARK_SERVE_ORDINAL_BASE: u64 = {benchmark_serve_ordinal_base};\n", serpents_shelf_path = rust_string(serpents_shelf_path), benchmark_flag_name = rust_string(benchmark_flag_name), benchmark_schema = rust_string(benchmark_schema), hyalos_event_schema = rust_string(hyalos_event_schema), benchmark_serve_locus = rust_string(benchmark_serve_locus));
    fs::write(out_dir.join("protocol_seat.rs"), generated)
        .expect("generated protocol metadata must be writable");
}

fn emit_hyalos_seats(out_dir: &Path) {
    // Like the channel event, check identities against the canonical JSON at
    // build time. The writer reads these seats from disk, not from baked rules.
    let mut hyalos_seats = String::new();
    for (name, id) in [("ROW_SCHEMA", "hyalos.row.v1"), ("KINDS_SCHEMA", "hyalos.kinds.v1")] {
        let path = format!("schema/{id}.json");
        println!("cargo:rerun-if-changed={path}");
        let bytes = fs::read_to_string(&path).expect("Hyalos writer seat readable");
        let seat: serde_json::Value = serde_json::from_str(&bytes).expect("Hyalos writer seat valid JSON");
        assert_eq!(seat["schema"].as_str(), Some(id), "Hyalos writer seat identity");
        hyalos_seats.push_str(&format!("const {name}: &str = {};\n", rust_string(id)));
    }
    fs::write(out_dir.join("hyalos_seats.rs"), hyalos_seats)
        .expect("generated Hyalos seat identities must be writable");
}

fn emit_hardware_tables(out_dir: &Path, requested: &str) {
    // The hardware registry is authored at build time and embedded in the binary.
    let mut hardware = serde_json::Map::new();
    let hardware_dir = Path::new("schema/hardware");
    let entries = fs::read_dir(hardware_dir).expect("hardware table directory must be readable");
    for entry in entries {
        let path = entry.expect("hardware table entry must be readable").path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let rev = path.file_stem().and_then(|value| value.to_str())
            .expect("hardware table filename must be UTF-8");
        assert!(!rev.is_empty() && rev.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'), "hardware-rev-invalid:{}", path.display());
        let text = fs::read_to_string(&path).expect("hardware table must be readable");
        let value: serde_json::Value = serde_json::from_str(&text).expect("hardware table must be valid JSON");
        assert_eq!(value.get("rev").and_then(serde_json::Value::as_str), Some(rev), "hardware-rev-filename-mismatch:{}", path.display());
        let gpus = value["gpus"].as_array().expect("hardware gpus must be an array");
        assert!(gpus.iter().all(|gpu| gpu.get("power_source").is_none() || valid_gpu_power_source(gpu)),
            "hardware-gpu-power-source-invalid:{}", path.display());
        assert!(hardware.insert(rev.to_owned(), value).is_none(), "duplicate hardware rev");
    }
    let embedded = serde_json::Value::Object(hardware).to_string();
    let makers = hardware_makers(Path::new("schema/hardware-makers/table.json"), &PROFILES);
    fs::write(out_dir.join("hardware_table.rs"),
        format!("pub const HARDWARE_TABLE_JSON: &str = {};\npub const HARDWARE_MAKERS_JSON: &str = {};\n",
            rust_string(&embedded), rust_string(&makers.to_string())))
        .expect("hardware table output must be writable");

    let valid_factor = |value: &serde_json::Value| {
        value
            .as_f64()
            .is_some_and(|factor| factor.is_finite() && (0.1..=10.0).contains(&factor))
    };
    let calibration_table = |entries: &str| {
        let path = format!("schema/power-calibration/{entries}.json");
        println!("cargo:rerun-if-changed={path}");
        let bytes = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let table: serde_json::Value = serde_json::from_str(&bytes)
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        assert!(
            valid_factor(&table["default"]),
            "{path}: default must be a number in [0.1, 10.0]"
        );
        let rows = table[entries].as_object()
            .unwrap_or_else(|| panic!("{path}: {entries} must be an object"));
        for (key, factor) in rows {
            assert!(
                !key.trim().is_empty() && valid_factor(factor),
                "{path}: invalid calibration entry {key:?}: expected a non-empty key and a number in [0.1, 10.0]"
            );
        }
        let literal = |value: &serde_json::Value| format!("{:?}", value.as_f64()
            .unwrap_or_else(|| panic!("{path}: expected validated calibration factor")));
        let factors = rows.iter().map(|(key, factor)| {
            format!("({}, {})", rust_string(key), literal(factor))
        }).collect::<Vec<_>>().join(",");
        (literal(&table["default"]), factors)
    };
    let (cpu_default, cpu_factors) = calibration_table("processors");
    let (gpu_default, gpu_factors) = calibration_table("gpus");
    let appliances = &makers["appliances"];
    let appliance = appliances.get(requested).unwrap_or(&appliances["default"]);
    let gpu_power_enabled = appliance["gpu"] == "card";
    fs::write(
        out_dir.join("power_calibration_table.rs"),
        format!(
            "pub const CPU_POWER_DEFAULT: f64 = {cpu_default};\n\
             pub const CPU_POWER_FACTORS: &[(&str, f64)] = &[{cpu_factors}];\n\
             pub const GPU_POWER_DEFAULT: f64 = {gpu_default};\n\
             pub const GPU_POWER_FACTORS: &[(&str, f64)] = &[{gpu_factors}];\n\
             pub const GPU_POWER_ENABLED: bool = {gpu_power_enabled};\n"
        ),
    )
    .expect("power calibration table output must be writable");
}

fn validate_local_ai_schema(path: &Path) {
    const ROLES: &[&str] = &[
        "text-to-text",
        "embedding",
        "speech-to-text",
        "reranking",
        "vision",
        "text-to-speech",
    ];
    let text = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("local-ai-schema-unreadable:{}:{error}", path.display()));
    let schema: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("local-ai-schema-invalid:{}:{error}", path.display()));
    let parameters = schema
        .get("parameters")
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| panic!("local-ai-schema-parameters-missing:{}", path.display()));
    let model_types = schema
        .get("model_types")
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| panic!("local-ai-schema-model-types-missing:{}", path.display()));
    let slots = schema
        .pointer("/fields/slots/fields")
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| panic!("local-ai-schema-slots-missing:{}", path.display()));
    for role in ROLES {
        let entry = model_types
            .get(*role)
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| panic!("local-ai-schema-role-missing:{role}"));
        let slot_name = entry
            .get("slot")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("local-ai-schema-role-slot-missing:{role}"));
        let slot_entry = slots
            .get(slot_name)
            .unwrap_or_else(|| panic!("local-ai-schema-slot-missing:{slot_name} for role {role}"));
        assert_eq!(
            slot_entry.pointer("/fields/role/const").and_then(serde_json::Value::as_str),
            Some(*role),
            "local-ai-schema-role-const-mismatch:{slot_name}"
        );
        let role_params = entry
            .get("parameters")
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| panic!("local-ai-schema-role-parameters-missing:{role}"));
        let expected_ref = format!("#/model_types/{role}/parameters");
        assert_eq!(
            slot_entry.get("parameters_ref").and_then(Json::as_str),
            Some(expected_ref.as_str()),
            "local-ai-schema-slot-parameters-ref-mismatch:{slot_name}"
        );
        let slot_fields = slot_entry["fields"].as_object()
            .unwrap_or_else(|| panic!("local-ai-schema-slot-fields-missing:{slot_name}"));
        for key in slot_fields.keys() {
            assert!(
                matches!(key.as_str(), "role" | "model" | "port" | "lan" | "mmproj"),
                "local-ai-schema-slot-nonintrinsic-field:{slot_name}:{key}"
            );
        }
        for param_id in role_params {
            let id = param_id
                .as_str()
                .unwrap_or_else(|| panic!("local-ai-schema-role-parameter-nonstring:{role}"));
            assert!(
                parameters.contains_key(id),
                "local-ai-schema-role-parameter-unknown:{role}:{id}"
            );
        }
    }
    for (slot_name, slot_entry) in slots {
        let role = slot_entry
            .pointer("/fields/role/const")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("local-ai-schema-slot-role-const-missing:{slot_name}"));
        let model_type = model_types
            .get(role)
            .unwrap_or_else(|| panic!("local-ai-schema-slot-role-unknown:{slot_name}:{role}"));
        assert_eq!(
            model_type.get("slot").and_then(serde_json::Value::as_str),
            Some(slot_name.as_str()),
            "local-ai-schema-slot-mismatch:{slot_name}:{role}"
        );
    }
}

fn schema_string_array<'a>(value: &'a Json, label: &str) -> Vec<&'a str> {
    let values = value
        .as_array()
        .unwrap_or_else(|| panic!("{label}: expected an array of strings"));
    let mut unique = BTreeSet::new();
    values
        .iter()
        .map(|value| {
            let value = value
                .as_str()
                .unwrap_or_else(|| panic!("{label}: expected an array of strings"));
            assert!(!value.trim().is_empty(), "{label}: strings must be nonempty");
            assert!(unique.insert(value), "{label}: duplicate string {value:?}");
            value
        })
        .collect()
}

fn schema_type_declaration(node: &Json, label: &str) {
    let Some(type_value) = node.get("type") else {
        return;
    };
    let primitive = |name: &str| matches!(name, "null" | "boolean" | "object" | "array" | "number" | "integer" | "string");
    match type_value {
        Json::String(value) => assert!(primitive(value), "{label}: unknown primitive type {value:?}"),
        Json::Array(values) => {
            assert!(!values.is_empty(), "{label}: type array must be nonempty");
            let names = schema_string_array(type_value, &format!("{label}.type"));
            assert!(names.into_iter().all(primitive), "{label}: unknown primitive type in union");
        }
        _ => panic!("{label}: schema node type must be a string or an array of strings"),
    }
}

fn schema_field_names(node: &Json) -> BTreeSet<&str> {
    ["fields", "properties"]
        .iter()
        .filter_map(|key| node.get(*key).and_then(Json::as_object))
        .flat_map(|fields| fields.keys().map(String::as_str))
        .collect()
}

fn validate_required_membership(node: &Json, label: &str, overlay: &BTreeSet<&str>) {
    let Some(required) = node.get("required") else {
        return;
    };
    let names = schema_string_array(required, &format!("{label}.required"));
    let fields = schema_field_names(node);
    if fields.is_empty() && overlay.is_empty() {
        return;
    }
    for name in names {
        assert!(
            fields.contains(name) || overlay.contains(name),
            "{label}: required field {name:?} has no declared field"
        );
    }
}

fn validate_schema_nodes<'a>(document: &'a Json, node: &'a Json, inherited: &BTreeSet<&'a str>, label: &str) {
    let Some(object) = node.as_object() else {
        return;
    };
    schema_type_declaration(node, label);
    let mut declared = inherited.clone();
    // W42 Local AI slots inherit only the named canonical parameter definitions.
    if let Some(reference) = node.get("parameters_ref") {
        let pointer = reference.as_str().and_then(|reference| reference.strip_prefix('#'))
            .unwrap_or_else(|| panic!("{label}: invalid parameters_ref"));
        let names = document.pointer(pointer).unwrap_or_else(|| panic!("{label}: missing parameters_ref target"));
        for name in schema_string_array(names, label) {
            assert!(document["parameters"].get(name).is_some(), "{label}: unknown parameter {name}");
            declared.insert(name);
        }
    }
    validate_required_membership(node, label, &declared);

    for key in ["fields", "properties", "returns", "definitions", "$defs"] {
        if let Some(fields) = object.get(key).and_then(Json::as_object) {
            for (name, child) in fields {
                assert!(!name.trim().is_empty(), "{label}.{key}: field names must be nonempty");
                validate_schema_nodes(document, child, &BTreeSet::new(), &format!("{label}.{key}.{name}"));
            }
        }
    }
    for key in ["items", "values", "additionalProperties", "payload", "kernel"] {
        if let Some(child) = object.get(key).filter(|child| child.is_object()) {
            validate_schema_nodes(document, child, &BTreeSet::new(), &format!("{label}.{key}"));
        }
    }
    for key in ["allOf", "anyOf", "oneOf"] {
        if let Some(variants) = object.get(key).and_then(Json::as_array) {
            for (index, child) in variants.iter().enumerate() {
                let mut overlay = declared.clone();
                overlay.extend(schema_field_names(node));
                validate_schema_nodes(document, child, &overlay, &format!("{label}.{key}[{index}]"));
            }
        }
    }
}

fn validate_public_schema(id: &str, declaration: &Json) {
    assert!(declaration.is_object(), "public-schema-root-not-object:{id}");
    assert_eq!(
        declaration.get("schema").and_then(Json::as_str),
        Some(id),
        "public-schema-root-constant:{id}"
    );
    for key in ["fields", "properties"] {
        if let Some(schema_field) = declaration
            .get(key)
            .and_then(Json::as_object)
            .and_then(|fields| fields.get("schema"))
        {
            if let Some(constant) = schema_field.get("const") {
                assert_eq!(constant.as_str(), Some(id), "public-schema-field-constant:{id}");
            }
        }
    }
    let forms = declaration.get("forms").and_then(Json::as_object);
    let root_fields = schema_field_names(declaration);
    if let Some(required) = declaration.get("required") {
        let names = schema_string_array(required, &format!("{id}.required"));
        if id != "caduceus.staff.v1" {
            for name in names {
                assert!(root_fields.contains(name) || (root_fields.is_empty() && name == "schema"),
                    "{id}: root required field {name:?} has no declared field");
            }
        }
    }
    if let Some(forms) = forms {
        for (name, form) in forms {
            let label = format!("{id}.forms.{name}");
            assert!(form.is_object(), "{label}: form must be an object");
            if let Some(required) = form.get("required") {
                let names = schema_string_array(required, &format!("{label}.required"));
                let mut overlay = root_fields.clone();
                overlay.extend(schema_field_names(form));
                for field in names {
                    assert!(overlay.contains(field), "{label}: required field {field:?} has no declared field");
                }
            }
            for key in ["fields", "properties"] {
                if let Some(fields) = form.get(key).and_then(Json::as_object) {
                    for (field, node) in fields {
                        validate_schema_nodes(declaration, node, &BTreeSet::new(), &format!("{label}.{key}.{field}"));
                    }
                }
            }
        }
    }
    validate_schema_nodes(declaration, declaration, &BTreeSet::new(), id);

    if id == "caduceus.staff.v1" {
        let kernel = declaration
            .get("kernel")
            .and_then(Json::as_object)
            .unwrap_or_else(|| panic!("{id}: kernel must be an object"));
        let kernel_fields = schema_string_array(
            kernel.get("fields").unwrap_or_else(|| panic!("{id}: kernel.fields missing")),
            &format!("{id}.kernel.fields"),
        );
        let kernel_required = schema_string_array(
            kernel.get("required").unwrap_or_else(|| panic!("{id}: kernel.required missing")),
            &format!("{id}.kernel.required"),
        );
        for field in &kernel_required {
            assert!(kernel_fields.contains(field), "{id}: kernel.required field {field:?} is not in kernel.fields");
        }
        let top_required = schema_string_array(
            declaration.get("required").unwrap_or_else(|| panic!("{id}: top-level required missing")),
            &format!("{id}.required"),
        );
        for field in kernel_required {
            assert!(top_required.contains(&field), "{id}: top-level required omits kernel field {field:?}");
        }
        for field in top_required {
            assert!(kernel_fields.contains(&field), "{id}: top-level required field {field:?} is not in kernel.fields");
        }
    }

    if id == "coronatio.face-surface.v1" {
        let fields = declaration.get("fields").and_then(Json::as_object)
            .unwrap_or_else(|| panic!("{id}: fields missing"));
        validate_string_constant(fields.get("schema").unwrap_or_else(|| panic!("{id}: schema field missing")), id, id);
        validate_string_constant(fields.get("face").unwrap_or_else(|| panic!("{id}: face field missing")), id, "Coronatio");
        for field in ["primitives", "author_face"] {
            let node = fields.get(field).unwrap_or_else(|| panic!("{id}: {field} missing"));
            assert_eq!(node.get("type").and_then(Json::as_str), Some("array"), "{id}.{field}: expected an array node");
            assert_eq!(node.pointer("/items/type").and_then(Json::as_str), Some("string"), "{id}.{field}: expected string items");
        }
    }
    if id == "noesis.face-surface.v1" {
        let fields = declaration.get("fields").and_then(Json::as_object)
            .unwrap_or_else(|| panic!("{id}: fields missing"));
        validate_string_constant(fields.get("schema").unwrap_or_else(|| panic!("{id}: schema field missing")), id, id);
        validate_string_constant(fields.get("face").unwrap_or_else(|| panic!("{id}: face field missing")), id, "noesis");
        let caduceus = fields.get("caduceus").unwrap_or_else(|| panic!("{id}: caduceus missing"));
        assert_eq!(caduceus.get("type").and_then(Json::as_str), Some("object"), "{id}: caduceus must be an object");
        let caduceus_fields = caduceus.get("fields").and_then(Json::as_object)
            .unwrap_or_else(|| panic!("{id}: caduceus.fields missing"));
        for field in ["routes", "wire_paths", "secret_doors", "schema_ids"] {
            validate_string_array_schema(caduceus_fields.get(field).unwrap_or_else(|| panic!("{id}: caduceus.{field} missing")),
                &format!("{id}.caduceus.{field}"));
        }
        let manual_fields = fields.get("manual").and_then(|manual| manual.get("fields")).and_then(Json::as_object)
            .unwrap_or_else(|| panic!("{id}: manual.fields missing"));
        assert_eq!(fields.get("manual").and_then(|manual| manual.get("type")).and_then(Json::as_str), Some("object"),
            "{id}: manual must be an object");
        validate_string_array_schema(manual_fields.get("pages").unwrap_or_else(|| panic!("{id}: manual.pages missing")),
            &format!("{id}.manual.pages"));
    }
}

fn validate_string_constant(node: &Json, label: &str, wanted: &str) {
    assert_eq!(node.get("type").and_then(Json::as_str), Some("string"), "{label}: expected a primitive string");
    assert_eq!(node.get("const").and_then(Json::as_str), Some(wanted), "{label}: string constant mismatch");
}

fn validate_string_array_schema(node: &Json, label: &str) {
    assert_eq!(node.get("type").and_then(Json::as_str), Some("array"), "{label}: expected an array node");
    assert_eq!(node.get("items").and_then(|items| items.get("type")).and_then(Json::as_str), Some("string"),
        "{label}: expected primitive string items");
    assert!(node.get("uniqueItems").and_then(Json::as_bool) == Some(true), "{label}: items must be unique");
    assert!(node.get("minItems").and_then(Json::as_u64).is_some_and(|count| count > 0), "{label}: array must be nonempty");
    assert!(node.pointer("/items/minLength").and_then(Json::as_u64).is_some_and(|length| length > 0),
        "{label}: primitive strings must be nonempty");
}

fn intent_id_for_path(root: &Path, path: &Path) -> String {
    let relative = path
        .strip_prefix(root)
        .unwrap_or_else(|_| panic!("intent-path-outside-root:{}", path.display()))
        .with_extension("");
    let id = relative
        .to_str()
        .unwrap_or_else(|| panic!("intent-path-not-utf8:{}", path.display()));
    assert!(
        !id.is_empty() && id.split('/').all(|part| !part.is_empty() && part != "." && part != ".."),
        "intent-id-invalid:{}",
        path.display()
    );
    id.to_owned()
}

fn collect_intent_files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) {
        let entries = fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("intent-schema-directory:{}:{error}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|error| panic!("intent-schema-entry:{}:{error}", dir.display()));
            let kind = entry.file_type().unwrap_or_else(|error| panic!("intent-schema-entry-type:{}:{error}", entry.path().display()));
            let path = entry.path();
            if kind.is_dir() {
                walk(root, &path, files);
            } else if kind.is_file() && path.extension().and_then(|extension| extension.to_str()) == Some("json") {
                files.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort_by_key(|path| intent_id_for_path(root, path));
    files
}

fn collect_secret_paths(
    document: &Json,
    node: &Json,
    path: &mut Vec<String>,
    forms: Option<&serde_json::Map<String, Json>>,
    active_forms: &mut BTreeSet<String>,
    active_refs: &mut BTreeSet<String>,
    output: &mut BTreeSet<Vec<String>>,
    label: &str,
) {
    let Some(object) = node.as_object() else {
        return;
    };
    if object.get("secret").and_then(Json::as_bool) == Some(true)
        || object.get("writeOnly").and_then(Json::as_bool) == Some(true)
    {
        assert!(
            path.iter().all(|component| component == "*" || !component.contains('.')),
            "{label}: secret field path contains the dotted-path separator"
        );
        output.insert(path.clone());
    }
    if let Some(reference) = object.get("$ref").and_then(Json::as_str) {
        if reference.starts_with("#/") {
            assert!(active_refs.insert(reference.to_owned()), "{label}: recursive local schema reference {reference}");
            let target = document.pointer(&reference[1..])
                .unwrap_or_else(|| panic!("{label}: unresolved local schema reference {reference}"));
            collect_secret_paths(document, target, path, forms, active_forms, active_refs, output, label);
            active_refs.remove(reference);
        }
    }
    if let Some(reference) = object.get("form") {
        let name = reference.as_str().unwrap_or_else(|| panic!("{label}.form: expected a string"));
        if let Some(form) = forms.and_then(|forms| forms.get(name)) {
            assert!(active_forms.insert(name.to_owned()), "{label}: recursive named form {name}");
            collect_secret_paths(document, form, path, forms, active_forms, active_refs, output, label);
            active_forms.remove(name);
        }
    }
    for key in ["fields", "properties"] {
        if let Some(fields) = object.get(key).and_then(Json::as_object) {
            for (name, child) in fields {
                path.push(name.clone());
                collect_secret_paths(document, child, path, forms, active_forms, active_refs, output, label);
                path.pop();
            }
        }
    }
    // Standing flags such as box-sync's inlet use inline maps rather than a fields wrapper.
    if path.first().is_some_and(|room| room == "flags")
        && ["type", "fields", "properties"].into_iter().all(|key| !object.contains_key(key))
    {
        for (name, child) in object {
            if child.is_object() && !matches!(name.as_str(), "forms" | "items" | "values" | "additionalProperties") {
                path.push(name.clone());
                collect_secret_paths(document, child, path, forms, active_forms, active_refs, output, label);
                path.pop();
            }
        }
    }
    for room in ["payload", "target", "flags", "routine", "returns"] {
        if let Some(node) = object.get(room).filter(|node| node.is_object()) {
            path.push(room.to_owned());
            if room == "returns" {
                for (name, declaration) in node.as_object().expect("returns map") {
                    path.push(name.clone());
                    collect_secret_paths(document, declaration, path, forms, active_forms, active_refs, output, label);
                    path.pop();
                }
            } else {
                collect_secret_paths(document, node, path, forms, active_forms, active_refs, output, label);
            }
            path.pop();
        }
    }
    if let Some(named_forms) = object.get("forms").and_then(Json::as_object) {
        for (name, form) in named_forms {
            assert!(active_forms.insert(name.clone()), "{label}: recursive named form {name}");
            collect_secret_paths(
                document,
                form,
                path,
                Some(named_forms),
                active_forms,
                active_refs,
                output,
                label,
            );
            active_forms.remove(name);
        }
    }
    for key in ["items", "values", "additionalProperties"] {
        if let Some(child) = object.get(key).filter(|child| child.is_object()) {
            path.push("*".to_owned());
            collect_secret_paths(document, child, path, forms, active_forms, active_refs, output, label);
            path.pop();
        }
    }
    for key in ["allOf", "anyOf", "oneOf"] {
        if let Some(variants) = object.get(key).and_then(Json::as_array) {
            for child in variants {
                collect_secret_paths(document, child, path, forms, active_forms, active_refs, output, label);
            }
        }
    }
}

fn emit_public_schemas(out_dir: &Path) -> BTreeMap<String, BTreeSet<String>> {
    // Public seats have one source each. Preserve their exact bytes in the binary.
    println!("cargo:rerun-if-changed=schema");
    validate_local_ai_schema(Path::new("schema/appliance.local_ai.v1.json"));
    println!("cargo:rerun-if-changed=schema/index.json");
    println!("cargo:rerun-if-changed=schema/intents");
    let index_bytes = fs::read("schema/index.json").expect("schema/index.json readable");
    let index_source = String::from_utf8(index_bytes).expect("schema/index.json must be UTF-8");
    let index: Json = serde_json::from_str(&index_source).expect("schema/index.json valid JSON");
    let index_rows = index["seats"]
        .as_object()
        .expect("schema/index.json seats must be an object");
    // The index and actual root files must agree; there is no second allowlist.
    let indexed_files: BTreeSet<String> = index_rows
        .values()
        .map(|row| {
            row.get("file")
                .and_then(Json::as_str)
                .unwrap_or_else(|| panic!("public-schema-index-file-missing"))
                .to_owned()
        })
        .collect();
    let mut root_schema_files = BTreeSet::new();
    for entry in fs::read_dir("schema").expect("schema directory readable") {
        let path = entry.expect("schema directory entry readable").path();
        let metadata = fs::symlink_metadata(&path)
            .unwrap_or_else(|error| panic!("schema-directory-entry:{}:{error}", path.display()));
        if metadata.file_type().is_file()
            && path.file_name().and_then(|name| name.to_str()) != Some("index.json")
            && path.extension().and_then(|extension| extension.to_str()) == Some("json")
        {
            root_schema_files.insert(
                path.to_str()
                    .unwrap_or_else(|| panic!("schema-root-path-not-utf8:{}", path.display()))
                    .to_owned(),
            );
        }
    }
    assert_eq!(root_schema_files, indexed_files, "public-schema-shadow-or-unindexed-root-seat");
    let mut embedded = String::from("const EMBEDDED_SEATS: &[(&str, &str)] = &[");
    embedded.push(char::from(10));
    let mut secret_rows = BTreeMap::<String, Vec<String>>::new();
    let mut seat_files = BTreeSet::new();
    for (id, row) in index_rows {
        let file = row
            .get("file")
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("public-schema-index-file-missing:{id}"));
        let expected = format!("schema/{id}.json");
        assert_eq!(file, expected.as_str(), "public-schema-index-path-mismatch:{id}");
        assert!(seat_files.insert(file), "public-schema-index-file-duplicate:{file}");
        println!("cargo:rerun-if-changed={file}");
        let raw = fs::read(file).unwrap_or_else(|error| panic!("public-schema-unreadable:{file}:{error}"));
        let bytes = String::from_utf8(raw)
            .unwrap_or_else(|error| panic!("public-schema-not-utf8:{file}:{error}"));
        let declaration: Json = serde_json::from_str(&bytes)
            .unwrap_or_else(|error| panic!("public-schema-invalid:{file}:{error}"));
        validate_public_schema(id, &declaration);
        let mut paths = BTreeSet::new();
        collect_secret_paths(
            &declaration,
            &declaration,
            &mut Vec::new(),
            declaration.get("forms").and_then(Json::as_object),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut paths,
            &format!("schema:{id}"),
        );
        if !paths.is_empty() {
            secret_rows.insert(id.clone(), paths.into_iter().map(|path| path.join(".")).collect());
        }
        embedded.push_str(&format!("({}, {}),", rust_string(id), rust_string(&bytes)));
        embedded.push(char::from(10));
    }
    embedded.push_str("];\nconst EMBEDDED_INTENTS: &[(&str, &str)] = &[");
    embedded.push(char::from(10));

    let intent_root = Path::new("schema/intents");
    let intent_files = collect_intent_files(intent_root);
    for path in intent_files {
        let id = intent_id_for_path(intent_root, &path);
        println!("cargo:rerun-if-changed={}", path.display());
        let raw = fs::read(&path)
            .unwrap_or_else(|error| panic!("public-intent-unreadable:{}:{error}", path.display()));
        let bytes = String::from_utf8(raw)
            .unwrap_or_else(|error| panic!("public-intent-not-utf8:{}:{error}", path.display()));
        let declaration: Json = serde_json::from_str(&bytes)
            .unwrap_or_else(|error| panic!("public-intent-invalid:{}:{error}", path.display()));
        assert_eq!(declaration.get("schema").and_then(Json::as_str), Some("caduceus.staff.v1"),
            "public-intent-parent:{}", path.display());
        assert_eq!(declaration.get("intent").and_then(Json::as_str), Some(id.as_str()),
            "public-intent-path-mismatch:{}", path.display());
        let forms = declaration.get("forms").and_then(Json::as_object);
        validate_schema_nodes(&declaration, &declaration, &BTreeSet::new(), &format!("intent:{id}"));
        if let Some(forms) = forms {
            let root_fields = schema_field_names(&declaration);
            for (name, form) in forms {
                let label = format!("intent:{id}.forms.{name}");
                assert!(form.is_object(), "{label}: form must be an object");
                if let Some(required) = form.get("required") {
                    let required = schema_string_array(required, &format!("{label}.required"));
                    let mut overlay = root_fields.clone();
                    overlay.extend(schema_field_names(form));
                    overlay.extend(["transition", "target", "flags", "routine"].into_iter()
                        .filter(|name| form.get(*name).is_some_and(Json::is_object)));
                    for field in required {
                        assert!(overlay.contains(field), "{label}: required field {field:?} has no declared field");
                    }
                }
                for room in ["transition", "target", "flags", "routine"] {
                    if let Some(node) = form.get(room) {
                        assert!(node.is_object(), "{label}.{room}: expected a declaration object");
                        validate_schema_nodes(&declaration, node, &BTreeSet::new(), &format!("{label}.{room}"));
                    }
                }
                for key in ["fields", "properties"] {
                    if let Some(fields) = form.get(key).and_then(Json::as_object) {
                        for (field, node) in fields {
                            validate_schema_nodes(&declaration, node, &BTreeSet::new(), &format!("{label}.{key}.{field}"));
                        }
                    }
                }
            }
        }
        if let Some(payload) = declaration.get("payload") {
            if let Some(required) = payload.get("required") {
                let required = schema_string_array(required, &format!("intent:{id}.payload.required"));
                let fields = payload.get("fields").and_then(Json::as_object);
                for field in required {
                    assert!(fields.is_some_and(|fields| fields.contains_key(field)),
                        "intent:{id}: payload required field {field:?} has no declared payload field");
                }
            }
        }
        let mut paths = BTreeSet::new();
        collect_secret_paths(
            &declaration,
            &declaration,
            &mut Vec::new(),
            forms,
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut paths,
            &format!("intent:{id}"),
        );
        if !paths.is_empty() {
            secret_rows.insert(id.clone(), paths.into_iter().map(|path| path.join(".")).collect());
        }
        embedded.push_str(&format!("({}, {}),", rust_string(&id), rust_string(&bytes)));
        embedded.push(char::from(10));
    }
    embedded.push_str("];\n");
    fs::write(out_dir.join("public_schema_seats.rs"), embedded)
        .expect("embedded public seats and intents writable");

    let mut secret_source = String::from("const SECRET_PATHS: &[(&str, &[&str])] = &[");
    secret_source.push(char::from(10));
    for (id, paths) in &secret_rows {
        let paths = paths
            .iter()
            .map(|path| rust_string(path))
            .collect::<Vec<_>>()
            .join(", ");
        secret_source.push_str(&format!("    ({}, &[{}]),", rust_string(&id), paths));
        secret_source.push(char::from(10));
    }
    secret_source.push_str("];\n");
    fs::write(out_dir.join("public_schema_secrets.rs"), secret_source)
        .expect("embedded public secret paths writable");
    secret_rows.into_iter().map(|(id, paths)| (id, paths.into_iter().collect())).collect()
}

fn emit_build_identity() {
    if let Ok(build_sha) = env::var("CADUCEUS_BUILD_SHA") {
        assert!(
            build_sha.len() == 40
                && build_sha
                    .bytes()
                    .all(|byte| matches!(byte, 48..=57 | 97..=102)),
            "CADUCEUS_BUILD_SHA must be 40 lowercase hexadecimal characters"
        );
        println!("cargo:rustc-env=CADUCEUS_BUILD_SHA={build_sha}");
        println!("cargo:rustc-env=CADUCEUS_LIVENESS_MARKER=caduceus.liveness.v1{build_sha}");
    } else {
        println!("cargo:rustc-env=CADUCEUS_LIVENESS_MARKER=caduceus.liveness.v1unknown");
    }
    match env::var("CADUCEUS_BUILD_ENV_SHA") {
        Ok(env_sha) => {
            assert!(
                env_sha.len() == 64
                    && env_sha
                        .bytes()
                        .all(|byte| matches!(byte, 48..=57 | 97..=102)),
                "CADUCEUS_BUILD_ENV_SHA must be 64 lowercase hexadecimal characters"
            );
            println!("cargo:rustc-env=CADUCEUS_BUILD_ENV_SHA={env_sha}");
        }
        Err(_) => println!(
            "cargo:rustc-env=CADUCEUS_BUILD_ENV_SHA={}",
            local_build_env_sha().unwrap_or_else(|| "unset".to_owned())
        ),
    }
    println!(
        "cargo:rustc-env=CADUCEUS_BUILD_RUSTC_VERSION={}",
        local_rustc_version().unwrap_or_else(|| "unset".to_owned())
    );
}

fn load_carapace_model() -> Json {
    // The feature model is the sole capability authority. Defconfigs answer the
    // model; the same resolution derives code, /doors, commands, and the inspectable tree.

    println!("cargo:rerun-if-changed=carapace/index.json");
    println!("cargo:rerun-if-changed=src/carapace/mod.rs");
    println!("cargo:rerun-if-changed=schema/carapace");
    let model_source = fs::read_to_string("carapace/index.json")
        .expect("carapace feature model must be readable");
    let model: serde_json::Value = serde_json::from_str(&model_source)
        .expect("carapace feature model must be valid JSON");
    assert_eq!(
        model.get("schema").and_then(serde_json::Value::as_str),
        Some("caduceus.carapace.model.v1"),
        "carapace feature model schema must be caduceus.carapace.model.v1"
    );
    model
}

#[derive(PartialEq, Eq)]
enum HttpRegistration {
    Handwritten,
    Universal,
    Disabled,
}

fn rust_leaf_path(namespace: &str) -> String {
    format!("src/routes/{namespace}/mod.rs")
}

fn http_door_opt_outs(leaf_entries: &[Json]) -> BTreeSet<&str> {
    leaf_entries
        .iter()
        .filter(|entry| entry.get("http_door").and_then(Json::as_bool) == Some(false))
        .filter_map(|entry| entry.get("namespace").and_then(Json::as_str))
        .collect()
}

fn http_registration(namespace: &str, disabled: &BTreeSet<&str>) -> HttpRegistration {
    if disabled.contains(namespace) {
        HttpRegistration::Disabled
    } else if Path::new(&rust_leaf_path(namespace)).is_file() {
        HttpRegistration::Handwritten
    } else {
        HttpRegistration::Universal
    }
}

fn validate_chords(leaf_entries: &[Json], http_registration: impl Fn(&str) -> HttpRegistration,
    secrets: &BTreeMap<String, BTreeSet<String>>) {
    let chord_seat_path = "schema/caduceus.chord.v1.json";
    println!("cargo:rerun-if-changed={chord_seat_path}");
    let chord_seat: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(chord_seat_path).expect("caduceus.chord.v1 seat unreadable")
    ).expect("caduceus.chord.v1 seat invalid");
    let stage_seat = &chord_seat["$defs"]["stage"];
    let stage_required = stage_seat["required"].as_array().expect("caduceus.chord.v1 stage required missing");
    let stage_kinds = stage_seat["oneOf"].as_array().expect("caduceus.chord.v1 kinds missing")
        .iter().map(|kind| kind["required"][0].as_str().expect("caduceus.chord.v1 kind invalid"))
        .collect::<Vec<_>>();
    let checks = &stage_seat["checks"];
    let stage_id_field = checks["id"].as_str().expect("caduceus.chord.v1 id check missing");
    let arguments_field = checks["arguments"].as_str().expect("caduceus.chord.v1 arguments check missing");
    let depends_field = checks["depends_on"].as_str().expect("caduceus.chord.v1 dependency check missing");
    let markers = checks["markers"].as_array().expect("caduceus.chord.v1 markers missing");
    // Chord references and dependencies may name earlier stages only.
    fn check_chord_refs(value: &Json, seen: &BTreeSet<String>, namespace: &str,
        intents: &BTreeMap<String, &str>, secrets: &BTreeMap<String, BTreeSet<String>>) {
        match value {
            serde_json::Value::Object(object) => {
                if object.len() == 1 {
                    if let Some(reference) = object.get("$ref").and_then(serde_json::Value::as_str) {
                        assert!(!secret_fields::chord_reference_names_secret(reference, namespace,
                            |id| intents.get(id).copied(),
                            |intent, room, path| secrets.get(intent).is_some_and(|paths| paths.iter()
                                .any(|field| secret_fields::reference_matches(field, room, path)))),
                            "{namespace}: chord-ref-secret");
                        if let Some(rest) = reference.strip_prefix("stages.") {
                            let stage = rest.split_once(".receipt.").map(|(id, _)| id)
                                .unwrap_or_else(|| panic!("{namespace}: invalid stage reference {reference}"));
                            assert!(seen.contains(stage), "{namespace}: reference names non-earlier stage {stage}");
                        }
                        return;
                    }
                }
                for child in object.values() { check_chord_refs(child, seen, namespace, intents, secrets); }
            }
            serde_json::Value::Array(array) => for child in array { check_chord_refs(child, seen, namespace, intents, secrets); },
            _ => {}
        }
    }
    let routes_by_namespace: BTreeMap<_, _> = leaf_entries.iter()
        .filter_map(|entry| Some((entry.get("namespace")?.as_str()?, entry)))
        .collect();
    let stage_budget = |steps: Option<&Vec<Json>>| {
        steps.into_iter().flatten().fold(0u64, |sum, step| {
            sum.saturating_add(step.get("deadline_seconds").and_then(Json::as_u64).unwrap_or(30).clamp(1, 600))
        })
    };
    for entry in leaf_entries {
        let namespace = entry["namespace"].as_str().unwrap_or("unknown");
        let mut intents = BTreeMap::new();
        let ring_observer = entry["ouroboros"]["observe"].as_str();
        let mut next = usize::from(ring_observer.is_some());
        for list in ["serve", "rescue", "finally"] {
            if list == "finally" && ring_observer.is_some() { next += 1; }
            for step in entry[list].as_array().into_iter().flatten() {
                if let Some(intent) = step.get("snake").or_else(|| step.get("rust")).and_then(Json::as_str) {
                    let id = step[stage_id_field].as_str().map(str::to_owned).unwrap_or_else(|| format!("step-{next}"));
                    intents.insert(id, intent);
                }
                next += 1;
            }
        }
        if let Some(intent) = ring_observer {
            for id in ["observe", "reobserve"] { intents.insert(id.into(), intent); }
        }
        let serve = entry.get("serve").and_then(serde_json::Value::as_array);
        if let Some(value) = entry.get("rescue") {
            assert!(value.is_array(), "{namespace}: caduceus.chord.v1 rescue must be an array");
        }
        let rescue = entry.get("rescue").and_then(serde_json::Value::as_array);
        let finally = entry.get("finally").and_then(serde_json::Value::as_array);
        let ring = entry.get("ouroboros");
        let route_deadline = entry.get("deadline_seconds").and_then(Json::as_u64).unwrap_or(30);
        let mut ring_budget = 0u64;
        if let Some(ring) = ring {
            assert!(chord_seat["fields"].get("ouroboros").is_some(), "{namespace}: ouroboros absent from chord seat");
            assert!(ring.is_object(), "{namespace}: ouroboros must be an object");
            let path = ring.get("observe").and_then(serde_json::Value::as_str).unwrap_or("");
            assert!(!path.is_empty() && path.split('/').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')),
                "{namespace}: invalid ouroboros observe path");
            let read_only = match routes_by_namespace.get(path).and_then(|route| route.get("mutation_allowed")) {
                Some(value) => value.as_bool() == Some(false),
                None => {
                    let seat_path = format!("schema/intents/{path}.json");
                    println!("cargo:rerun-if-changed={seat_path}");
                    fs::read_to_string(seat_path).ok()
                        .and_then(|bytes| serde_json::from_str::<Json>(&bytes).ok())
                        .is_some_and(|seat| seat["schema"].as_str() == Some("caduceus.staff.v1")
                            && seat["intent"].as_str() == Some(path)
                            && seat["mutation_allowed"].as_bool() == Some(false))
                }
            };
            assert!(read_only, "{namespace}: ouroboros-observe-not-read-only: {path}");
            assert!(ring.get("arguments").is_none_or(Json::is_object), "{namespace}: ouroboros-arguments-invalid");
            for name in ["deadline_seconds", "reobserve_deadline_seconds"] {
                assert!(ring.get(name).and_then(serde_json::Value::as_u64).is_some_and(|n| n > 0 && n <= 600 && n <= route_deadline), "{namespace}: invalid ouroboros {name}");
            }
            ring_budget = ring["deadline_seconds"].as_u64().unwrap()
                .saturating_add(ring["reobserve_deadline_seconds"].as_u64().unwrap());
        }
        if ring.is_some() || rescue.is_some_and(|steps| !steps.is_empty()) {
            assert!(ring_budget.saturating_add(stage_budget(finally)).saturating_add(stage_budget(rescue)) <= route_deadline,
                "{namespace}: ouroboros, rescue and finalizer deadlines exceed route budget");
        }
        let is_generic = http_registration(namespace) == HttpRegistration::Universal;
        let is_chord = serve.is_some_and(|steps| steps.len() != 1)
            || ring.is_some()
            || serve.into_iter().flatten().any(|step| step.get("settles_on").is_some())
            || rescue.is_some_and(|steps| !steps.is_empty())
            || finally.is_some_and(|steps| !steps.is_empty())
            || serve.into_iter().chain(finally).flatten().any(|step| {
                markers.iter().any(|field| field.as_str().is_some_and(|field| step.get(field).is_some()))
            });
        let mut seen = BTreeSet::new();
        if let Some(ring) = ring {
            check_chord_refs(&ring["arguments"], &seen, namespace, &intents, secrets);
            seen.insert("observe".to_owned());
        }
        let mut serve_ids = BTreeSet::new();
        let mut ordinal = 0usize;
        let mut settles_count = 0usize;
        for list in ["serve", "rescue", "finally"] {
            // The synthetic tail has already run when finalizers resolve refs.
            if list == "finally" && ring.is_some() { seen.insert("reobserve".to_owned()); }
            if let Some(steps) = entry.get(list).and_then(serde_json::Value::as_array) {
                for step in steps {
                    assert!(list != "serve" || is_chord || step.get("native").is_none(),
                        "{namespace}: native stage requires an arpeggio");
                    if let Some(path) = step.get("settles_on") {
                        settles_count += 1;
                        assert!(list == "serve" && settles_count == 1, "{namespace}: settles_on must occur at most once on serve");
                        let path = path.as_str().unwrap_or("");
                        assert!(!path.is_empty() && path.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')), "{namespace}: invalid settles_on path");
                    }
                    if is_generic && is_chord {
                        for field in stage_required {
                            let name = field.as_str().expect("caduceus.chord.v1 required field invalid");
                            assert!(step.get(name).and_then(serde_json::Value::as_str).is_some_and(|s| !s.is_empty()),
                                "{namespace}: caduceus.chord.v1 missing {name}");
                        }
                        assert!(stage_kinds.iter().filter(|kind| step.get(**kind).is_some()).count() == 1,
                            "{namespace}: caduceus.chord.v1 stage must have exactly one kind");
                        assert!(stage_kinds.iter().filter_map(|kind| step.get(*kind)).all(|value| value.as_str().is_some_and(|name| !name.is_empty())),
                            "{namespace}: caduceus.chord.v1 stage kind must be a nonempty string");
                        if let Some(value) = step.get(depends_field).filter(|value| !value.is_null()) {
                            assert!(value.is_array(), "{namespace}: caduceus.chord.v1 {depends_field} must be an array");
                        }
                    }
                    if list == "rescue" {
                        let triggers = step.get("on_refusal_of").and_then(serde_json::Value::as_array)
                            .unwrap_or_else(|| panic!("{namespace}: rescue on_refusal_of must be a non-empty array"));
                        assert!(!triggers.is_empty(), "{namespace}: rescue on_refusal_of must be non-empty");
                        for trigger in triggers {
                            let id = trigger.as_str().expect("rescue on_refusal_of must name a serve stage");
                            assert!(serve_ids.contains(id), "{namespace}: rescue on_refusal_of names unknown serve stage {id}");
                        }
                    }
                    let mut rescue_eligible = serve_ids.clone();
                    if ring.is_some() { rescue_eligible.insert("observe".to_owned()); }
                    let eligible = if list == "rescue" { &rescue_eligible } else { &seen };
                    if let Some(args) = step.get(arguments_field) { check_chord_refs(args, eligible, namespace, &intents, secrets); }
                    if let Some(dependencies) = step.get(depends_field).and_then(serde_json::Value::as_array) {
                        for dependency in dependencies {
                            let id = dependency.as_str().expect("chord dependency must be a stage id");
                            assert!(eligible.contains(id), "{namespace}: dependency names non-earlier stage {id}");
                        }
                    }
                    let fallback = format!("step-{ordinal}");
                    let id = step.get(stage_id_field).and_then(serde_json::Value::as_str).unwrap_or(&fallback);
                    assert!(ring.is_none() || (id != "observe" && id != "reobserve"), "{namespace}: reserved ouroboros stage id {id}");
                    assert!(seen.insert(id.to_owned()), "{namespace}: duplicate stage {id}");
                    if list == "serve" { serve_ids.insert(id.to_owned()); }
                    ordinal += 1;
                }
            }
        }
        if is_generic {
            assert!(!namespace.is_empty() && namespace.len() <= 128 && namespace.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-/".contains(&c)),
                "{namespace}: generic deed namespace exceeds bounded line budget");
        }
        if is_generic && ordinal > 1 {
            assert!(seen.len() <= 32 && seen.iter().all(|id| !id.is_empty() && id.len() <= 48 && id.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))),
                "{namespace}: chord deed stage identifiers invalid");
            // The door limits the serialized stage summary at emission time;
            // the complete identifiers remain in the returned chord receipt.
        }
    }
}

fn validate_intent_seats(leaf_entries: &[Json], http_registration: impl Fn(&str) -> HttpRegistration) {
    for entry in leaf_entries {
        let namespace = entry
            .get("namespace")
            .and_then(Json::as_str)
            .expect("every route leaf declares namespace");
        assert!(
            entry.get("exousia").is_none(),
            "route-exousia-forbidden:{namespace}: use administrative on the route leaf"
        );
        let reg = http_registration(namespace);
        let seat = match entry.get("intent_seat") {
            Some(value) => value
                .as_str()
                .filter(|s| !s.is_empty() && !s.starts_with('/') && !s.split('/').any(|part| part.is_empty() || part == ".." || part == "."))
                .unwrap_or_else(|| panic!("invalid-intent-seat:{namespace}: intent_seat must be a safe non-empty relative path")),
            None => namespace,
        };
        let seat_path = PathBuf::from(format!("schema/intents/{seat}.json"));
        if reg == HttpRegistration::Universal {
            assert!(
                seat_path.is_file(),
                "universal-door-intent-seat-missing:{namespace}: resolved intent seat {} does not exist",
                seat_path.display()
            );
        }
        if !seat_path.is_file() {
            continue;
        }
        let route_admin = entry.get("administrative").and_then(Json::as_bool);
        let route_mutation = if matches!(reg, HttpRegistration::Universal | HttpRegistration::Handwritten) {
            entry.get("mutation_allowed").and_then(Json::as_bool)
        } else {
            None
        };
        if route_admin.is_none() && route_mutation.is_none() {
            continue;
        }
        let seat_text = fs::read_to_string(&seat_path)
            .unwrap_or_else(|error| panic!("intent-seat-unreadable:{}:{error}", seat_path.display()));
        let seat_json: Json = serde_json::from_str(&seat_text)
            .unwrap_or_else(|error| panic!("intent-seat-invalid:{}:{error}", seat_path.display()));
        if let Some(route_admin) = route_admin {
            assert!(
                seat_json.get("exousia").and_then(Json::as_bool) == Some(route_admin),
                "intent-seat-exousia-mismatch:{namespace}: route declares administrative={route_admin}, {} declares exousia={}",
                seat_path.display(), seat_json["exousia"]
            );
        }
        if let Some(route_mutation) = route_mutation {
            assert!(
                seat_json.get("mutation_allowed").and_then(Json::as_bool) == Some(route_mutation),
                "intent-seat-mutation-allowed-mismatch:{namespace}: route declares mutation_allowed={route_mutation}, {} declares mutation_allowed={:?}",
                seat_path.display(), seat_json["mutation_allowed"]
            );
        }
    }
}

fn validate_leaf_declarations(leaf_entries: &[Json], feature_ids: &BTreeSet<String>) {
    let validate_selection = |entry: &serde_json::Value, label: &str| -> Result<(), String> {
        if entry.get("profiles").is_some() {
            return Err(format!("carapace-leaf-profiles-forbidden:{label}"));
        }
        for field in ["needs", "needs_any"] {
            if field == "needs" && entry.get(field).is_none() {
                return Err(format!("{label}:carapace-needs-missing"));
            }
            let Some(value) = entry.get(field) else {
                continue;
            };
            let values = value
                .as_array()
                .ok_or_else(|| format!("{label}:carapace-{field}-invalid"))?;
            for value in values {
                let id = value
                    .as_str()
                    .ok_or_else(|| format!("{label}:carapace-{field}-invalid"))?;
                if !feature_ids.contains(id) {
                    return Err(format!("{label}:carapace-feature-unknown:{id}"));
                }
            }
        }
        Ok(())
    };
    let mut namespace_set = BTreeSet::new();
    for entry in leaf_entries {
        let namespace = entry
            .get("namespace")
            .and_then(serde_json::Value::as_str)
            .expect("every route leaf declares namespace");
        assert!(
            namespace_set.insert(namespace.to_owned()),
            "duplicate route namespace: {namespace}"
        );
        validate_selection(entry, namespace)
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(
            entry.get("commands").and_then(serde_json::Value::as_array).is_some(),
            "{namespace}:carapace-commands-missing"
        );
        if let Some(operations) = entry.get("operations").and_then(serde_json::Value::as_array) {
            for (index, operation) in operations.iter().enumerate() {
                let label = format!("{namespace}:operation:{index}");
                validate_selection(operation, &label)
                    .unwrap_or_else(|error| panic!("{error}"));
                assert!(
                    operation.get("commands").and_then(serde_json::Value::as_array).is_some(),
                    "{label}:carapace-commands-missing"
                );
            }
        }
    }
    assert!(
        !namespace_set.is_empty(),
        "carapace canopy contains no route namespaces"
    );
}

fn profile_preamble(requested: &str, profile_source: &str, active_gui_face: Option<&str>) -> String {
    let mut generated = String::from("pub const ACTIVE_PROFILE: &str = ");
    generated.push_str(&rust_string(requested));
    generated.push_str(";\n");
    match fire_seal(requested) {
        Some((metadata, members)) => {
            generated.push_str(&format!("pub const WUKONG_FIRE_SEAL_JSON: Option<&str> = Some({});\n", rust_string(&metadata)));
            generated.push_str(&format!("pub const WUKONG_FIRE_SEAL_SYZYGY_MEMBERS: &[&str] = &[{}];\n", members.iter().map(|member| rust_string(member)).collect::<Vec<_>>().join(",")));
        }
        None => generated.push_str("pub const WUKONG_FIRE_SEAL_JSON: Option<&str> = None;\npub const WUKONG_FIRE_SEAL_SYZYGY_MEMBERS: &[&str] = &[];\n"),
    }
    generated.push_str(&format!("pub const CARAPACE_JSON: &str = {};\n", rust_string(profile_source)));
    generated.push_str(&format!(
        "pub const ACTIVE_GUI_FACE: Option<&str> = {};\n",
        active_gui_face.map_or_else(|| "None".to_owned(), |face| {
            format!("Some({})", rust_string(face))
        })
    ));
    // Accept every declared species face, plus the existing lab-package face.
    let mut gui_faces = BTreeSet::from(["Hyprland".to_owned()]);
    for entry in fs::read_dir("schema/carapace").expect("carapace directory readable") {
        let path = entry
            .expect("profile directory entry readable")
            .path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(&path).expect("profile index readable");
        let value: serde_json::Value =
            serde_json::from_str(&text).expect("carapace valid JSON");
        if let Some(face) = value.get("gui_face").and_then(serde_json::Value::as_str) {
            gui_faces.insert(face.to_owned());
        }
    }
    generated.push_str(&format!(
        "pub static RUYI_GUI_FACES: &[&str] = &[{}];\n",
        gui_faces
            .iter()
            .map(|face| rust_string(face))
            .collect::<Vec<_>>()
            .join(",")
    ));
    generated
}

fn resolve_profiles(
    model: &Json,
    features: &serde_json::Map<String, Json>,
    leaf_entries: &[Json],
    generated: &mut String,
) -> BTreeMap<String, ResolvedProfile> {
    let mut resolved_profiles = BTreeMap::new();
    for profile in PROFILES {
        let path = format!("schema/carapace/{profile}.json");
        println!("cargo:rerun-if-changed={path}");
        let (answers, gui_face) = defconfig_for_profile(profile);
        let resolution = carapace::resolve(model, &answers)
            .unwrap_or_else(|error| panic!("{profile}:carapace-resolution-failed:{error}"));
        let mut routes = BTreeSet::new();
        let mut commands = BTreeSet::new();
        let mut face_controls = Vec::new();
        let gtk4 = resolution.lit.contains("gtk4");
        for id in &resolution.lit {
            let feature = features
                .get(id)
                .unwrap_or_else(|| panic!("carapace-feature-unknown:{id}"));
            if let Some(values) = feature.get("commands") {
                let values = values
                    .as_array()
                    .unwrap_or_else(|| panic!("{id}:carapace-feature-commands-invalid"));
                for command in values {
                    let command = command
                        .as_str()
                        .unwrap_or_else(|| panic!("{id}:carapace-feature-command-invalid"));
                    commands.insert(command.to_owned());
                }
            }
        }
        for entry in leaf_entries {
            if carapace::route_is_lit(entry, &resolution)
                .unwrap_or_else(|error| panic!("{profile}:carapace-route-resolution-failed:{error}"))
            {
                let namespace = entry["namespace"]
                    .as_str()
                    .expect("validated route namespace");
                routes.insert(namespace.to_owned());
                commands.extend(
                    carapace::commands_for_leaf(entry, &resolution)
                        .unwrap_or_else(|error| panic!("{namespace}:carapace-command-resolution-failed:{error}")),
                );
                face_controls.extend(leaf_face_controls(entry, namespace).filter(|control| {
                    gui_face
                        .as_deref()
                        .is_some_and(|face| face.eq_ignore_ascii_case(control.face))
                        || (gtk4 && control.face == "GTK")
                }));
            }
        }
        face_controls.sort_unstable_by_key(|row| (row.face, row.id, row.method, row.path));
        for pair in face_controls.windows(2) {
            let (previous, current) = (&pair[0], &pair[1]);
            assert!(
                (previous.face, previous.id) != (current.face, current.id),
                "carapace-face-control-invalid:{}:duplicate ({}, {}) in profile {profile}; also in {}",
                current.leaf, current.face, current.id, previous.leaf,
            );
        }
        for mandatory in ["beam", "ruyi", "schema"] {
            assert!(
                routes.contains(mandatory),
                "{profile}:mandatory carapace door missing: {mandatory}"
            );
        }
        let routes = routes.into_iter().collect::<Vec<_>>();
        let commands = commands.into_iter().collect::<Vec<_>>();
        let sclerites = resolution.lit.iter().cloned().collect::<Vec<_>>();
        let mut profile_model = model.clone();
        profile_model["profile"] = serde_json::Value::String(profile.to_owned());
        let tree = carapace::render_tree(&profile_model, &resolution, leaf_entries)
            .unwrap_or_else(|error| panic!("{profile}:carapace-tree-render-failed:{error}"));
        let ident = profile.replace('-', "_").to_uppercase();
        let rust_values = |values: &[String]| {
            values
                .iter()
                .map(|value| rust_string(value))
                .collect::<Vec<_>>()
                .join(",")
        };
        generated.push_str(&format!(
            "pub static {ident}_ROUTES: &[&str] = &[{}];\n",
            rust_values(&routes)
        ));
        generated.push_str(&format!(
            "pub static {ident}_COMMANDS: &[&str] = &[{}];\n",
            rust_values(&commands)
        ));
        generated.push_str(&format!(
            "pub static {ident}_SCLERITES: &[&str] = &[{}];\n",
            rust_values(&sclerites)
        ));
        generated.push_str(&format!(
            "pub static {ident}_TREE: &str = {};\n",
            rust_string(&tree)
        ));
        resolved_profiles.insert(
            profile.to_owned(),
            ResolvedProfile {
                routes,
                commands,
                sclerites,
                face_controls: face_controls.into_iter().map(FaceControl::into_resolved).collect(),
            },
        );
    }
    resolved_profiles
}

fn check_or_write_resolved(resolved_profiles: &BTreeMap<String, ResolvedProfile>) {
    // Publish the same sorted rosters used by the generated Rust statics, plus face controls.
    let resolved_dir = Path::new("schema/carapace/resolved");
    println!("cargo:rerun-if-changed={}", resolved_dir.display());
    println!("cargo:rerun-if-env-changed=CADUCEUS_WRITE_RESOLVED");
    let write_resolved = env::var("CADUCEUS_WRITE_RESOLVED").ok().as_deref() == Some("1");
    if write_resolved {
        fs::create_dir_all(resolved_dir).expect("resolved carapace directory writable");
    }
    for profile in PROFILES {
        let resolved = &resolved_profiles[profile];
        let path = resolved_dir.join(format!("{profile}.json"));
        let fields = [
            ("schema", serde_json::json!("caduceus.carapace.resolved.v1")),
            ("profile", serde_json::json!(profile)),
            ("routes", serde_json::json!(resolved.routes)),
            ("commands", serde_json::json!(resolved.commands)),
            ("sclerites", serde_json::json!(resolved.sclerites)),
            ("face_controls", serde_json::json!(resolved.face_controls)),
        ];
        let fields = fields.map(|(key, value)| {
            let value = serde_json::to_string_pretty(&value).expect("resolved field serializable");
            format!("  \"{key}\": {}", value.replace('\n', "\n  "))
        });
        let expected = format!("{{\n{}\n}}\n", fields.join(",\n"));
        if write_resolved {
            fs::write(&path, &expected)
                .unwrap_or_else(|error| panic!("carapace-resolved-write:{profile}:{error}"));
        } else if fs::read(&path).ok().as_deref() != Some(expected.as_bytes()) {
            panic!(
                "carapace-resolved-stale:{profile}\n\
                 Rebuild with CADUCEUS_WRITE_RESOLVED=1 to regenerate the resolved files."
            );
        }
    }
}

fn emit_profile_rosters(generated: &mut String, feature_ids: &BTreeSet<String>, active: &ResolvedProfile) {
    generated.push_str("pub static SCLERITES: &[&str] = &[\n");
    for id in feature_ids {
        generated.push_str(&format!("{},\n", rust_string(id)));
        println!("cargo:rustc-check-cfg=cfg({})", feature_cfg_ident(id));
    }
    generated.push_str("];\n");
    generated.push_str("pub fn routes_for(profile: &str) -> Option<&'static [&'static str]> { match profile {\n");
    for profile in PROFILES {
        let ident = profile.replace('-', "_").to_uppercase();
        generated.push_str(&format!(
            "    {} => Some({ident}_ROUTES),\n",
            rust_string(profile)
        ));
    }
    generated.push_str("    _ => None,\n} }\n");
    generated.push_str("pub fn commands_for(profile: &str) -> Option<&'static [&'static str]> { match profile {\n");
    for profile in PROFILES {
        let ident = profile.replace('-', "_").to_uppercase();
        generated.push_str(&format!(
            "    {} => Some({ident}_COMMANDS),\n",
            rust_string(profile)
        ));
    }
    generated.push_str("    _ => None,\n} }\n");
    generated.push_str("pub fn sclerites_for(profile: &str) -> Option<&'static [&'static str]> { match profile {\n");
    for profile in PROFILES {
        let ident = profile.replace('-', "_").to_uppercase();
        generated.push_str(&format!(
            "    {} => Some({ident}_SCLERITES),\n",
            rust_string(profile)
        ));
    }
    generated.push_str("    _ => None,\n} }\n");
    generated.push_str("pub fn tree_for(profile: &str) -> Option<&'static str> { match profile {\n");
    for profile in PROFILES {
        let ident = profile.replace('-', "_").to_uppercase();
        generated.push_str(&format!(
            "    {} => Some({ident}_TREE),\n",
            rust_string(profile)
        ));
    }
    generated.push_str("    _ => None,\n} }\n");
    generated.push_str("pub fn compiled_route_leaves(profile: &str) -> Option<&'static [&'static str]> { routes_for(profile) }\n");
    generated.push_str(&format!("pub const PROFILES: &[&str] = &{PROFILES:?};\n"));
    generated.push_str("pub static COMMANDS: &[&str] = &[");
    generated.push_str(
        &active
            .commands
            .iter()
            .map(|command| rust_string(command))
            .collect::<Vec<_>>()
            .join(","),
    );
    generated.push_str("];\n");
    generated.push_str("pub static ACTIVE_SCLERITES: &[&str] = &[");
    generated.push_str(
        &active
            .sclerites
            .iter()
            .map(|feature| rust_string(feature))
            .collect::<Vec<_>>()
            .join(","),
    );
    generated.push_str("];\n");
    generated.push_str("pub fn feature_lit(feature: &str) -> bool { ACTIVE_SCLERITES.contains(&feature) }\n");

    for feature in feature_ids {
        let cfg = feature_cfg_ident(feature);
        if active.sclerites.contains(feature) {
            println!("cargo:rustc-cfg={cfg}");
        }
    }
}

// These field commands keep their local dispatch. Both the compiled seated
// roster and the CLI read this same list.
const FIELD_CLI_PREFIXES: &[&str] = &[
    "serve", "help", "carapace", "health", "hyalos", "schedule", "time",
    "pid2-owner-sense", "pid2-hermes-sense", "pid2-observe-drm", "identity show", "profile show",
    "staff status", "staff actuators", "logs read", "config path", "config show", "config get",
    "disk census", "cert status", "cert ensure-root", "cert refresh-root", "cert issue-leaf",
    "cert trust-fetch", "cert trust-install", "update now", "update status",
];

fn http_only_cli(namespace: &str) -> bool {
    matches!(namespace.split('/').next(), Some("access" | "beam" | "ruyi" | "docs" | "thyrsus"))
        || namespace.starts_with("woodpecker/agent")
}

fn has_secret_stdin(value: &Json) -> bool {
    match value {
        Json::Object(object) => {
            object.get("stdin").is_some_and(|stdin| stdin == "secret")
                || object.values().any(has_secret_stdin)
        }
        Json::Array(items) => items.iter().any(has_secret_stdin),
        _ => false,
    }
}

fn emit_selected_leaves(
    out_dir: &Path,
    leaf_entries: &[Json],
    active: &ResolvedProfile,
    http_registration: impl Fn(&str) -> HttpRegistration,
) {
    let selected = &active.routes;
    let resolution = carapace::Resolution {
        lit: active.sclerites.iter().cloned().collect(),
    };
    // Refuse declaration-level route overlaps rather than let the gate and
    // Axum choose different policies for a dynamic generic path.
    fn route_overlap(a: &str, b: &str) -> bool {
        let aa: Vec<_> = a.split('/').collect();
        let bb: Vec<_> = b.split('/').collect();
        aa.len() == bb.len() && aa.iter().zip(bb.iter()).all(|(x,y)| {
            let dynamic = |s: &str| s.starts_with(':') || (s.starts_with('{') && s.ends_with('}'));
            x == y || dynamic(x) || dynamic(y)
        })
    }
    let mut discovery = BTreeSet::new();
    let mut selected_paths = Vec::new();
    let mut selected_intents = BTreeSet::new();
    let mut door_descriptors = Vec::new();
    let mut callable_cli_doors = Vec::new();
    let mut secret_stdin_doors = Vec::new();
    for name in selected {
        let registration = http_registration(name);
        let entry = leaf_entries.iter()
            .find(|entry| entry["namespace"].as_str() == Some(name.as_str()))
            .expect("resolved leaf has a declaration");
        let seat = entry["intent_seat"].as_str().unwrap_or(name);
        let id = format!("intents/{seat}");
        let seat_path = PathBuf::from(format!("schema/{id}.json"));
        let intent = seat_path.is_file().then(|| {
            let bytes = fs::read_to_string(&seat_path)
                .unwrap_or_else(|error| panic!("intent-seat-unreadable:{}:{error}", seat_path.display()));
            serde_json::from_str::<Json>(&bytes)
                .unwrap_or_else(|error| panic!("intent-seat-invalid:{}:{error}", seat_path.display()))
        }).filter(|intent| intent["schema"] == "caduceus.staff.v1" && intent["intent"] == seat);
        if intent.is_some() {
            selected_intents.insert(id.clone());
        }
        let secret_stdin = has_secret_stdin(entry);
        if secret_stdin {
            secret_stdin_doors.push(rust_string(name));
        }
        if registration == HttpRegistration::Disabled {
            continue;
        }
        let canonical = format!("/api/v1/{name}");
        let path = entry["http_path"].as_str().filter(|path| !path.is_empty()).unwrap_or(&canonical);
        let method = entry["http_method"].as_str().filter(|method| !method.is_empty());
        let cli_tokens: Vec<_> = name.split('/').collect();
        let cli_words = cli_tokens.join(" ");
        let callable = method.is_some()
            && intent.as_ref().and_then(|seat| seat["exousia"].as_bool()).is_some()
            && entry["http_path"].as_str().unwrap_or(&canonical) == canonical
            && entry["commands"][0].as_str().is_some_and(|command| !command.trim().is_empty())
            && !secret_stdin && !http_only_cli(name)
            && name != "storage/nas/role/swap"
            && !FIELD_CLI_PREFIXES.iter().any(|prefix| {
                cli_words == *prefix || cli_words.strip_prefix(prefix).is_some_and(|rest| rest.starts_with(' '))
            });
        if callable {
            callable_cli_doors.push(format!("({}, {})", rust_string(name), rust_string(&cli_words)));
        }
        let universal = registration == HttpRegistration::Universal;
        let mut rows = BTreeMap::<&str, Vec<&Json>>::new();
        if let Some(operations) = entry["operations"].as_array().filter(|rows| !rows.is_empty()) {
            for operation in operations {
                // A leaf can be selected for CLI use even where its operation is not mounted.
                if !carapace::route_is_lit(operation, &resolution)
                    .unwrap_or_else(|error| panic!("{name}:carapace-operation-resolution-failed:{error}"))
                {
                    continue;
                }
                if let Some(path) = ["http_path", "path"].iter()
                    .filter_map(|key| operation[*key].as_str())
                    .find(|path| !path.is_empty())
                {
                    discovery.insert(path.to_owned());
                    rows.entry(path).or_default().push(operation);
                }
            }
        } else {
            discovery.insert(path.to_owned());
            rows.insert(path, vec![entry]);
        }
        for (wire_path, operations) in rows {
            let methods: BTreeSet<_> = operations.iter().filter_map(|op| {
                op["http_method"].as_str().filter(|method| !method.is_empty())
                    .or_else(|| universal.then_some("POST"))
                    .map(str::to_ascii_uppercase)
            }).collect();
            let administrative = operations.iter().any(|op| {
                op["administrative"].as_bool().or_else(|| entry["administrative"].as_bool()) == Some(true)
            });
            let body_for = |op: &Json| op["body"].as_str().map(str::to_owned)
                .or_else(|| entry["body"].as_str().map(str::to_owned))
                .or_else(|| universal.then(|| "optional".to_owned()));
            let body = body_for(operations[0]);
            let body = body.filter(|body| operations.iter().all(|op| body_for(op).as_ref() == Some(body)));
            door_descriptors.push(serde_json::json!({
                "path": wire_path,
                "namespace": name,
                "methods": methods,
                "registration": if universal { "universal" } else { "handwritten" },
                "administrative": administrative,
                "exousia": intent.as_ref().and_then(|seat| seat["exousia"].as_bool()),
                "body": body,
                "intent_seat": intent.as_ref().map(|_| &id),
                "cli": (callable && wire_path == canonical).then_some(&cli_tokens),
            }));
        }
        selected_paths.push((name, path.to_owned(), universal));
    }
    for (i, (left, lp, lg)) in selected_paths.iter().enumerate() {
        for (right, rp, rg) in selected_paths.iter().skip(i + 1) {
            assert!(!(*lg || *rg) || !route_overlap(lp, rp),
                "generic route path overlap: {left} ({lp}) and {right} ({rp})");
        }
    }
    // The generated module set is the active resolved carapace closure.
    for entry in walk_json_leaves(Path::new("routes")) {
        if let Some(namespace) = entry.get("namespace").and_then(serde_json::Value::as_str) {
            let cfg = module_ident(namespace);
            println!("cargo:rustc-check-cfg=cfg({cfg})");
        }
    }
    for namespace in selected {
        println!("cargo:rustc-cfg={}", module_ident(namespace));
    }
    let mut modules = String::from("// generated by build.rs; profile-selected leaf inclusion\n");
    // These CLI clients are built on every profile. Emit their destination
    // only from the selected HTTP roster, not from CLI-only leaf names.
    for (constant, namespace) in [
        ("LOG_LEVEL_READ_PATH", "appliance/hyalos-appliance-log/read-the-appliance-log-level"),
        ("LOG_LEVEL_SET_PATH", "appliance/hyalos-appliance-log/set-the-appliance-log-level"),
        ("LOG_CLEAR_PATH", "appliance/hyalos-appliance-log/clear-the-appliance-log-all-or-by-kind-and-verb"),
    ] {
        let (_, path, _) = selected_paths.iter().find(|(name, _, universal)| {
            *universal && name.as_str() == namespace
        }).unwrap_or_else(|| panic!("cli-http-door-unserved: {constant}: {namespace}"));
        let entry = leaf_entries.iter().find(|entry| entry["namespace"] == namespace)
            .expect("selected CLI HTTP door has a declaration");
        assert!(entry["http_method"] == "POST" && discovery.contains(path),
            "cli-http-door-not-post: {constant}: {namespace}");
        modules.push_str(&format!("pub(crate) const {constant}: &str = {};\n", rust_string(path)));
    }
    for namespace in selected {
        let ident = module_ident(namespace);
        let path = rust_leaf_path(namespace);
        let registration = http_registration(namespace);
        if registration == HttpRegistration::Handwritten {
            modules.push_str(&format!(
                "pub(crate) const {}_CANONICAL: &str = \"/api/v1/{namespace}\";\n",
                ident.to_uppercase()
            ));
        }
        // CLI and shared helpers still need native modules on HTTP opt-out leaves.
        if !Path::new(&path).is_file() {
            continue;
        }
        modules.push_str(&format!("#[allow(non_snake_case)] pub(crate) mod {ident} {{ include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/{path}\")); }}\n"));
    }
    let mut metadata = String::from("// generated by build.rs; profile-selected leaf metadata\n");
    metadata.push_str(&format!(
        "pub(crate) const SELECTED_LEAF_MODULES: &[&str] = &[{}];\n",
        selected
            .iter()
            .map(|n| rust_string(n))
            .collect::<Vec<_>>()
            .join(",")
    ));
    for namespace in selected {
        assert!(
            namespace.split('/').all(|component| !component.is_empty()),
            "selected namespace must be representable by namespace.split('/'): {namespace}"
        );
    }
    metadata.push_str("pub(crate) fn selected_declaration(namespace: &str) -> Option<&'static str> { match namespace {\n");
    for namespace in selected {
        let path = format!("routes/{namespace}/index.json");
        metadata.push_str(&format!(
            "    {} => Some(include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/{path}\"))),\n",
            rust_string(namespace)
        ));
    }
    metadata.push_str("    _ => None,\n} }\n");
    metadata.push_str(
        "pub(crate) fn selected_transition(namespace: &str) -> Option<&'static str> { match namespace {\n",
    );
    for namespace in selected {
        let transition = leaf_entries
            .iter()
            .find(|entry| {
                entry.get("namespace").and_then(serde_json::Value::as_str)
                    == Some(namespace.as_str())
            })
            .and_then(|entry| entry.get("transition").and_then(serde_json::Value::as_str));
        if let Some(transition) = transition {
            metadata.push_str(&format!(
                "    {} => Some({}),\n",
                rust_string(namespace),
                rust_string(transition)
            ));
        }
    }
    metadata.push_str("    _ => None,\n} }\n");
    metadata.push_str("pub(crate) fn route_for_cli(args: &[String]) -> Option<&'static str> {\n");
    metadata.push_str("    let mut best = None; let mut best_len = 0usize; let mut ambiguous = false;\n    for namespace in SELECTED_LEAF_MODULES {\n        let components = namespace.split('/').collect::<Vec<_>>();\n        if components.len() > args.len() { continue; }\n        let transition = selected_transition(namespace);\n        let separator = if transition.is_some() { \".\" } else { \"/\" };\n        let candidate = args[..components.len()].join(separator);\n        let wanted = transition.unwrap_or(namespace);\n        if candidate == wanted {\n            if components.len() > best_len { best = Some(*namespace); best_len = components.len(); ambiguous = false; } else if components.len() == best_len { ambiguous = true; }\n        }\n    }\n    if ambiguous { None } else { best }\n}\n");
    metadata.push_str(&format!(
        "pub(crate) const SELECTED_DISCOVERY: &[&str] = &[{}];\n",
        discovery
            .iter()
            .map(|path| rust_string(path))
            .collect::<Vec<_>>()
            .join(",")
    ));
    for (constant, values) in [
        ("SELECTED_INTENT_SEATS", selected_intents.iter().map(|id| rust_string(id)).collect::<Vec<_>>()),
        ("SELECTED_SECRET_STDIN_DOORS", secret_stdin_doors),
        ("FIELD_CLI_PREFIXES", FIELD_CLI_PREFIXES.iter().map(|prefix| rust_string(prefix)).collect()),
    ] {
        metadata.push_str(&format!("pub(crate) const {constant}: &[&str] = &[{}];\n", values.join(",")));
    }
    metadata.push_str(&format!("pub(crate) const SELECTED_DOOR_DESCRIPTORS: &str = {};\n",
        rust_string(&Json::Array(door_descriptors).to_string())));
    let mut universal_door_leaves = Vec::new();
    let mut callable_native_cli_paths = BTreeSet::new();
    let mut active_cli_cfgs: BTreeSet<String> = selected.iter().map(|name| module_ident(name)).collect();
    active_cli_cfgs.extend(active.sclerites.iter().map(|feature| feature_cfg_ident(feature)));
    let native_dispatch_paths = selected_native_cli_prefixes(&active_cli_cfgs);
    for command in &active.commands {
        if native_dispatch_paths.iter().any(|prefix| {
            command == prefix || command.strip_prefix(prefix).is_some_and(|rest| rest.starts_with(' '))
        }) {
            callable_native_cli_paths.insert(command.clone());
        }
    }
    modules.push_str("pub(crate) fn register_selected(mut router: axum::Router) -> Result<axum::Router, crate::error::CaduceusError> {\n");
    for namespace in selected {
        match http_registration(namespace) {
            HttpRegistration::Handwritten => {
                let ident = module_ident(namespace);
                modules.push_str(&format!("    router = {ident}::register(router);\n"));
            }
            HttpRegistration::Universal => {
                universal_door_leaves.push(rust_string(namespace));
                modules.push_str(&format!("    router = crate::gate::door::register(router, crate::protocol::selected::selected_declaration({}).ok_or_else(|| crate::error::CaduceusError::internal(\"caduceus-selected-declaration-missing\"))?)?;\n", rust_string(namespace)));
            }
            HttpRegistration::Disabled => {}
        }
    }
    modules.push_str(
        "    Ok(router.fallback(crate::gate::door::route_not_found)\n        .method_not_allowed_fallback(crate::gate::door::method_not_allowed))\n}\n",
    );
    metadata.push_str(&format!("pub(crate) const SELECTED_UNIVERSAL_DOORS: &[&str] = &[{}];\n", universal_door_leaves.join(",")));
    metadata.push_str(&format!("pub(crate) const SELECTED_CALLABLE_CLI_DOORS: &[(&str, &str)] = &[{}];\n", callable_cli_doors.join(",")));
    metadata.push_str(&format!(
        "pub(crate) const SELECTED_NATIVE_CLI_PATHS: &[&str] = &[{}];\n",
        callable_native_cli_paths.iter().map(|path| rust_string(path)).collect::<Vec<_>>().join(",")
    ));
    fs::write(out_dir.join("selected_leaf_metadata.rs"), metadata)
        .expect("generated selected leaf metadata writable");
    fs::write(out_dir.join("selected_leaves.rs"), modules)
        .expect("generated selected leaves writable");
}

fn emit_rust_primitives(out_dir: &Path, leaf_entries: &[Json]) {
    // One registry supplies both build-time validation and runtime membership.
    let path = "carapace/rust-primitives.json";
    let registry: Vec<String> = serde_json::from_str(&read_build_table(path))
        .unwrap_or_else(|error| panic!("{path}: {error}"));
    let names: BTreeSet<&str> = registry.iter().map(String::as_str).collect();
    assert!(
        !names.is_empty() && !names.contains("") && names.len() == registry.len(),
        "{path}: primitive names must be nonempty and unique"
    );
    for entry in leaf_entries {
        for stage_group in ["serve", "rescue", "finally"] {
            if let Some(stages) = entry.get(stage_group).and_then(serde_json::Value::as_array) {
                for step in stages {
                    if let Some(name) = step.get("rust").and_then(serde_json::Value::as_str) {
                        assert!(names.contains(name), "dangling route Rust primitive: {name}");
                    }
                }
            }
        }
    }
    let mut primitive_source = String::from("pub const RUST_PRIMITIVES: &[&str] = &[\n");
    for name in &registry {
        primitive_source.push_str(&format!("    {},\n", rust_string(name)));
    }
    primitive_source.push_str("];\n");
    fs::write(out_dir.join("rust_primitives.rs"), primitive_source)
        .expect("generated Rust primitive registry writable");
}

fn collect_snake_targets(entry: &Json, targets: &mut BTreeSet<String>) {
    for group in ["serve", "rescue", "finally"] {
        if let Some(steps) = entry[group].as_array() {
            targets.extend(steps.iter().filter_map(|step| step["snake"].as_str()).map(str::to_owned));
        }
    }
    if let Some(observe) = entry["ouroboros"]["observe"].as_str() {
        targets.insert(observe.to_owned());
    }
}

fn validate_snake_shelf(route_entries: &[Json]) {
    let intents = Path::new("schema/intents");
    let Ok(sbin) = env::var("CADUCEUS_SBIN_PATH") else {
        check_intent_signal_keys(intents, &mut |_| {});
        println!("cargo:warning=CADUCEUS_SBIN_PATH absent; skipping snake shelf validation");
        return;
    };
    let mut targets = BTreeSet::new();
    for entry in route_entries {
        collect_snake_targets(entry, &mut targets);
    }
    check_intent_signal_keys(intents, &mut |entry| collect_snake_targets(entry, &mut targets));
    for name in targets {
        assert!(
            name.split('/').all(|part| !part.is_empty() && part != ".." && part != "."),
            "invalid snake band path: {name}"
        );
        assert!(
            shelf_band_is_indexed(Path::new(&sbin), &name),
            "snake band is absent from authoritative CADUCEUS_SBIN_PATH index chain: {name}"
        );
    }
}
