#[cfg(any(
    leaf_display_projector_power,
    leaf_display_projector_products,
    leaf_display_projector_scan
))]
use crate::routes::control_projector as pjlink;
#[cfg(leaf_local_ai_query)]
use crate::routes::leaf_local_ai_query;
#[cfg(leaf_update_module)]
use crate::routes::update_module;
#[cfg(carapace_feature_kea)]
use crate::routes::leaf_network_device_pin_address;
#[cfg(leaf_appliance_name)]
use crate::routes::leaf_appliance_name;
use crate::routes::{
    gate_receipts, leaf_appliance_report, leaf_log_write, leaf_storage_disk_census, network_read,
    read_logs, report_identity, report_profile,
};
use crate::routes::{toggle_harmonia_module as profile_module, update_appliance as update};
use crate::shared::config;
use crate::shared::policy;
mod cli_staff;
pub(crate) use cli_staff::{attendance_input, parse_input, pin_for, pin_required};
mod cli_vault;
#[cfg(any(
    leaf_settings_appearance,
    leaf_settings_datetime,
    leaf_settings_default_apps,
    leaf_settings_display,
    leaf_settings_input,
    leaf_settings_notifications,
    leaf_settings_pin,
    leaf_settings_sound,
    leaf_settings_ssh
))]
use crate::gate::settings;

pub(crate) fn run<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    if let Some(code) = bootstrap(&args) {
        return code;
    }
    if args.first().is_some_and(|arg| arg == "carapace")
        && !matches!(args.as_slice(), [_, flag] if flag == "--help" || flag == "-h")
    {
        return carapace_cli(&args);
    }
    if let Some(code) = help_request(&args) {
        return code;
    }
    if let Err(code) = validate_cli_args(&args) {
        return code;
    }
    if let Some(code) = dispatch_config_write(&args) {
        return code;
    }
    if let [domain, object, verb, module, state, ..] = args.as_slice() {
        if domain == "profile" && object == "module" && verb == "toggle" {
            if let Some(code) = profile_module::toggle_usage(module, state) {
                return code;
            }
        }
    }
    #[cfg(any(leaf_settings_appearance, leaf_settings_datetime, leaf_settings_default_apps,
        leaf_settings_display, leaf_settings_input, leaf_settings_notifications,
        leaf_settings_pin, leaf_settings_sound, leaf_settings_ssh))]
    if let [domain, family, rest @ ..] = args.as_slice() {
        if domain == "settings" && rest.first().is_some_and(|verb| matches!(verb.as_str(), "read" | "mutate")) {
            if let Err(code) = settings::validate_command(family, rest) {
                return code;
            }
        }
    }
    if let Some(code) = callable_intermediate_refusal(&args) {
        return code;
    }
    #[cfg(leaf_pid2)]
    if let Some(code) = dispatch_pid2(&args) {
        return code;
    }
    if let Some(code) = dispatch_seated_door(&args) {
        return code;
    }
    if let Some(code) = admit_declared_cli(&args) {
        return code;
    }
    match args.as_slice() {
        [domain] if domain == "serve" => serve(),
        _ => dispatch_field_cli(&args),
    }
}

fn carapace_cli(args: &[String]) -> i32 {
    use crate::protocol::profile_routes::{tree_for, PROFILES};
    use std::io::{self, Write};

    let reason = if let [_, profile, flag] = args {
        if flag == "--tree" {
            if let Some(tree) = tree_for(profile) {
                return match io::stdout().lock().write_all(tree.as_bytes()) {
                    Ok(()) => 0,
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => 0,
                    Err(error) => {
                        eprintln!("{error}");
                        1
                    }
                };
            }
            "profile-unknown"
        } else {
            "expected-tree-flag"
        }
    } else {
        "expected-profile-and-tree-flag"
    };
    println!("{}", cli_refusal(
        "caduceus-cli-arguments-invalid", "carapace", "tree", args, &["carapace"], None,
        reason, "argument-walk", serde_json::json!({
            "profiles": PROFILES,
            "usage": "caduceus carapace <profile> --tree",
            "next_commands": ["caduceus carapace --help", format!("caduceus carapace {} --tree", crate::protocol::profile_routes::ACTIVE_PROFILE)]
        })
    ));
    2
}

fn serve() -> i32 {
    #[cfg(any(
        leaf_display_projector_power,
        leaf_display_projector_products,
        leaf_display_projector_scan
    ))]
    let import_projector_catalog = Some(pjlink::import_catalog_at_serve_start as fn());
    #[cfg(not(any(
        leaf_display_projector_power,
        leaf_display_projector_products,
        leaf_display_projector_scan
    )))]
    let import_projector_catalog = None;

    crate::gate::run(crate::gate::Serve {
        register: crate::routes::register_selected,
        import_projector_catalog,
        start_stats: || crate::stats::start(crate::routes::harmonia_posture::warm_once),
        stop_stats: crate::stats::stop,
        #[cfg(leaf_pid2)]
        reset_pid2: || crate::pid2::reset_gate().map_err(String::from),
        #[cfg(leaf_pid2)]
        start_pid2: || tokio::spawn(crate::pid2::events::run()),
    })
}

fn bootstrap(args: &[String]) -> Option<i32> {
    if args.first().is_some_and(|arg| arg == "vault") {
        return Some(cli_vault::run(&args[1..]));
    }
    #[cfg(leaf_pid2)]
    if args.first().is_some_and(|arg| arg == "schedule") {
        return Some(crate::pid2::schedule::cli(&args[1..]));
    }
    None
}

#[cfg(leaf_pid2)]
fn dispatch_pid2(args: &[String]) -> Option<i32> {
    if args == ["pid2-owner-sense"] {
        return Some(crate::pid2::events::owner_sense_cli());
    }
    if args == ["pid2-hermes-sense"] {
        return Some(crate::pid2::events::hermes_sense::cli());
    }
    if args.first().is_some_and(|v| {
        ["enable", "disable", "start", "stop", "restart", "hold", "release", "status", "list", "pid2-observe-drm"]
            .contains(&v.as_str())
    }) {
        return Some(pid2_cli(args));
    }
    None
}

#[cfg(leaf_pid2)]
fn pid2_cli(args: &[String]) -> i32 {
    if let [verb, pattern] = args {
        if verb == "pid2-observe-drm" {
            return match crate::pid2::solver::observe_drm(pattern) {
                Ok(value) => {
                    let live = if value == "present" {
                        "connected"
                    } else {
                        "disconnected"
                    };
                    println!(
                        "{}",
                        serde_json::json!({"observer":"drm-connector","pattern":pattern,"value":value,"live_value":live})
                    );
                    0
                }
                Err(error) => {
                    eprintln!("{error}");
                    1
                }
            };
        }
    }
    cli_staff::pid2(args)
}

// Keep the offline hands and standing caller aliases off the generic client.
fn preserves_field_cli(args: &[String]) -> bool {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    matches!(words.as_slice(),
        ["serve" | "help" | "carapace" | "health" | "hyalos" | "schedule" | "time"
            | "pid2-owner-sense" | "pid2-hermes-sense" | "pid2-observe-drm", ..]
        | ["identity" | "profile", "show", ..]
        | ["staff", "status" | "actuators", ..]
        | ["logs", "read", ..]
        | ["config", "path" | "show" | "get", ..]
        | ["disk", "census", ..]
        | ["cert", "status" | "ensure-root" | "refresh-root" | "issue-leaf"
            | "trust-fetch" | "trust-install", ..]
        | ["update", "now" | "status", ..])
}

fn seated_requires_serve(namespace: &str, declaration: &serde_json::Value, exousia: Option<bool>) -> bool {
    exousia == Some(true)
        || declaration["administrative"] == true
        || declaration["mutation_allowed"] == true
        || crate::protocol::schema::intent_mutation_allowed(namespace) == Some(true)
}

fn seated_refusal(args: &[String], prefix: usize, signal: &str, reason: &str) -> i32 {
    seated_refusal_with_help(args, prefix, signal, reason, args[..prefix].join(" "))
}

fn seated_refusal_with_help(args: &[String], prefix: usize, signal: &str, reason: &str, help: String) -> i32 {
    let walked: Vec<_> = args[..prefix].iter().map(String::as_str).collect();
    println!("{}", cli_refusal(
        signal, &walked[..prefix - 1].join("/"), walked[prefix - 1], args, &walked,
        None, reason, "seated-dispatch", serde_json::json!({
            "next_commands": [format!("caduceus {help} --help")],
        }),
    ));
    2
}

fn has_secret_stdin(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            object.get("stdin").is_some_and(|stdin| stdin == "secret")
                || object.values().any(has_secret_stdin)
        }
        serde_json::Value::Array(items) => items.iter().any(has_secret_stdin),
        _ => false,
    }
}

fn dispatch_seated_door(args: &[String]) -> Option<i32> {
    if preserves_field_cli(args) || args == ["storage", "nas", "role", "swap"] {
        return None;
    }

    // Discard invalid route segments without discarding a slash in a value
    // (for example an IANA timezone in a positional argument).
    let segments = args.iter().take_while(|word| !word.is_empty() && !word.contains('/')).count();
    let (prefix, namespace, source) = (1..=segments).rev().find_map(|prefix| {
        let namespace = args[..prefix].join("/");
        let source = crate::protocol::selected::selected_declaration(&namespace)?;
        Some((prefix, namespace, source))
    })?;
    let Ok(declaration) = serde_json::from_str::<serde_json::Value>(source) else {
        return Some(seated_refusal(args, prefix, "caduceus-cli-declaration-invalid", "declaration"));
    };
    if has_secret_stdin(&declaration) {
        return Some(seated_refusal(args, prefix, "caduceus-cli-seated-door-required", "secret-stdin"));
    }
    let exousia = crate::protocol::schema::intent_exousia(&namespace);
    let requires_serve = seated_requires_serve(&namespace, &declaration, exousia);
    let unavailable = || requires_serve.then(|| {
        seated_refusal(args, prefix, "caduceus-cli-seated-door-required", "seated-door-unavailable")
    });
    if !crate::protocol::selected::SELECTED_UNIVERSAL_DOORS.contains(&namespace.as_str())
        && declaration.get("http_method").and_then(serde_json::Value::as_str).is_none()
    {
        return unavailable();
    }
    let expected = format!("/api/v1/{namespace}");
    let path = declaration.get("http_path").and_then(serde_json::Value::as_str).unwrap_or(&expected);
    if path != expected {
        return unavailable();
    }
    let Some(exousia) = exousia else { return unavailable() };
    let Some(command) = declaration["commands"].as_array()
        .and_then(|commands| commands.first()).and_then(serde_json::Value::as_str)
    else { return unavailable() };
    if let Some(fields) = declaration["raw_query_fields"].as_object() {
        let path = match query_path(args, prefix, path, &declaration, fields) {
            Ok(path) => path,
            Err(code) => return Some(code),
        };
        if let Err(code) = require_policy(command, &[]) { return Some(code); }
        let exousia = exousia || declaration["administrative"] == true;
        return Some(cli_staff::one_name(&namespace, &path, &declaration, exousia, None));
    }
    let tail = &args[prefix..];
    let literal = tail.first().is_some_and(|word| word == "--");
    let tail = if literal { &tail[1..] } else { tail };
    if !literal && tail.iter().any(|word| word.starts_with('-')) {
        return Some(seated_refusal(args, prefix, "caduceus-cli-arguments-invalid", "unsupported-seated-flag"));
    }
    let fields;
    let binding = match tail {
        [] => None,
        [word] if !word.is_empty() => {
            fields = crate::protocol::schema::intent_required_payload(&namespace);
            match fields.as_deref() {
                Some([field]) => Some((field.as_str(), word.as_str())),
                _ if !requires_serve => return None,
                _ => return Some(seated_refusal(args, prefix, "caduceus-cli-arguments-invalid", "unbound-positional")),
            }
        }
        _ if !requires_serve => return None,
        _ => return Some(seated_refusal(args, prefix, "caduceus-cli-arguments-invalid", "unsupported-seated-arguments")),
    };
    if let Err(code) = require_policy(command, &[]) {
        return Some(code);
    }
    let exousia = exousia || declaration["administrative"] == true;
    Some(cli_staff::one_name(&namespace, path, &declaration, exousia, binding))
}

fn query_path(
    args: &[String], prefix: usize, path: &str, declaration: &serde_json::Value,
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, i32> {
    let declared: Vec<_> = fields.keys().map(|field| format!("--{field}")).collect();
    let flags: Vec<_> = declared.iter().map(String::as_str).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    let refuse = |index, reason| argument_refusal_signal(args, prefix, prefix + index, &[], &flags, reason,
        declaration["raw_query_invalid_signal"].as_str().unwrap_or("caduceus-cli-arguments-invalid"));
    for (index, word) in walk_flags(&args[prefix..], &[], &flags).map_err(|(i, why)| refuse(i, why))? {
        let CliWord::Flag(flag, Some(value)) = word else { return Err(refuse(index, "extra-argument")); };
        let field = &flag[2..];
        if !seen.insert(field) { return Err(refuse(index, "duplicate-flag")); }
        match fields[field].as_str() {
            Some("string") => {},
            Some("u64") if value.parse::<u64>().is_ok() => {},
            _ => return Err(refuse(index, "invalid-query-value")),
        }
        query.append_pair(field, value);
    }
    let query = query.finish();
    Ok(if query.is_empty() { path.to_owned() } else { format!("{path}?{query}") })
}

// Namespace matching cannot see a native alias such as `config set` on
// `appliance/household-config/...`. It must not become another mutating door.
fn protected_native_alias(args: &[String]) -> Option<(usize, &'static str)> {
    use crate::protocol::{schema, selected};
    let canonical = canonical_help_prefix(args);
    let (command, prefix) = selected::SELECTED_NATIVE_CLI_PATHS.iter().filter_map(|&command| {
        let words = command.split(' ');
        let prefix = words.clone().count();
        let tokens = canonical.get(..prefix)?;
        words.eq(tokens.iter().map(String::as_str)).then_some((command, prefix))
    }).max_by_key(|(_, prefix)| *prefix)?;

    let namespace = selected::SELECTED_LEAF_MODULES.iter().copied().find(|&namespace| {
        let Some(declaration) = selected::selected_declaration(namespace)
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok()) else { return false };
        let names_command = declaration["commands"].as_array().is_some_and(|commands| {
            commands.iter().any(|entry| entry.as_str().or_else(|| entry["name"].as_str()) == Some(command))
        });
        names_command && seated_requires_serve(namespace, &declaration, schema::intent_exousia(namespace))
    })?;
    let help = selected::SELECTED_CALLABLE_CLI_DOORS.iter()
        .find_map(|&(name, help)| (name == namespace).then_some(help))
        .unwrap_or("help");
    Some((prefix, help))
}

fn admit_declared_cli(args: &[String]) -> Option<i32> {
    let preserved = preserves_field_cli(args);
    if !preserved && args != ["storage", "nas", "role", "swap"] {
        if let Some((prefix, help)) = protected_native_alias(args) {
            return Some(seated_refusal_with_help(args, prefix, "caduceus-cli-seated-door-required", "local-alias-forbidden", help.to_owned()));
        }
    }
    let namespace = crate::protocol::selected::route_for_cli(args)?;
    let Some(declaration_source) = crate::protocol::selected::selected_declaration(namespace) else {
        eprintln!("caduceus-cli-declaration-missing: {namespace}");
        return Some(2);
    };
    let declaration = match serde_json::from_str::<serde_json::Value>(declaration_source) {
        Ok(declaration) => declaration,
        Err(error) => {
            eprintln!("{error}");
            return Some(2);
        }
    };
    let prefix_len = namespace.split('/').count();
    let swap = namespace == "storage/nas/role/swap" && args.len() == 4;
    if !swap && !preserved && seated_requires_serve(
        namespace, &declaration, crate::protocol::schema::intent_exousia(namespace),
    ) {
        return Some(seated_refusal(args, prefix_len, "caduceus-cli-seated-door-required", "local-dispatch-forbidden"));
    }
    let serve = match declaration
        .get("serve")
        .and_then(serde_json::Value::as_array)
    {
        Some(serve) => serve,
        None => {
            eprintln!("serve");
            return Some(2);
        }
    };
    let raw = serde_json::json!({
        "schema": crate::protocol::SCHEMA_ID,
        "intent_id": format!("cli:{namespace}"),
        "transition": crate::protocol::selected::selected_transition(namespace).unwrap_or(namespace),
        "version": env!("CARGO_PKG_VERSION"),
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "origin_of_intent": "near",
        "payload": { "args": args[prefix_len..].to_vec() }
    });
    if let Err(signal) = crate::gate::receive(raw.clone(), serve, &declaration, false) {
        eprintln!("{signal}");
        let (noun, verb) = namespace.rsplit_once('/').unwrap_or((namespace, ""));
        let walked: Vec<&str> = namespace.split('/').collect();
        println!("{}", cli_refusal(signal.wire_message(), noun, verb, args, &walked, None, "receive", "receive", serde_json::Value::Null));
        return Some(2);
    }
    if swap {
        if let Err(code) = require_policy("storage nas role swap", &[]) {
            return Some(code);
        }
        return Some(cli_staff::swap());
    }
    // Successful admission alone does not run the legacy command.
    None
}

fn dispatch_field_cli(args: &[String]) -> i32 {
    if let Some(code) = dispatch_field_cert(args) {
        return code;
    }
    if let Some(code) = dispatch_field_network(args) {
        return code;
    }
    #[cfg(any(leaf_display_projector_power, leaf_display_projector_products, leaf_display_projector_scan))]
    if let Some(code) = dispatch_field_projector(args) {
        return code;
    }
    match args {
        [] => print_help(),
        [domain] if domain == "help" => print_help(),
        [domain, verb] if domain == "identity" && verb == "show" => {
            dispatch_read("identity show", report_identity::show)
        }
        [domain, verb] if domain == "profile" && verb == "show" => {
            dispatch_read("profile show", report_profile::show)
        }
        [domain] if domain == "health" => dispatch_read("health", leaf_appliance_report::show),
        [domain, verb, rest @ ..] if domain == "logs" && verb == "read" => {
            match policy::allows_command("logs read") {
                Ok(true) => read_logs::show(
                    option_usize(rest, "--offset", 0),
                    option_usize(rest, "--limit", read_logs::DEFAULT_LIMIT).min(read_logs::MAX_LIMIT),
                ),
                Ok(false) => public_action_not_allowed(),
                Err(error) => {
                    eprintln!("{error}");
                    1
                }
            }
        }
        [domain, object, verb]
            if domain == "storage" && object == "categories" && verb == "scan" =>
        {
            match require_policy("storage categories scan", &[]) {
                Ok(_) => crate::routes::storage_categories::scan_command(),
                Err(code) => code,
            }
        }
        [domain, verb] if domain == "disk" && verb == "census" => {
            match policy::allows_command("disk census") {
                Ok(true) => leaf_storage_disk_census::show(),
                Ok(false) => public_action_not_allowed(),
                Err(error) => {
                    eprintln!("{error}");
                    1
                }
            }
        }
        [domain, verb] if domain == "config" && verb == "path" => {
            config_command("config path", config::path_json)
        }
        [domain, verb] if domain == "config" && verb == "show" => {
            config_command("config show", config::show_public_json)
        }
        [domain, verb, key] if domain == "config" && verb == "get" => {
            config_command("config get", || config::get_public_json(key))
        }
        #[cfg(any(
            leaf_settings_appearance,
            leaf_settings_datetime,
            leaf_settings_default_apps,
            leaf_settings_display,
            leaf_settings_input,
            leaf_settings_notifications,
            leaf_settings_pin,
            leaf_settings_sound,
            leaf_settings_ssh
        ))]
        [domain, family, rest @ ..] if domain == "settings" && !rest.is_empty() => {
            let command = if rest.first().is_some_and(|verb| verb == "read") {
                settings::read_command(family)
            } else {
                settings::mutate_command(family)
            };
            match command {
                Some(command) => match policy::allows_command(&command) {
                    Ok(true) => settings::command(family, rest),
                    Ok(false) => public_action_not_allowed(),
                    Err(error) => {
                        eprintln!("{error}");
                        1
                    }
                },
                None => settings::command(family, rest),
            }
        }
        [domain, rest @ ..] if domain == "hyalos" => leaf_log_write::command(rest),
        #[cfg(leaf_time)]
        [domain, verb] if domain == "time" && verb == "state" => time_command("time state", || {
            crate::routes::set_time::command(&["state".into()])
        }),
        #[cfg(leaf_time)]
        [domain, verb] if domain == "time" && verb == "resolve" => {
            time_command("time resolve", || {
                crate::routes::set_time::command(&["resolve".into()])
            })
        }
        #[cfg(leaf_time)]
        [domain, verb] if domain == "time" && verb == "ensure-ntp" => {
            time_command("time ensure-ntp", || {
                crate::routes::set_time::command(&["ensure-ntp".into()])
            })
        }
        #[cfg(leaf_time)]
        [domain, verb, timezone] if domain == "time" && verb == "set-timezone" => {
            time_command("time set-timezone", || {
                crate::routes::set_time::command(&["set-timezone".into(), timezone.clone()])
            })
        }
        [domain, verb] if domain == "staff" && verb == "status" => {
            dispatch_read("staff status", gate_receipts::status)
        }
        [domain, verb] if domain == "staff" && verb == "actuators" => {
            dispatch_read("staff actuators", || match crate::shared::crossings::raw() {
                Ok(raw) => {
                    print!("{raw}");
                    0
                }
                Err(err) => {
                    eprintln!("{err}");
                    1
                }
            })
        }
        [domain, verb] if domain == "update" && verb == "status" => {
            dispatch_read("update status", update::status)
        }
        [domain, verb, rest @ ..] if domain == "update" && verb == "now" => {
            match require_policy("update now", rest) {
                Ok(filtered) => update::now(&filtered),
                Err(code) => code,
            }
        }
        [domain, verb, rest @ ..] if domain == "update" && verb == "check" => {
            match require_policy("update check", rest) {
                Ok(filtered) => update::check(&filtered),
                Err(code) => code,
            }
        }
        #[cfg(leaf_update_module)]
        [domain, verb, rest @ ..] if domain == "update" && verb == "module" => {
            match require_policy("update module", rest) {
                Ok(filtered) => update_module::cli(&filtered),
                Err(code) => code,
            }
        }
        #[cfg(leaf_local_ai_query)]
        [domain, object, verb]
            if domain == "local-ai" && object == "runtime" && verb == "status" =>
        {
            dispatch_read("local-ai runtime status", leaf_local_ai_query::runtime_status)
        }
        #[cfg(leaf_local_ai_query)]
        [domain, object, verb, rest @ ..]
            if domain == "local-ai" && object == "runtime" && verb == "update" =>
        {
            match require_policy("local-ai runtime update", rest) {
                Ok(filtered) => leaf_local_ai_query::runtime_update(&filtered),
                Err(code) => code,
            }
        }
        [domain, object, verb, module_id, state, rest @ ..]
            if domain == "profile" && object == "module" && verb == "toggle" =>
        {
            match require_policy("profile module toggle", rest) {
                Ok(_) => profile_module::toggle(module_id, state),
                Err(code) => code,
            }
        }
        [domain, object, verb] if domain == "update" && object == "service" && verb == "status" => {
            match require_policy("update service status", &[]) {
                Ok(_) => update::service_status(),
                Err(code) => code,
            }
        }
        _ => {
            callable_refusal(args, "unlit-prefix")
        }
    }
}

fn dispatch_field_cert(args: &[String]) -> Option<i32> {
    let code = match args {
        [domain, verb] if domain == "cert" && verb == "status" => cert_command(
            "cert status",
            "status",
            &[],
            crate::routes::issue_certificate::status,
        ),
        [domain, verb] if domain == "cert" && verb == "refresh-root" => {
            cert_command("cert refresh-root", "refresh_root", &[], || {
                cert_print(crate::routes::issue_certificate::legacy_refresh_root_json())
            })
        }
        [domain, verb, rest @ ..] if domain == "cert" && verb == "ensure-root" => {
            cert_command("cert ensure-root", "ensure_root", &[], || {
                let switches = &["--dry-run"];
                let valued = &["--renewal-authority"];
                cert_print(crate::routes::issue_certificate::ensure_root_json(
                    has_switch(rest, "--dry-run", switches, valued),
                    option_value(rest, "--renewal-authority", switches, valued),
                ))
            })
        }
        [domain, verb, rest @ ..] if domain == "cert" && verb == "issue-leaf" => {
            cert_command("cert issue-leaf", "issue_leaf", &[], || {
                let tokens = match walk_flags(rest, &["--dry-run"], &["--sans", "--ips"]) {
                    Ok(tokens) => tokens,
                    Err((index, reason)) => return argument_refusal(args, 2, 2 + index,
                        &["--dry-run"], &["--sans", "--ips"], reason),
                };
                let dry = tokens.iter().any(|(_, word)| matches!(word, CliWord::Flag("--dry-run", None)));
                let list = |flag| tokens.iter().find_map(|(_, word)| match word {
                    CliWord::Flag(name, Some(value)) if *name == flag => Some(*value),
                    _ => None,
                }).unwrap_or_default().split(',').filter(|value| !value.is_empty()).map(str::to_owned).collect::<Vec<_>>();
                let sans = list("--sans");
                let ips = list("--ips");
                let identity = tokens.iter().find_map(|(_, word)| word.positional()).unwrap_or("home.arpa");
                match crate::routes::issue_certificate::issue_leaf_json(identity, &sans, &ips, dry)
                {
                    Ok(v) => {
                        println!("{v}");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            })
        }
        #[cfg(leaf_portals_admit)]
        [domain, verb, portal, lan_ip, rest @ ..]
            if domain == "cert" && verb == "constituent-lock" =>
        {
            cert_command("cert constituent-lock", "constituent_lock", &[], || {
                cert_print(crate::routes::issue_certificate::constituent_lock_json(
                    portal,
                    lan_ip,
                    rest.iter().any(|arg| arg == "--dry-run"),
                ))
            })
        }
        #[cfg(leaf_portals_admit)]
        [domain, verb, portal, upstream, certificate, key, rest @ ..]
            if domain == "cert" && (verb == "apply-nginx" || verb == "apply") =>
        {
            cert_command("cert apply-nginx", "apply_nginx", &["cert apply"], || {
                let result = crate::routes::issue_certificate::apply_json(
                    portal,
                    upstream,
                    certificate,
                    key,
                    rest.iter().any(|a| a == "--dry-run"),
                );
                match result {
                    Ok(v) => {
                        println!("{v}");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            })
        }
        [domain, verb, rest @ ..] if domain == "cert" && verb == "trust-fetch" => {
            cert_command("cert trust-fetch", "trust_fetch", &["cert trust-install"], || {
                let switches = &["--renew"];
                let tokens = match walk_flags(rest, switches, &[]) {
                    Ok(tokens) => tokens,
                    Err((index, reason)) => return argument_refusal(args, 2, 2 + index, switches, &[], reason),
                };
                let Some(server) = tokens.iter().find_map(|(_, word)| word.positional()) else {
                    return argument_refusal(args, 2, args.len(), switches, &[], "missing-argument");
                };
                cert_print(crate::routes::install_trust::trust_fetch_json(server, "linux",
                    tokens.iter().any(|(_, word)| matches!(word, CliWord::Flag("--renew", None)))))
            })
        }
        [domain, verb, rest @ ..] if domain == "cert" && verb == "trust-install" => {
            cert_command("cert trust-install", "trust_install", &[], || {
                let switches = &["--dry-run"];
                let valued = &["--platform"];
                let tokens = match walk_flags(rest, switches, valued) {
                    Ok(tokens) => tokens,
                    Err((index, reason)) => return argument_refusal(args, 2, 2 + index, switches, valued, reason),
                };
                let Some(bundle) = tokens.iter().find_map(|(_, word)| word.positional()) else {
                    return argument_refusal(args, 2, args.len(), switches, valued, "missing-argument");
                };
                let platform = option_value(rest, "--platform", switches, valued).unwrap_or("linux");
                let dry = tokens.iter().any(|(_, word)| matches!(word, CliWord::Flag("--dry-run", None)));
                cert_print(crate::routes::install_trust::trust_install_json(bundle, platform, dry))
            })
        }
        #[cfg(leaf_portals_admit)]
        [domain, verb, rest @ ..] if domain == "cert" && verb == "portal-retire" => {
            cert_command("cert portal-retire", "portal_retire", &[], || {
                let tokens = walk_flags(rest, &["--dry-run"], &[])
                    .map_err(|(_, reason)| usage_refusal("agathodaimon-house-ca-refused", &["cert", "portal-retire"], args, reason, serde_json::json!({"declared_flags": ["--dry-run"]})));
                let tokens = match tokens { Ok(tokens) => tokens, Err(code) => return code };
                let positional: Vec<_> = tokens.iter().filter_map(|(_, word)| word.positional()).collect();
                let [portal, mac] = positional.as_slice() else {
                    return usage_refusal("agathodaimon-house-ca-refused", &["cert", "portal-retire"], args,
                        "positional-count", serde_json::json!({"declared_flags": ["--dry-run"]}));
                };
                let dry = tokens.iter().any(|(_, word)| matches!(word, CliWord::Flag("--dry-run", None)));
                match crate::routes::issue_certificate::portal_retire_receipt(portal, mac, dry, None) {
                    Ok(value) => { println!("{value}"); 0 },
                    Err(value) => { eprintln!("{value}"); 1 },
                }
            })
        }
        #[cfg(leaf_portals_admit)]
        [domain, verb, rest @ ..] if domain == "cert" && verb == "portal-admit" => {
            let (portal, ip, upstream, flags) = match portal_admit_args(args, rest) {
                Ok(parsed) => parsed,
                Err(code) => return Some(code),
            };
            cert_command("cert portal-admit", "portal_admit", &[], || {
                let (mut aliases_arg, mut owner_mac, mut origin, mut claim_arg) = (None, None, None, None);
                let (mut tailnet_port, mut locations, mut dry_run) = (None, None, false);
                let (mut max_body_size, mut read_timeout) = (None, None);
                let mut forwarded = serde_json::Map::new();
                for (index, name, value) in flags {
                    if name == "--dry-run" { dry_run = true; continue; }
                    let slot = match name {
                        "--aliases" => &mut aliases_arg,
                        "--owner-mac" => &mut owner_mac,
                        "--origin" => &mut origin,
                        "--claim-tiles" => &mut claim_arg,
                        "--tailnet-port" => &mut tailnet_port,
                        "--locations" => &mut locations,
                        "--max-body-size" => &mut max_body_size,
                        "--read-timeout" => &mut read_timeout,
                        "--template" | "--cors" | "--cache-static" | "--upload-stream" |
                        "--root" | "--fpm" | "--path" | "--alias" | "--fallback" => {
                            let value = if matches!(name, "--cache-static" | "--upload-stream") {
                                serde_json::Value::Bool(true)
                            } else if let Some(value) = value {
                                serde_json::Value::String(value.to_owned())
                            } else {
                                return argument_refusal(args, 2, 2 + index, &[], &[], "flag-without-value");
                            };
                            match forwarded.entry(name[2..].to_owned()) {
                                serde_json::map::Entry::Vacant(entry) => { entry.insert(value); }
                                serde_json::map::Entry::Occupied(mut entry) => {
                                    if let serde_json::Value::Array(values) = entry.get_mut() {
                                        values.push(value);
                                    } else {
                                        let first = entry.get().clone();
                                        entry.insert(serde_json::Value::Array(vec![first, value]));
                                    }
                                }
                            }
                            continue;
                        }
                        _ => return argument_refusal(args, 2, 2 + index, &[], &[], "unknown-flag"),
                    };
                    let Some(value) = value else {
                        return argument_refusal(args, 2, 2 + index, &[], &[], "flag-without-value");
                    };
                    slot.get_or_insert(value);
                }
                let list = |arg: Option<&str>| -> Vec<String> {
                    arg.unwrap_or("").split(',').filter(|item| !item.is_empty()).map(str::to_string).collect()
                };
                let aliases = list(aliases_arg);
                let claim_tiles = list(claim_arg);
                let owner = owner_mac.zip(origin);
                let result = crate::routes::issue_certificate::portal_admit_cli_receipt(
                    portal, ip, upstream, &aliases, owner, &claim_tiles, dry_run, tailnet_port, locations,
                    max_body_size, read_timeout, forwarded,
                );
                match result {
                    Ok(value) => { println!("{value}"); 0 }
                    Err(value) => { println!("{value}"); 1 }
                }
            })
        }
        _ => return None,
    };
    Some(code)
}

fn dispatch_field_network(args: &[String]) -> Option<i32> {
    let code = match args {
        [domain, verb] if domain == "network" && verb == "status" => {
            dispatch_read("network status", network_read::status)
        }
        [domain, object, rest @ ..]
            if domain == "network" && object == "dhcp" && !rest.is_empty() =>
        {
            let command = format!("network dhcp {}", rest.join(" "));
            match network_read::named(&command) {
                Some(read) => read_command(read),
                None => {
                    #[cfg(carapace_feature_kea)]
                    {
                        leaf_network_device_pin_address::command(rest)
                    }
                    #[cfg(not(carapace_feature_kea))]
                    {
                        public_action_not_allowed()
                    }
                }
            }
        }
        [domain, object, rest @ ..]
            if domain == "network" && object == "dns" && !rest.is_empty() =>
        {
            let command = format!("network dns {}", rest.join(" "));
            if let Some(read) = network_read::named(&command) {
                return Some(read_command(read));
            }
            #[cfg(leaf_appliance_name)]
            if let Some((command, _)) = leaf_appliance_name::command_admission(rest) {
                return Some(match require_policy(command, rest) {
                    Ok(filtered) => leaf_appliance_name::command(&filtered),
                    Err(code) => code,
                });
            }
            public_action_not_allowed()
        }
        _ => return None,
    };
    Some(code)
}

#[cfg(any(
    leaf_display_projector_power,
    leaf_display_projector_products,
    leaf_display_projector_scan
))]
fn dispatch_field_projector(args: &[String]) -> Option<i32> {
    let code = match args {
        [domain, verb] if domain == "pjlink" && verb == "devices" => {
            dispatch_read("pjlink devices", pjlink::devices)
        }
        [domain, object, verb] if domain == "pjlink" && object == "catalog" && verb == "import" => {
            match require_policy("pjlink catalog import", &[]) {
                Ok(_) => pjlink::import_known_catalog(),
                Err(code) => code,
            }
        }
        [domain, verb] if domain == "pjlink" && verb == "known-products" => {
            dispatch_read("pjlink known-products", pjlink::known_products)
        }
        [domain, verb, device_id, rest @ ..] if domain == "pjlink" && verb == "scan" => {
            match require_policy("pjlink scan", rest) {
                Ok(filtered) => pjlink::scan_product(device_id, &filtered),
                Err(code) => code,
            }
        }
        [domain, object, verb, device_id]
            if domain == "pjlink" && object == "power" && verb == "status" =>
        {
            dispatch_read("pjlink power status", || pjlink::power_status(device_id))
        }
        [domain, object, verb, device_id, rest @ ..]
            if domain == "pjlink" && object == "known" && verb == "add" =>
        {
            match require_policy("pjlink known add", rest) {
                Ok(filtered) => pjlink::add_known_product(device_id, &filtered),
                Err(code) => code,
            }
        }
        [domain, object, verb, entry_id, rest @ ..]
            if domain == "pjlink" && object == "known" && verb == "remove" =>
        {
            match require_policy("pjlink known remove", rest) {
                Ok(_) => pjlink::remove_known_product(entry_id),
                Err(code) => code,
            }
        }
        [domain, object, verb, device_id, state, rest @ ..]
            if domain == "pjlink" && object == "power" && verb == "set" =>
        {
            match require_policy("pjlink power set", rest) {
                Ok(filtered) => pjlink::power(device_id, state, &filtered),
                Err(code) => code,
            }
        }
        _ => return None,
    };
    Some(code)
}

#[derive(Clone, Copy)]
pub(crate) enum CliWord<'a> {
    Positional(&'a str),
    Flag(&'a str, Option<&'a str>),
}

impl<'a> CliWord<'a> {
    pub(crate) fn positional(self) -> Option<&'a str> {
        match self { Self::Positional(word) => Some(word), _ => None }
    }
}

pub(crate) fn walk_flags<'a>(args: &'a [String], switches: &[&str], valued: &[&str])
    -> Result<Vec<(usize, CliWord<'a>)>, (usize, &'static str)>
{
    let mut words = Vec::new();
    let mut index = 0;
    let mut options = true;
    while let Some(arg) = args.get(index) {
        let at = index;
        index += 1;
        if options && arg == "--" {
            options = false;
            continue;
        }
        let token = if options && arg.starts_with('-') {
            let (name, inline) = arg.split_once('=').map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
            if switches.contains(&name) {
                if inline.is_some() { return Err((at, "switch-with-value")); }
                CliWord::Flag(name, None)
            } else if valued.contains(&name) {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        let next = args.get(index).ok_or((at, "flag-without-value"))?;
                        let next_flag = next.split_once('=').map_or(next.as_str(), |(name, _)| name);
                        if next == "--" || switches.contains(&next_flag) || valued.contains(&next_flag) {
                            return Err((at, "flag-without-value"));
                        }
                        index += 1;
                        next.as_str()
                    }
                };
                CliWord::Flag(name, Some(value))
            } else {
                return Err((at, "unknown-flag"));
            }
        } else { CliWord::Positional(arg) };
        words.push((at, token));
    }
    Ok(words)
}

// Validate only the CLI hand forms here, before admission or an actuator can run.
// A flag in `valued` consumes exactly one value; all other declared flags are switches.
fn validate_cli_args(args: &[String]) -> Result<(), i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let (prefix, min, max, fixed, switches, valued): (usize, usize, usize, usize, &[&str], &[&str]) = match words.as_slice() {
        ["logs", "read", ..] => (2, 0, 0, 0, &[], &["--offset", "--limit"]),
        ["cert", "status" | "refresh-root", ..] => (2, 0, 0, 0, &[], &[]),
        ["cert", "ensure-root", ..] => (2, 0, 0, 0, &["--dry-run"], &["--renewal-authority"]),
        ["cert", "issue-leaf", ..] => (2, 0, 1, 0, &["--dry-run"], &["--sans", "--ips"]),
        ["cert", "bundle-export", ..] => (2, 0, 1, 0, &["--dry-run"], &[]),
        ["cert", "bundle", "create", ..] => (3, 0, 1, 0, &["--dry-run"], &[]),
        ["cert", "constituent-lock", ..] => (2, 2, 2, 2, &["--dry-run"], &[]),
        ["cert", "apply-nginx" | "apply", ..] => (2, 4, 4, 4, &["--dry-run"], &[]),
        ["cert", "trust-fetch", ..] => (2, 1, 1, 1, &["--renew"], &[]),
        ["cert", "trust-install", ..] => (2, 1, 1, 1, &["--dry-run"], &["--platform"]),
        ["cert", "portal-retire", ..] => (2, 2, 2, 0, &["--dry-run"], &[]),
        ["cert", "portal-admit", ..] => return validate_portal_admit(args),
        ["config", "set", ..] => (2, 2, 2, 2, &[], &[]),
        ["config", "patch", ..] => (2, 1, 1, 1, &[], &[]),
        ["pjlink", "devices" | "known-products", ..] => (2, 0, 0, 0, &[], &[]),
        ["pjlink", "catalog", "import", ..] => (3, 0, 0, 0, &[], &[]),
        ["pjlink", "scan", ..] => (2, 1, 1, 1, &["--dry-run"], &[]),
        ["pjlink", "known", "add", ..] => (3, 1, 1, 1, &["--dry-run", "--from-profile"], &[]),
        ["pjlink", "known", "remove", ..] => (3, 1, 1, 1, &[], &[]),
        ["pjlink", "power", "status", ..] => (3, 1, 1, 1, &[], &[]),
        ["pjlink", "power", "set", ..] => (3, 2, 2, 2, &["--dry-run"], &[]),
        ["update", "status", ..] | ["update", "service", "status", ..] =>
            (if words.get(1) == Some(&"service") { 3 } else { 2 }, 0, 0, 0, &[], &[]),
        ["update", "now" | "check", ..] => (2, 0, 0, 0, &["--dry-run"], &[]),
        ["update", "module", ..] => (2, 1, 1, 0, &["--apply"], &[]),
        ["update", "service", "toggle", ..] => (3, 0, 1, 1, &[], &[]),
        ["local-ai", "runtime", "update", ..] => (3, 0, 0, 0, &["--dry-run"], &[]),
        ["profile", "module", "toggle", ..] => (3, 2, 2, 2, &[], &[]),
        ["hyalos", "reflect", ..] => (2, 3, 3, 3, &["--debug"], &["--ok", "--payload", "--body-id", "--world", "--level", "--correlation-id", "--session-id", "--work-id", "--review-id", "--strike-id"]),
        ["hyalos", "tail", ..] => (2, 0, 1, 0, &[], &["--kind", "--organ", "--world", "--correlation-id", "--level", "--ok"]),
        _ => return Ok(()),
    };
    let mut positional = 0;
    let mut saw_flag = false;
    let tokens = walk_flags(&args[prefix..], switches, valued)
        .map_err(|(index, reason)| argument_refusal(args, prefix, prefix + index, switches, valued, reason))?;
    for (ordinal, (index, word)) in tokens.into_iter().enumerate() {
        let index = prefix + index;
        match word {
            CliWord::Flag(_, value) => {
                saw_flag = true;
                if words[..prefix] == ["logs", "read"] && value.is_some_and(|value| value.parse::<usize>().is_err()) {
                    return Err(argument_refusal(args, prefix, index, switches, valued, "invalid-number"));
                }
            }
            CliWord::Positional(_) => {
                if positional >= max || (positional < fixed && ordinal != positional)
                    || (words[..prefix] == ["hyalos", "tail"] && saw_flag)
                {
                    return Err(argument_refusal(args, prefix, index, switches, valued, "extra-argument"));
                }
                positional += 1;
            }
        }
    }
    if positional < min {
        return Err(argument_refusal(args, prefix, args.len(), switches, valued, "missing-argument"));
    }
    Ok(())
}

fn argument_refusal(args: &[String], prefix: usize, index: usize, switches: &[&str], valued: &[&str], reason: &str) -> i32 {
    argument_refusal_signal(args, prefix, index, switches, valued, reason, "caduceus-cli-arguments-invalid")
}

fn argument_refusal_signal(args: &[String], prefix: usize, index: usize, switches: &[&str], valued: &[&str], reason: &str, signal: &str) -> i32 {
    let walked: Vec<&str> = args[..prefix].iter().map(String::as_str).collect();
    let flags: Vec<&str> = switches.iter().chain(valued.iter()).copied().collect();
    let mut answer = cli_refusal(signal, &walked[..prefix - 1].join("/"), walked[prefix - 1], args, &walked, Some(index), reason, "flag-walk", serde_json::json!({
        "declared_flags": flags,
        "next_commands": [format!("caduceus {} --help", walked.join(" "))]
    }));
    answer["observed"]["offending_token"] = serde_json::json!(args.get(index).map(|word| {
        if word.starts_with('-') && reason != "extra-argument" {
            word.split_once('=').map_or(word.as_str(), |(name, _)| name)
        } else { "<not-a-value>" }
    }));
    println!("{answer}");
    2
}

#[cfg(leaf_portals_admit)]
fn portal_flag_specs() -> Result<Vec<(String, bool)>, crate::error::CaduceusError> {
    let raw = crate::protocol::schema::intent_bytes("network/cert/house-ca/portal-admit")?
        .ok_or_else(|| crate::error::CaduceusError::internal("caduceus-portal-admit-schema-missing"))?;
    let schema: serde_json::Value = serde_json::from_str(raw)
        .map_err(|error| crate::error::CaduceusError::internal("caduceus-portal-admit-schema-invalid").caused_by(error))?;
    let fields = schema["payload"]["fields"].as_object()
        .ok_or_else(|| crate::error::CaduceusError::internal("caduceus-portal-admit-fields-missing"))?;
    Ok(fields
        .iter().filter(|(name, _)| !matches!(name.as_str(), "portal" | "lan-ip" | "upstream"))
        .map(|(name, field)| (format!("--{name}"), field["type"] == "boolean"))
        .collect())
}

#[cfg(leaf_portals_admit)]
type PortalAdmitArgs<'a> = (&'a str, &'a str, Option<&'a str>, Vec<(usize, &'a str, Option<&'a str>)>);

#[cfg(leaf_portals_admit)]
fn portal_admit_args<'a>(args: &[String], rest: &'a [String]) -> Result<PortalAdmitArgs<'a>, i32> {
    let specs = portal_flag_specs().map_err(|error| { eprintln!("{error}"); 1 })?;
    let switches: Vec<_> = specs.iter().filter(|(_, switch)| *switch).map(|(name, _)| name.as_str()).collect();
    let valued: Vec<_> = specs.iter().filter(|(_, switch)| !*switch).map(|(name, _)| name.as_str()).collect();
    let refuse = |index, reason| {
        let children: Vec<_> = specs.iter().map(|(name, _)| name.as_str()).collect();
        println!("{}", portal_admit_refusal(args, 2 + index, reason, &children));
        2
    };
    let mut tokens = walk_flags(rest, &switches, &valued).map_err(|(index, why)| refuse(index, why))?.into_iter().peekable();
    let mut operand = || match tokens.next() {
        Some((_, CliWord::Positional(word))) => Ok(word),
        Some((index, _)) => Err(refuse(index, "missing-argument")),
        None => Err(refuse(rest.len(), "missing-argument")),
    };
    let portal = operand()?;
    let ip = operand()?;
    let upstream = if tokens.peek().is_some_and(|(_, word)| word.positional().is_some()) {
        tokens.next().and_then(|(_, word)| word.positional())
    } else { None };
    let flags = tokens.map(|(index, word)| match word {
        CliWord::Flag(name, value) => Ok((index, name, value)),
        CliWord::Positional(_) => Err(refuse(index, "extra-argument")),
    }).collect::<Result<Vec<_>, _>>()?;
    Ok((portal, ip, upstream, flags))
}

#[cfg(leaf_portals_admit)]
fn validate_portal_admit(args: &[String]) -> Result<(), i32> {
    portal_admit_args(args, &args[2..]).map(|_| ())
}

#[cfg(not(leaf_portals_admit))]
fn validate_portal_admit(_args: &[String]) -> Result<(), i32> { Ok(()) }

fn cli_refusal(signal: &str, noun: &str, verb: &str, args: &[String], walked: &[&str], unplaced: Option<usize>, stopped_at: &str, step: &str, could_change_to: serde_json::Value) -> serde_json::Value {
    let words: Vec<&str> = args.iter().enumerate().map(|(index, word)| {
        if let Some(segment) = walked.get(index) { *segment }
        else if word.starts_with("--") { "<not-a-option>" }
        else if unplaced == Some(index) { "<not-a-noun>" }
        else { "<not-a-value>" }
    }).collect();
    serde_json::json!({
        "schema": "caduceus.staff.receipt.v1", "ok": false,
        "firstMissingSignal": signal, "doorSignal": signal, "mutationPerformed": false,
        "stop": {"noun": noun, "verb": verb},
        "observed": {"words": words, "walked": walked, "stopped_at": stopped_at},
        "could_change_to": could_change_to,
        "attempt": {"attempted": false, "step": step},
        "final_receipt": {"ok": false, "firstMissingSignal": signal}
    })
}

pub(crate) fn usage_refusal(signal: &str, walked: &[&str], args: &[String], reason: &str, mut guidance: serde_json::Value) -> i32 {
    let (verb, nouns) = walked.split_last().expect("usage refusal needs a command");
    guidance["next_commands"] = serde_json::json!([format!("caduceus {} --help", walked.join(" "))]);
    println!("{}", cli_refusal(signal, &nouns.join("/"), verb, args, walked, None, reason, "arguments", guidance));
    2
}

fn public_action_not_allowed() -> i32 {
    eprintln!("caduceus-public-action-not-allowed");
    2
}

fn read_command(read: &network_read::ReadCommand) -> i32 {
    dispatch_read(read.command, || network_read::command(read))
}

fn dispatch_read(command: &str, read: impl FnOnce() -> i32) -> i32 {
    match policy::allows_command(command) {
        Ok(true) => read(),
        Ok(false) => public_action_not_allowed(),
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn require_policy(command: &str, rest: &[String]) -> Result<Vec<String>, i32> {
    match policy::allows_command(command) {
        Ok(true) => Ok(rest.to_vec()),
        Ok(false) => {
            eprintln!("caduceus-public-action-not-allowed");
            Err(2)
        }
        Err(_) => {
            eprintln!("caduceus-carapace-desync");
            Err(1)
        }
    }
}

fn config_command<F: FnOnce() -> Result<serde_json::Value, crate::error::CaduceusError>>(command: &str, read: F) -> i32 {
    match policy::allows_command(command) {
        Ok(true) => config_print(read()),
        Ok(false) => {
            eprintln!("caduceus-public-action-not-allowed");
            2
        }
        Err(error) => {
            eprintln!("{error}");
            2
        }
    }
}

fn config_print(result: Result<serde_json::Value, impl std::fmt::Display>) -> i32 {
    match result {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

fn dispatch_config_write(args: &[String]) -> Option<i32> {
    use serde_json::{json, Value};
    let [domain, verb, rest @ ..] = args else { return None };
    if domain != "config" || !matches!(verb.as_str(), "set" | "patch") { return None; }
    // The flag walk already checked arity and found the end-of-options marker.
    let words = walk_flags(rest, &[], &[]).ok()?;
    let positional: Vec<_> = words.iter().filter_map(|(_, word)| word.positional()).collect();
    let parsed = match (verb.as_str(), positional.as_slice()) {
        ("set", [key, text]) => {
            let parsed = serde_json::from_str::<Value>(text).or_else(|error| {
                if text.trim_start().starts_with(['{', '[', '"']) { Err(error) }
                else { Ok(Value::String((*text).to_string())) }
            });
            parsed.map(|value| ("appliance/household-config/set-one-household-config-value-by-its-path",
                [("path".to_string(), json!(key)), ("value".to_string(), value)].into_iter().collect()))
                .map_err(|_| "invalid-json")
        }
        ("patch", [text]) => match serde_json::from_str::<Value>(text) {
            Ok(merge @ Value::Object(_)) => Ok(("appliance/household-config/set-many-household-config-values-by-merging-a-patch",
                [("merge".to_string(), merge)].into_iter().collect())),
            _ => Err("invalid-json-object"),
        },
        _ => return None,
    };
    let (namespace, payload) = match parsed {
        Ok(result) => result,
        Err(reason) => return Some(usage_refusal("caduceus-cli-arguments-invalid", &["config", verb], args, reason, json!({}))),
    };
    // The legacy spelling binds the declared payload but never gains a local
    // write path. Admission and mutation still belong to the same seated door.
    let Some(declaration) = crate::protocol::selected::selected_declaration(namespace)
        .and_then(|source| serde_json::from_str::<Value>(source).ok())
    else { return Some(seated_refusal(args, 2, "caduceus-cli-seated-door-required", "seated-door-unavailable")) };
    let path = format!("/api/v1/{namespace}");
    if !crate::protocol::selected::SELECTED_UNIVERSAL_DOORS.contains(&namespace)
        || declaration["http_method"] != "POST"
        || declaration["http_path"].as_str().is_some_and(|declared| declared != path)
        || crate::protocol::schema::intent_exousia(namespace) != Some(true)
        || has_secret_stdin(&declaration)
    {
        return Some(seated_refusal(args, 2, "caduceus-cli-seated-door-required", "seated-door-unavailable"));
    }
    if let Err(code) = require_policy(&format!("config {verb}"), &[]) { return Some(code); }
    Some(cli_staff::config_write(namespace, &path, &declaration, payload))
}

fn cert_command<F: FnOnce() -> i32>(
    command: &str,
    primitive: &str,
    aliases: &[&str],
    run: F,
) -> i32 {
    match cert_allowed_command(command, aliases) {
        Ok(Some(_)) => run(),
        Ok(None) => {
            println!("{}", cert_profile_refused(command, primitive));
            2
        }
        Err(error) => {
            eprintln!("{error}");
            2
        }
    }
}

fn cert_allowed_command(
    command: &str,
    aliases: &[&str],
) -> Result<Option<String>, crate::error::CaduceusError> {
    if policy::allows_command(command)
        .map_err(|error| crate::error::CaduceusError::unavailable(error))?
    {
        return Ok(Some(command.to_string()));
    }
    for alias in aliases {
        if policy::allows_command(alias)
            .map_err(|error| crate::error::CaduceusError::unavailable(error))?
        {
            return Ok(Some((*alias).to_string()));
        }
    }
    Ok(None)
}

#[cfg(leaf_portals_admit)]
fn portal_admit_refusal(args: &[String], stop_at: usize, reason: &str, children: &[&str]) -> serde_json::Value {
    let token = args.get(stop_at)
        .filter(|word| word.starts_with('-') && reason != "extra-argument")
        .map(|word| word.split_once('=').map_or(word.as_str(), |(name, _)| name));
    // Only a declared flag is ever suggested, and literal values stay private.
    let word: Vec<char> = token.unwrap_or_default().chars().collect();
    let mut nearest = None;
    let mut best = 0.6_f64;
    for &child in children {
        let chars: Vec<char> = child.chars().collect();
        let longest = word.len().max(chars.len());
        if longest == 0 || (word.len().abs_diff(chars.len()) as f64 / longest as f64) > 0.4 { continue; }
        let mut row: Vec<usize> = (0..=chars.len()).collect();
        for (i, a) in word.iter().enumerate() {
            let mut diagonal = row[0];
            row[0] = i + 1;
            for (j, b) in chars.iter().enumerate() {
                let above = row[j + 1];
                row[j + 1] = (above + 1).min(row[j] + 1).min(diagonal + usize::from(a != b));
                diagonal = above;
            }
        }
        let score = 1.0 - row[chars.len()] as f64 / longest as f64;
        if score >= 0.6 && (nearest.is_none() || score > best) { nearest = Some(child); best = score; }
    }
    let mut receipt = cli_refusal("agathodaimon-house-ca-refused", "cert", "portal-admit", args,
        &["cert", "portal-admit"], Some(stop_at), reason, "flag-walk", serde_json::json!({
            "children": children, "declared_flags": children, "nearest": nearest,
            "next_commands": ["caduceus cert portal-admit --help"],
        }));
    receipt["observed"]["offending_token"] = serde_json::json!(token);
    receipt
}

fn cert_profile_refused(command: &str, primitive: &str) -> serde_json::Value {
    let role = policy::load_profile_value()
        .ok()
        .and_then(|profile| {
            profile
                .get("profile")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    serde_json::json!({
        "schema": "caduceus.cert.profile_refused.v1",
        "ok": false,
        "primitive": primitive,
        "role": role,
        "refused_verb": command,
        "firstMissingSignal": "profile_refused"
    })
}

fn cert_print<E: std::fmt::Display>(result: Result<serde_json::Value, E>) -> i32 {
    match result {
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

fn time_command<F: FnOnce() -> i32>(command: &str, run: F) -> i32 {
    match policy::allows_command(command) {
        Ok(true) => run(),
        Ok(false) => {
            eprintln!("caduceus-public-action-not-allowed");
            2
        }
        Err(error) => {
            eprintln!("{error}");
            2
        }
    }
}

fn option_value<'a>(rest: &'a [String], name: &str, switches: &[&str], valued: &[&str]) -> Option<&'a str> {
    walk_flags(rest, switches, valued).ok()?.into_iter().find_map(|(_, word)| match word {
        CliWord::Flag(flag, value) if flag == name => value,
        _ => None,
    })
}

fn option_usize(rest: &[String], name: &str, default: usize) -> usize {
    option_value(rest, name, &[], &["--offset", "--limit"])
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(default)
}

fn has_switch(rest: &[String], name: &str, switches: &[&str], valued: &[&str]) -> bool {
    walk_flags(rest, switches, valued).is_ok_and(|tokens| tokens.into_iter().any(|(_, word)| {
        matches!(word, CliWord::Flag(flag, None) if flag == name)
    }))
}

#[derive(Default)]
struct CallableCliPrefix {
    children: std::collections::BTreeMap<String, CallableCliPrefix>,
    namespace: Option<&'static str>,
    callable: bool,
}

fn callable_cli_prefixes() -> CallableCliPrefix {
    let mut root = CallableCliPrefix::default();
    for &(namespace, cli_path) in crate::protocol::selected::SELECTED_CALLABLE_CLI_DOORS {
        let mut node = &mut root;
        for component in cli_path.split_whitespace() {
            node = node.children.entry(component.to_owned()).or_default();
        }
        node.namespace = Some(namespace);
        node.callable = true;
    }
    for cli_path in crate::protocol::selected::SELECTED_NATIVE_CLI_PATHS {
        let mut node = &mut root;
        for component in cli_path.split_whitespace() {
            node = node.children.entry(component.to_owned()).or_default();
        }
        node.callable = true;
    }
    for root_command in ["carapace", "help", "serve", "vault"] {
        let node = root.children.entry(root_command.to_owned()).or_default();
        node.callable = true;
    }
    #[cfg(leaf_pid2)]
    {
        let node = root.children.entry("schedule".to_owned()).or_default();
        node.callable = true;
    }
    root
}

fn callable_node<'a>(root: &'a CallableCliPrefix, words: &[String]) -> Option<&'a CallableCliPrefix> {
    words.iter().try_fold(root, |node, word| node.children.get(word))
}

fn callable_children(node: &CallableCliPrefix) -> Vec<String> {
    node.children.keys().cloned().collect()
}

fn next_help_commands(prefix: &[String], children: &[String]) -> Vec<String> {
    children.iter().map(|child| {
        let mut command = prefix.to_vec();
        command.push(child.clone());
        format!("caduceus {} --help", command.join(" "))
    }).collect()
}

fn print_local_help(prefix: &[String], root: &CallableCliPrefix) -> bool {
    let [command] = prefix else { return false; };
    match command.as_str() {
        "carapace" => {
            use crate::protocol::profile_routes::{ACTIVE_PROFILE, PROFILES};
            println!("Inspect the compiled feature tree for a named profile.");
            println!("Usage: caduceus carapace <profile> --tree");
            println!("Profiles: {}", PROFILES.join(", "));
            println!("Example: caduceus carapace {ACTIVE_PROFILE} --tree");
            let runtime = ["appliance".to_owned(), "caduceus-carapace".to_owned()];
            if callable_node(root, &runtime).is_some() {
                println!("Runtime carapace: caduceus appliance caduceus-carapace --help");
            }
        }
        "serve" => {
            println!("Run the Caduceus HTTP actuator for this binary's profile.");
            println!("Usage: caduceus serve");
            println!("List this binary's callable commands without starting it: caduceus --help");
        }
        #[cfg(leaf_pid2)]
        verb if cli_staff::print_pid2_help(verb) => {}
        _ => return false,
    }
    true
}

fn print_callable_prefix_help(prefix: &[String], node: &CallableCliPrefix) {
    let command = if prefix.is_empty() { "caduceus".to_owned() } else { format!("caduceus {}", prefix.join(" ")) };
    println!("{command}");
    if let Some(namespace) = node.namespace {
        match crate::protocol::schema::intent_payload_fields(namespace) {
            Some(fields) if fields.is_empty() => println!("Payload: none"),
            Some(fields) => {
                let required = crate::protocol::schema::intent_required_payload(namespace).unwrap_or_default();
                let optional: Vec<&str> = fields.iter().map(String::as_str)
                    .filter(|field| !required.iter().any(|name| name == field)).collect();
                println!("Required: {}", if required.is_empty() { "none".to_owned() } else { required.join(", ") });
                println!("Optional: {}", if optional.is_empty() { "none".to_owned() } else { optional.join(", ") });
            },
            None => println!("Payload: none (intent seat absent)"),
        }
    }
    let children = callable_children(node);
    if !children.is_empty() {
        println!("Callable children: {}", children.join(", "));
        println!("Next: {}", next_help_commands(prefix, &children).join("; "));
    }
}

fn nearest_callable_child(word: &str, children: &[String]) -> Option<String> {
    let word: Vec<char> = word.chars().collect();
    let mut nearest = None;
    let mut best = 0.6_f64;
    for child in children {
        let chars: Vec<char> = child.chars().collect();
        let longest = word.len().max(chars.len());
        if longest == 0 || (word.len().abs_diff(chars.len()) as f64 / longest as f64) > 0.4 {
            continue;
        }
        let mut row: Vec<usize> = (0..=chars.len()).collect();
        for (index, a) in word.iter().enumerate() {
            let mut diagonal = row[0];
            row[0] = index + 1;
            for (column, b) in chars.iter().enumerate() {
                let above = row[column + 1];
                row[column + 1] = (above + 1).min(row[column] + 1).min(diagonal + usize::from(a != b));
                diagonal = above;
            }
        }
        let score = 1.0 - row[chars.len()] as f64 / longest as f64;
        if score >= 0.6 && (nearest.is_none() || score > best) {
            nearest = Some(child.clone());
            best = score;
        }
    }
    nearest
}

fn callable_refusal(args: &[String], reason: &str) -> i32 {
    let root = callable_cli_prefixes();
    let mut node = &root;
    let mut walked = Vec::new();
    for word in args {
        let Some(child) = node.children.get(word) else { break };
        node = child;
        walked.push(word.as_str());
    }
    let children = callable_children(node);
    let nearest = args.get(walked.len()).and_then(|word| nearest_callable_child(word, &children));
    let next_commands = if children.is_empty() {
        if walked.is_empty() {
            vec!["caduceus --help".to_owned()]
        } else {
            vec![format!("caduceus {} --help", walked.join(" "))]
        }
    } else {
        next_help_commands(&walked.iter().map(|word| (*word).to_owned()).collect::<Vec<_>>(), &children)
    };
    let noun = walked.first().copied().unwrap_or("cli");
    let verb = walked.last().copied().unwrap_or("front-door");
    let mut answer = cli_refusal(
        "caduceus-cli-prefix-unlit",
        noun,
        verb,
        args,
        &walked,
        args.get(walked.len()).map(|_| walked.len()),
        reason,
        "argument-walk",
        serde_json::json!({"children": children, "nearest": nearest, "next_commands": next_commands}),
    );
    answer["observed"]["offending_token"] = serde_json::json!(args.get(walked.len()));
    println!("{answer}");
    2
}

fn canonical_help_prefix(args: &[String]) -> Vec<String> {
    let mut canonical = args.to_vec();
    if canonical.first().is_some_and(|arg| arg == "cert") {
        if canonical.get(1).is_some_and(|arg| arg == "apply") {
            canonical[1] = "apply-nginx".into();
        }
    }
    canonical
}

fn help_request(args: &[String]) -> Option<i32> {
    let help_at = args.iter().take_while(|arg| arg.as_str() != "--").position(|arg| arg == "--help" || arg == "-h")?;
    if help_at == 0 {
        return Some(print_help());
    }
    let prefix = canonical_help_prefix(&args[..help_at]);
    let root = callable_cli_prefixes();
    let mut node = &root;
    let mut matched = 0usize;
    for word in &prefix {
        let Some(child) = node.children.get(word) else { break };
        node = child;
        matched += 1;
    }
    if matched > 0 {
        let prefix = &prefix[..matched];
        if !print_local_help(prefix, &root) {
            print_callable_prefix_help(prefix, node);
        }
        return Some(0);
    }
    Some(callable_refusal(&prefix, "unlit-prefix"))
}

fn callable_intermediate_refusal(args: &[String]) -> Option<i32> {
    if args.is_empty() { return None; }
    let root = callable_cli_prefixes();
    let node = callable_node(&root, args)?;
    if node.callable || node.children.is_empty() { return None; }
    let children = callable_children(node);
    let next_commands = next_help_commands(args, &children);
    let walked: Vec<&str> = args.iter().map(String::as_str).collect();
    let noun = walked.first().copied().unwrap_or("cli");
    let verb = walked.last().copied().unwrap_or("front-door");
    let answer = cli_refusal(
        "caduceus-cli-intermediate-needs-child",
        noun,
        verb,
        args,
        &walked,
        None,
        "intermediate",
        "argument-walk",
        serde_json::json!({"children": children, "nearest": serde_json::Value::Null, "next_commands": next_commands}),
    );
    println!("{answer}");
    Some(2)
}

fn print_help() -> i32 {
    let root = callable_cli_prefixes();
    let children = callable_children(&root);
    println!("caduceus {} — inspect and control this appliance", env!("CARGO_PKG_VERSION"));
    println!("Callable children: {}", children.join(", "));
    if let Some(child) = children.iter().find(|child| child.as_str() != "help") {
        println!("Try: caduceus {child} --help");
    }
    0
}
