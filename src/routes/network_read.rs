use crate::shared::paths;
use crate::shared::config;
use crate::error::CaduceusError;
use axum::response::Json;
use serde_json::{json, Value};
use std::cell::OnceCell;
use std::ffi::CStr;
use std::io::Read;
use std::path::Path;
use std::{env, fs, process::Command, time::{Duration, Instant}};

#[derive(Debug, Clone)]
struct NetworkProbe {
    openvpn_present: bool,
    openvpn_interface: Option<String>,
    openvpn_has_address: bool,
    port_forwarding_process_present: bool,
    tailscale_present: bool,
    tailscale_has_address: bool,
}

pub fn status_json() -> Result<Value, String> {
    let probe = probe_network();
    let ok = probe.openvpn_present
        && probe.openvpn_has_address
        && probe.port_forwarding_process_present
        && probe.tailscale_present
        && probe.tailscale_has_address;
    let first_missing_signal = first_missing_signal(&probe);
    Ok(json!({
        "schema": "caduceus.network.status.v1",
        "ok": ok,
        "openvpnPresent": probe.openvpn_present,
        "openvpnInterface": probe.openvpn_interface,
        "openvpnHasAddress": probe.openvpn_has_address,
        "portForwardingProcessPresent": probe.port_forwarding_process_present,
        "tailscalePresent": probe.tailscale_present,
        "tailscaleHasAddress": probe.tailscale_has_address,
        "firstMissingSignal": first_missing_signal
    }))
}

fn probe_network() -> NetworkProbe {
    let openvpn_interface = find_openvpn_interface();
    let tailscale_present = interface_present("tailscale0");
    let addresses = OnceCell::new();
    NetworkProbe {
        openvpn_present: openvpn_interface.is_some(),
        openvpn_has_address: openvpn_interface
            .as_deref()
            .map(|interface| interface_has_address(interface, &addresses))
            .unwrap_or(false),
        openvpn_interface,
        port_forwarding_process_present: process_cmdline_contains(b"port_forwarding.sh"),
        tailscale_present,
        tailscale_has_address: tailscale_present && interface_has_address("tailscale0", &addresses),
    }
}

fn first_missing_signal(probe: &NetworkProbe) -> &'static str {
    if !probe.openvpn_present {
        "caduceus-network-openvpn-interface-missing"
    } else if !probe.openvpn_has_address {
        "caduceus-network-openvpn-address-missing"
    } else if !probe.port_forwarding_process_present {
        "caduceus-network-port-forwarding-process-missing"
    } else if !probe.tailscale_present {
        "caduceus-network-tailscale-interface-missing"
    } else if !probe.tailscale_has_address {
        "caduceus-network-tailscale-address-missing"
    } else {
        "none"
    }
}

fn find_openvpn_interface() -> Option<String> {
    let net_root = config::path("sys/class/net");
    fs::read_dir(&net_root)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.filter_map(Result::ok))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .find(|name| name.starts_with("tun"))
}

fn interface_present(interface: &str) -> bool {
    config::path(&format!("sys/class/net/{interface}")).exists()
}

struct IfAddrs(*mut libc::ifaddrs);

impl IfAddrs {
    fn read() -> Option<Self> {
        let mut head = std::ptr::null_mut();
        // On success libc owns the linked storage until freeifaddrs.
        if unsafe { libc::getifaddrs(&mut head) } == 0 {
            Some(Self(head))
        } else {
            None
        }
    }

    fn has_ipv4(&self, interface: &str) -> bool {
        let mut next = self.0;
        // Only borrow nodes and their sockaddr/name pointers while the guard lives.
        while let Some(entry) = unsafe { next.as_ref() } {
            if !entry.ifa_addr.is_null()
                && !entry.ifa_name.is_null()
                && unsafe { (*entry.ifa_addr).sa_family } as libc::c_int == libc::AF_INET
                && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == interface.as_bytes()
            {
                return true;
            }
            next = entry.ifa_next;
        }
        false
    }
}

impl Drop for IfAddrs {
    fn drop(&mut self) {
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn interface_has_address(interface: &str, addresses: &OnceCell<Option<IfAddrs>>) -> bool {
    let fixture_addr = config::path(&format!("{}/{interface}.addr", paths::NETWORK_FIXTURE_DIR));
    if fixture_addr.exists() {
        return fs::read_to_string(fixture_addr)
            .map(|text| text.lines().any(|line| !line.trim().is_empty()))
            .unwrap_or(false);
    }

    if config::root() != Path::new("/") {
        return false;
    }

    // The old `inet ` predicate did not count IPv6-only interfaces.
    addresses.get_or_init(IfAddrs::read).as_ref().is_some_and(|list| list.has_ipv4(interface))
}

fn process_cmdline_contains(needle: &[u8]) -> bool {
    // This marker is ASCII without spaces, so NUL separators and invalid UTF-8
    // cannot create or mask a match. A comm name can truncate or omit the script.
    let mut bytes = Vec::new();
    let proc_root = config::path("proc");
    fs::read_dir(proc_root)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.filter_map(Result::ok))
        .filter_map(|entry| {
            entry.file_name().to_str().and_then(|name| {
                name.chars()
                    .all(|ch| ch.is_ascii_digit())
                    .then(|| entry.path())
            })
        })
        .any(|pid_path| {
            bytes.clear();
            fs::File::open(pid_path.join("cmdline"))
                .and_then(|mut file| file.read_to_end(&mut bytes))
                .is_ok()
                && bytes.windows(needle.len()).any(|window| window == needle)
        })
}

pub fn status() -> i32 {
    match status_json() {
        Ok(value) => {
            println!("schema=caduceus.network.status.v1");
            println!("openvpn_present={}", value["openvpnPresent"]);
            println!(
                "openvpn_interface={}",
                value["openvpnInterface"].as_str().unwrap_or("")
            );
            println!("openvpn_has_address={}", value["openvpnHasAddress"]);
            println!(
                "port_forwarding_process_present={}",
                value["portForwardingProcessPresent"]
            );
            println!("tailscale_present={}", value["tailscalePresent"]);
            println!("tailscale_has_address={}", value["tailscaleHasAddress"]);
            println!("ok={}", value["ok"]);
            println!(
                "first_missing_signal={}",
                value["firstMissingSignal"].as_str().unwrap_or("")
            );
            0
        }
        Err(err) => {
            eprintln!("caduceus-network-status-failed: {err}");
            1
        }
    }
}

// Fixed-band public read delegation for DHCP, DNS, and device roster data.
//
// This native band selects only admitted read actuators and never reads or
// mutates appliance network state itself.

pub(crate) const NOT_THE_GATEWAY: &str = "not-the-gateway";

pub(crate) fn is_not_the_gateway_refusal(value: &Value) -> bool {
    // A crossing failure (such as a stop mismatch) retains its old status.
    value.get("ok").and_then(Value::as_bool) == Some(false)
        && value.get("firstMissingSignal").and_then(Value::as_str) == Some(NOT_THE_GATEWAY)
        && value.get("doorSignal").is_none()
}

#[derive(Clone, Copy)]
pub struct ReadCommand {
    pub command: &'static str,
    pub actuator_id: &'static str,
    pub args: &'static [&'static str],
}

pub const COMMANDS: &[ReadCommand] = &[
    ReadCommand {
        command: "network dhcp status",
        actuator_id: "network.dhcp.status",
        args: &["status"],
    },
    ReadCommand {
        command: "network dhcp leases",
        actuator_id: "network.dhcp.leases",
        args: &["leases"],
    },
    ReadCommand {
        command: "network dhcp reservations list",
        actuator_id: "network.dhcp.reservations",
        args: &["reservations", "list"],
    },
    ReadCommand {
        command: crate::routes::native_kea_read::DOORWAYS_COMMAND,
        actuator_id: "network.dhcp.doorways",
        args: &["doorways", "list"],
    },
    ReadCommand {
        command: "network dhcp boundary show",
        actuator_id: "network.dhcp.boundary",
        args: &["boundary", "show"],
    },
    ReadCommand {
        command: "network dhcp statistics",
        actuator_id: "network.dhcp.statistics",
        args: &["statistics"],
    },
    ReadCommand {
        command: "network dhcp health",
        actuator_id: "network.dhcp.health",
        args: &["health"],
    },
    ReadCommand {
        command: "network dns status",
        actuator_id: "network.dns.status",
        args: &["status"],
    },
    ReadCommand {
        command: "network dns read",
        actuator_id: "network.dns.read",
        args: &["read"],
    },
    ReadCommand {
        command: "network dns resolver status",
        actuator_id: "network.dns.resolver.status",
        args: &["resolver", "status"],
    },
    ReadCommand {
        command: "network device list",
        actuator_id: "network.identity.device_list",
        args: &["list"],
    },
];

pub fn named(command: &str) -> Option<&'static ReadCommand> {
    COMMANDS
        .iter()
        .find(|candidate| candidate.command == command)
}

fn band_request(command: &ReadCommand) -> Result<&'static str, CaduceusError> {
    match command.actuator_id {
        "network.dhcp.status" => Ok("network/kea-dhcp/status-the-kea-dhcp4-server-unit-and-its-configuration-validity"),
        "network.dhcp.statistics" => Ok("network/kea-dhcp/read-the-pool-usage-statistics-of-kea-dhcp4"),
        "network.dhcp.health" => Ok("network/kea-dhcp/verify-the-health-of-the-kea-dhcp4-service-and-its-configuration"),
        "network.dhcp.boundary" => Ok("network/kea-dhcp/read-the-pool-boundary-of-the-kea-dhcp4-subnet"),
        "network.identity.device_list" => Ok("network/identity/device/list"),
        "network.dns.status" => Ok("network/unbound-dns-records/status-the-owned-local-dns-records-file-and-its-validation-state"),
        "network.dns.read" => Ok("network/unbound-dns-records/list-every-local-dns-record-with-where-it-is-declared"),
        "network.dns.resolver.status" => Ok("network/unbound-resolver/status-the-unbound-resolver-upstreams-dot-adblock-and-unit-state"),
        _ => {
            let message = format!("caduceus-network-read-band-unmapped:{}", command.command);
            Err(CaduceusError::bad_request("caduceus-network-read-band-unmapped")
                .with_wire_message(message))
        }
    }
}

pub fn invoke(command: &ReadCommand) -> Result<Value, CaduceusError> {
    invoke_with_origin(command).map(|(value, _)| value)
}

pub(crate) fn invoke_with_origin(command: &ReadCommand) -> Result<(Value, bool), CaduceusError> {
    if matches!(
        command.command,
        "network dhcp leases"
            | "network dhcp reservations list"
            | crate::routes::native_kea_read::DOORWAYS_COMMAND
    ) {
        return Ok((crate::routes::native_kea_read::response(command.command), false));
    }
    let payload = if let Some(configured) = env::var_os("CADUCEUS_NETWORK_READ_CMD") {
        let configured = configured
            .into_string()
            .map_err(|_| CaduceusError::bad_request("caduceus-network-read-command-invalid"))?;
        let parts = configured
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let (program, prefix) = parts
            .split_first()
            .ok_or_else(|| CaduceusError::bad_request("caduceus-network-read-command-empty"))?;
        let mut child = Command::new(program);
        child.args(prefix).args(command.args).env("CADUCEUS_STAFF_ACTUATOR_ID", command.actuator_id);
        let output = crate::shared::command::capture_sync(&mut child, None,
            Instant::now() + Duration::from_secs(30), 1024 * 1024, 64 * 1024)
            .map_err(|err| {
                let message = format!("caduceus-network-read-unavailable:{}:{err}", command.actuator_id);
                CaduceusError::unavailable("caduceus-network-read-unavailable")
                    .with_wire_message(message)
                    .caused_by(err)
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout.is_empty() {
            let message = format!(
                "caduceus-network-read-empty:{}:status={} stderr={}",
                command.actuator_id,
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            return Err(CaduceusError::unavailable("caduceus-network-read-empty")
                .with_wire_message(message));
        }
        let payload: Value = serde_json::from_str(&stdout).map_err(|source| {
            let message = format!("caduceus-network-read-invalid-json:{}:{source}", command.actuator_id);
            CaduceusError::bad_gateway("caduceus-network-read-invalid-json")
                .with_wire_message(message)
                .caused_by(source)
        })?;
        if !output.status.success() {
            let signal = payload
                .get("firstMissingSignal")
                .and_then(Value::as_str)
                .unwrap_or("caduceus-network-read-failed");
            return Err(CaduceusError::unavailable("caduceus-network-read-failed")
                .with_wire_message(format!("caduceus-network-read-failed:{}:{signal}", command.actuator_id)));
        }
        payload
    } else {
        let band = band_request(command)?;
        let receipt = crate::gate::snake::crossing_path_receipt(band, &json!({}))?;
        if !receipt.is_object() {
            return Err(CaduceusError::bad_gateway("caduceus-agathodaimon-refused"));
        }
        if !crate::gate::receipt_succeeded(&receipt) {
            return Ok((receipt, true));
        }
        receipt
    };
    if payload.get("ok") == Some(&json!(false)) {
        let signal = payload
            .get("firstMissingSignal")
            .and_then(Value::as_str)
            .unwrap_or("caduceus-network-read-failed");
        return Err(CaduceusError::unavailable("caduceus-network-read-failed")
            .with_wire_message(format!("caduceus-network-read-failed:{}:{signal}", command.actuator_id)));
    }
    Ok((json!({
        "schema": "caduceus.network.read.v1",
        "ok": true,
        "command": command.command,
        "actuatorId": command.actuator_id,
        "payload": payload,
        "firstMissingSignal": "none"
    }), false))
}

pub fn command(command: &ReadCommand) -> i32 {
    use crate::routes::native_kea_read::{LEASE_COMMAND, RESERVATION_COMMAND};

    match invoke_with_origin(command) {
        Ok((value, crossed_refusal)) => {
            if matches!(command.command, LEASE_COMMAND | RESERVATION_COMMAND)
                && is_not_the_gateway_refusal(&value)
            {
                // These two HTTP reads use the compact API error, not the native envelope.
                let (_, Json(body)) =
                    crate::gate::service_unavailable(command.command, NOT_THE_GATEWAY);
                println!("{}", json!(body));
                return 1;
            }
            let ok = if crossed_refusal {
                crate::gate::receipt_succeeded(&value)
            } else {
                value.get("ok").and_then(Value::as_bool).unwrap_or(true)
            };
            println!("{value}");
            if ok {
                0
            } else {
                1
            }
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}
