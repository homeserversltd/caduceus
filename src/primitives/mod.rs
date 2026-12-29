//! Enumerable C2 Rust serve primitive registry.

use crate::error::CaduceusError;

mod registry;
mod power_calibration;
mod tab_visibility_lkg;
mod receipt_adapters;
mod execute_uploads;
mod execute_ruyi_notifications;
mod execute_storage;
mod execute_network_admin;
mod execute_package_projector;
mod execute_core_reads;
mod execute_house_ca;
mod execute_vault_guests_portals;
mod execute_hermes;
mod execute_network_status;
mod execute_harmonia_update;
mod execute_config_attendance_logs;
mod execute_stats_pid2;

use self::registry::Domain;

// Names are concrete leaf operations, never generic router façades.
include!(concat!(env!("OUT_DIR"), "/rust_primitives.rs"));

pub(crate) fn install() {
    crate::gate::install_primitives(has_command, |name, envelope| {
        Box::pin(execute(name, envelope))
    });
}

fn has_command(name: &str) -> bool {
    let registered = registry::command(name).is_some();
    debug_assert!(
        !registered || RUST_PRIMITIVES.contains(&name),
        "native command {name} is missing from the declared primitive inventory"
    );
    registered
}

async fn execute(
    name: &str,
    envelope: &serde_json::Value,
) -> Result<serde_json::Value, CaduceusError> {
    let Some(command) = registry::command(name) else {
        return Err(CaduceusError::unavailable("caduceus-serve-rust-primitive-unavailable"));
    };
    match command.domain() {
        Domain::Uploads => execute_uploads::execute(name, command, envelope).await,
        Domain::RuyiNotifications => execute_ruyi_notifications::execute(name, command, envelope).await,
        Domain::Storage => execute_storage::execute(name, command, envelope).await,
        Domain::NetworkAdmin => execute_network_admin::execute(name, command, envelope).await,
        Domain::PackageProjector => execute_package_projector::execute(name, command, envelope).await,
        Domain::CoreReads => execute_core_reads::execute(name, command, envelope).await,
        Domain::HouseCa => execute_house_ca::execute(name, command, envelope).await,
        Domain::VaultGuestsPortals => execute_vault_guests_portals::execute(name, command, envelope).await,
        Domain::Hermes => execute_hermes::execute(name, command, envelope).await,
        Domain::NetworkStatus => execute_network_status::execute(name, command, envelope).await,
        Domain::HarmoniaUpdate => execute_harmonia_update::execute(name, command, envelope).await,
        Domain::ConfigAttendanceLogs => execute_config_attendance_logs::execute(name, command, envelope).await,
        Domain::StatsPid2 => execute_stats_pid2::execute(name, command, envelope).await,
        Domain::PowerCalibration => power_calibration::execute(command, envelope),
        Domain::TabVisibility => tab_visibility_lkg::execute(command, envelope),
    }
}
