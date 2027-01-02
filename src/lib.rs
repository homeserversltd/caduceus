pub mod error;
mod gate;
mod primitives;
mod protocol;
mod routes;
#[cfg(leaf_ruyi)]
mod ruyi;
mod shared;
mod stats;
#[cfg(leaf_pid2)]
mod pid2;
mod cli;

/// Start the composed Caduceus application.
pub fn run<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    primitives::install();
    #[cfg(leaf_notifications)]
    gate::notifications::install_hooks(gate::notifications::NotificationHooks {
        gateway_resolve: ruyi::gateway::resolve,
        gateway_get_json: |target, path, budget| Box::pin(ruyi::gateway::get_json(target, path, budget)),
        roster_projection: || Box::pin(async {
            ruyi::list_roster(false, false).await.map(|body| body.notification_projection()).map_err(|_| ())
        }),
        status_json_with_timeout: |timeout| routes::issue_certificate::status_json_with_timeout(timeout)
            .map_err(|error| error.wire_message().to_owned()),
        portal_owned_admit_receipt: routes::issue_certificate::portal_owned_admit_receipt,
        portal_retire_receipt: routes::issue_certificate::portal_retire_receipt,
    });
    gate::install_runtime_effects(gate::RuntimeEffects {
        post_refresh: |target| match target {
            "harmonia_posture" => routes::harmonia_posture::refresh_now(),
            "hermes_assistant" => stats::hermes_assistant::refresh_now(),
            "stats_tailscale" => { let _ = stats::poke(stats::IndicatorBlock::Tailscale); }
            "stats_services" => { let _ = stats::poke(stats::IndicatorBlock::Services); }
            "disk_census" => {
                #[cfg(leaf_storage_disk_census)]
                stats::disk_census::request_refresh();
            }
            "nas_drives" => stats::nas_drives::request_refresh(),
            _ => {}
        },
        #[cfg(leaf_storage_disk_census)]
        refresh_disk_census: stats::disk_census::request_refresh,
        #[cfg(leaf_storage_nas_role_swap)]
        refresh_nas_drives: stats::nas_drives::request_refresh,
        #[cfg(leaf_pid2)]
        pid2: gate::Pid2Effects {
            register_routes: routes::register_selected,
            notify: pid2::events::notify,
            hold: |id, swap| {
                if swap { pid2::hold_from_swap_typed(id) } else { pid2::hold_typed(id) }
                    .map_err(String::from)
            },
            release: |id, swap| {
                if swap { pid2::release_from_swap_typed(id) } else { pid2::release_typed(id) }
                    .map_err(String::from)
            },
            quiesce: |id, deadline| pid2::solver::quiesce_held_typed(id, deadline).map_err(String::from),
            pause_for_swap: |id| pid2::schedule::pause_for_swap_typed(id).map_err(String::from),
            swap_lease: || pid2::swap_lease_typed().map_err(String::from),
        },
    });
    #[cfg(all(leaf_pid2, leaf_storage_backup_pair, leaf_ruyi))]
    pid2::schedule::install_conductor(pid2::schedule::ConductorPorts {
        pairs: routes::leaf_storage_backup_pair::conductor_pairs,
        pull: |mac, inlet, deadline| Box::pin(routes::leaf_storage_backup_pair::conduct_pull(mac, inlet, deadline)),
        road_post: |request| Box::pin(routes::leaf_ruyi::road::post_value(request)),
    });
    #[cfg(all(leaf_pid2, any(
        leaf_xenia_validate,
        leaf_xenia_admit,
        leaf_xenia__colon_id_observe,
        leaf_xenia__colon_id_run,
        leaf_xenia_remove,
        leaf_xenia_status,
        leaf_xenia_status__colon_id
    )))]
    pid2::xenia_reads::install(pid2::xenia_reads::XeniaReads {
        blob_guest_units: || routes::xenia_support::store::blob_guest_units().map_err(|error| error.message),
        has_blob_guest: routes::xenia_support::store::has_blob_guest,
    });
    cli::run(args)
}
