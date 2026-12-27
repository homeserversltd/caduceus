//! Native maintenance for the Hyalos store.

use crate::shared::paths;
use crate::shared::hyalos;
use std::fs;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{interval, Duration};

pub fn start(mut stop: watch::Receiver<bool>) -> JoinHandle<()> {
    remove_remainders();
    tokio::spawn(async move {
        match tokio::task::spawn_blocking(hyalos::prepare_existing).await {
            Ok(Ok(())) => {}
            Ok(Err(signal)) => eprintln!("caduceus-hyalos-index-prepare-failed: {signal}"),
            Err(_) => eprintln!("caduceus-hyalos-index-prepare-failed: worker-failed"),
        }
        let mut ticker = interval(Duration::from_secs(15 * 60));
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stopping| *stopping) => break,
                _ = ticker.tick() => {},
            }
            maintenance_tick(&mut stop).await;
        }
    })
}

fn remove_remainder_tree(path: &Path) -> bool {
    let directory = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(directory) => directory,
        Err(error) if error.kind() == ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    let mut failed = false;
    let held_path = format!("/proc/self/fd/{}", directory.as_raw_fd());
    match fs::read_dir(held_path) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let result = match entry.file_type() {
                            Ok(kind) if kind.is_dir() => fs::remove_dir_all(entry.path()),
                            Ok(_) => fs::remove_file(entry.path()),
                            Err(error) => Err(error),
                        };
                        if let Err(error) = result {
                            failed |= error.kind() != ErrorKind::NotFound;
                        }
                    }
                    Err(error) => failed |= error.kind() != ErrorKind::NotFound,
                }
            }
        }
        Err(error) => failed |= error.kind() != ErrorKind::NotFound,
    }
    if let Err(error) = fs::remove_dir(path) {
        failed |= error.kind() != ErrorKind::NotFound;
    }
    failed
}

fn remove_remainders() {
    // Remainders: /var/lib/caduceus/backups and receipts/log-maintenance-<n>-<n>.json.
    let mut failed = remove_remainder_tree(&crate::shared::config::path(paths::CADUCEUS_BACKUPS));
    match fs::read_dir(crate::shared::config::path(paths::CADUCEUS_RECEIPTS)) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(_) => {
                        failed = true;
                        continue;
                    }
                };
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some(numbers) = name.strip_prefix("log-maintenance-").and_then(|s| s.strip_suffix(".json")) else { continue };
                let Some((first, second)) = numbers.split_once('-') else { continue };
                if first.is_empty() || second.is_empty()
                    || !first.bytes().all(|b| b.is_ascii_digit())
                    || !second.bytes().all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                match entry.file_type() {
                    Ok(kind) if kind.is_file() => {
                        if let Err(error) = fs::remove_file(entry.path()) {
                            failed |= error.kind() != ErrorKind::NotFound;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => failed |= error.kind() != ErrorKind::NotFound,
                }
            }
        }
        Err(error) => failed |= error.kind() != ErrorKind::NotFound,
    }
    if failed {
        eprintln!("caduceus-remainder-removal-failed");
    }
}

async fn maintenance_tick(stop: &mut watch::Receiver<bool>) {
    let pruned = hyalos::prune_expired(stop).await;
    let checkpoint = !*stop.borrow() && stop.has_changed().is_ok();
    let report = tokio::task::spawn_blocking(move || {
        let mut errors = Vec::new();
        match pruned {
            Ok(0) => {}
            Ok(deleted) => {
                if let Err(error) = hyalos::record_prune(deleted, 0) {
                    errors.push(format!("maintenance log: {error}"));
                }
            }
            Err(error) => errors.push(format!("hyalos-prune: {error}")),
        }
        if checkpoint {
            if let Err(error) = hyalos::checkpoint_wal_if_large(512 * 1024) {
                errors.push(format!("hyalos-checkpoint: {error}"));
            }
        }
        errors
    }).await;
    match report {
        Ok(errors) if errors.is_empty() => {},
        Ok(errors) => eprintln!("caduceus-maintenance-tick-failed: {}", bounded_error(&errors.join("; "))),
        Err(error) => eprintln!("caduceus-maintenance-tick-failed: {}", bounded_error(&error.to_string())),
    }
}

fn bounded_error(error: &str) -> String {
    error.chars().take(240).collect()
}
