//! Frozen TX-05 state reader copied from the experimental baseline source.
//! Source: agentnht/doh-health-monitor@872b80369371854c086db3e791f40fa4fe92dc91
//! Keep this independent of the historical Git commit and GitHub Actions artifacts.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const STATE_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstalledState {
    installed_build_id: String,
    release_id: String,
    config_generation: String,
    satellites_build_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ServiceState {
    bot: bool,
    broker: bool,
    cleanup_timer: bool,
    backup_timer: bool,
    bot_n_restarts: Option<u64>,
    broker_n_restarts: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UpdateState {
    status: String,
    phase: String,
    previous_build_id: String,
    previous_release_id: String,
    previous_config_generation: String,
    previous_satellites_build_id: Option<String>,
    target_build_id: String,
    target_release_id: String,
    target_config_generation: String,
    services: ServiceState,
    config_backup: Option<String>,
    rollback_attempted: bool,
}

// Kept byte-for-byte equivalent in behavior to the historical transaction
// module's bounded, no-follow JSON reader.
fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, limit: usize) -> Result<T, String> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspect {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(format!(
            "{} must be a regular file within the size limit",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{} exceeds the size limit", path.display()));
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn read_installed_state(data_dir: &Path) -> Result<Option<InstalledState>, String> {
    let path = data_dir.join("installed-state.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_json(&path, STATE_LIMIT).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("inspect installed state: {error}")),
    }
}

fn read_update_state(data_dir: &Path) -> Result<Option<UpdateState>, String> {
    let path = data_dir.join("update-state.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_json(&path, STATE_LIMIT).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("inspect update state: {error}")),
    }
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(command) = args.next() else {
        eprintln!("usage: tx05-baseline-reader tx05-read-state <data-dir>");
        std::process::exit(2);
    };
    let Some(directory) = args.next() else {
        eprintln!("usage: tx05-baseline-reader tx05-read-state <data-dir>");
        std::process::exit(2);
    };
    if command != "tx05-read-state" || args.next().is_some() {
        eprintln!("usage: tx05-baseline-reader tx05-read-state <data-dir>");
        std::process::exit(2);
    }

    let directory = std::path::PathBuf::from(directory);
    let result = (|| {
        let installed = read_installed_state(&directory)?
            .ok_or("baseline reader found no installed-state.json")?;
        let update =
            read_update_state(&directory)?.ok_or("baseline reader found no update-state.json")?;
        // Serialize the decoded frozen structs, not raw input JSON. This makes
        // successful output evidence that the baseline schema accepted both files.
        serde_json::to_string(&serde_json::json!({
            "installed": installed,
            "update": update
        }))
        .map_err(|error| format!("serialize baseline state: {error}"))
    })();

    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("baseline state read failed: {error}");
            std::process::exit(1);
        }
    }
}

// Compile-time field-use assertions: keep the frozen contract fields explicit
// and prevent accidental removal while still allowing JSON serialization above.
#[allow(dead_code)]
fn _frozen_contract_fields(
    installed: &InstalledState,
    service: &ServiceState,
    update: &UpdateState,
) {
    let _ = (
        &installed.installed_build_id,
        &installed.release_id,
        &installed.config_generation,
        &installed.satellites_build_id,
        service.bot,
        service.broker,
        service.cleanup_timer,
        service.backup_timer,
        service.bot_n_restarts,
        service.broker_n_restarts,
        &update.status,
        &update.phase,
        &update.previous_build_id,
        &update.previous_release_id,
        &update.previous_config_generation,
        &update.previous_satellites_build_id,
        &update.target_build_id,
        &update.target_release_id,
        &update.target_config_generation,
        &update.services,
        &update.config_backup,
        update.rollback_attempted,
    );
}
