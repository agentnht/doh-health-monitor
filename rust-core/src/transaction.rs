//! Build identity, config generation and crash-safe update transaction gate.
//! The gate runs before any DNS, HTTP or scheduler worker is started.
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MANIFEST_LIMIT: usize = 256 * 1024;
const STATE_LIMIT: usize = 64 * 1024;
const CONFIG_LIMIT: usize = 2 * 1024 * 1024;
const SNAPSHOT_MANIFEST_LIMIT: usize = 16 * 1024 * 1024;

fn update_event_message(event: &str, details: &str) -> String {
    format!("event={event} {details}")
}

fn log_update_event(event: &str, details: &str) {
    crate::logging::emit(
        "INFO",
        format_args!("{}", update_event_message(event, details)),
    );
}
const LAST_GOOD_ROOT: &str = "/var/lib/doh-health-monitor/last-good";
const HOST_LIBEXEC: &str = "/usr/local/libexec/doh-health-monitor";
const REGISTRATION_FILE: &str = "/var/lib/doh-health-monitor/telegram-bot-registration.json";
const UNIT_DIR: &str = "/etc/systemd/system";
const UNITS: [&str; 7] = [
    "doh-health-monitor-telegram-bot.service",
    "doh-health-monitor-management-broker.service",
    "doh-health-monitor-telegram-bot-cleanup.service",
    "doh-health-monitor-telegram-bot-cleanup.timer",
    "doh-health-monitor-panel-autostart.service",
    "doh-health-monitor-backup.service",
    "doh-health-monitor-backup.timer",
];
const MANAGED_SERVICES: [&str; 4] = [
    "doh-health-monitor-telegram-bot.service",
    "doh-health-monitor-management-broker.service",
    "doh-health-monitor-telegram-bot-cleanup.timer",
    "doh-health-monitor-backup.timer",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildManifest {
    format_version: u32,
    build_id: String,
    release_id: String,
    config_generation: String,
    satellites: Vec<SatelliteArtifact>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SatelliteArtifact {
    name: String,
    scope: String,
    source: String,
    target: String,
    sha256: String,
    mode: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SnapshotIntegrityManifest {
    format_version: u32,
    entries: Vec<SnapshotIntegrityEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SnapshotIntegrityEntry {
    path: String,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    sha256: Option<String>,
}

// These JSON payloads are the frozen v1 on-disk contract. Previous supported
// binaries deserialize them with deny_unknown_fields, so adding fields here
// would make rollback unable to read state written by a newer binary. Evolve
// state through a separate, explicitly versioned file while keeping these
// legacy payloads byte-shape compatible.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledState {
    installed_build_id: String,
    release_id: String,
    config_generation: String,
    satellites_build_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceState {
    bot: bool,
    broker: bool,
    cleanup_timer: bool,
    backup_timer: bool,
    bot_n_restarts: Option<u64>,
    broker_n_restarts: Option<u64>,
}

impl ServiceState {
    fn active_units(&self) -> Vec<&'static str> {
        let mut units = Vec::new();
        if self.broker {
            units.push(MANAGED_SERVICES[1]);
        }
        if self.cleanup_timer {
            units.push(MANAGED_SERVICES[2]);
        }
        if self.backup_timer {
            units.push(MANAGED_SERVICES[3]);
        }
        if self.bot {
            units.push(MANAGED_SERVICES[0]);
        }
        units
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupGate {
    Continue { update_pending: bool },
    RolledBack { executable: PathBuf },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartupGatePendingAction {
    RetryReadiness,
    Rollback,
}

fn startup_gate_pending_action(
    data_dir: &Path,
    state: &UpdateState,
) -> Result<Option<StartupGatePendingAction>, String> {
    if claim_readiness_retry(data_dir, state)? {
        return Ok(Some(StartupGatePendingAction::RetryReadiness));
    }
    if update_is_pending(state) {
        return Ok(Some(StartupGatePendingAction::Rollback));
    }
    Ok(None)
}

pub fn validate_data_directory(path: &Path) -> Result<(), String> {
    require_root_directory(path).map(|_| ())
}

fn require_root_directory(path: &Path) -> Result<fs::Metadata, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect directory {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
    {
        return Err(format!(
            "{} must be a root:root real directory",
            path.display()
        ));
    }
    Ok(metadata)
}

fn plugin_root() -> Result<PathBuf, String> {
    let executable =
        std::env::current_exe().map_err(|error| format!("resolve plugin executable: {error}"))?;
    let bin = executable
        .parent()
        .ok_or("plugin executable has no parent directory")?;
    let root = bin
        .parent()
        .ok_or("plugin bin directory has no plugin root")?;
    let metadata = fs::symlink_metadata(root)
        .map_err(|error| format!("inspect plugin root {}: {error}", root.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
    {
        return Err("plugin root must be a root:root real directory".into());
    }
    Ok(root.to_path_buf())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, limit: usize) -> Result<T, String> {
    let mut options = fs::OpenOptions::new();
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
fn atomic_write(path: &Path, bytes: &[u8], mode: u32, limit: usize) -> Result<(), String> {
    if bytes.len() > limit {
        return Err(format!("{} exceeds the {limit}-byte limit", path.display()));
    }
    let parent = path.parent().ok_or("atomic file path has no parent")?;
    // The daemon validates the plugin data directory as root:root before any
    // transaction work. Keep this primitive usable by unprivileged unit tests,
    // while still rejecting symlinks and directories not owned by its caller.
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|error| format!("inspect atomic-write parent {}: {error}", parent.display()))?;
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.gid() != unsafe { libc::getegid() }
    {
        return Err(format!(
            "atomic-write parent {} must be a real directory owned by the current process",
            parent.display()
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "refusing to replace non-regular file {}",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect {}: {error}", path.display())),
    }
    let temporary = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(&temporary)
        .map_err(|error| format!("create {}: {error}", temporary.display()))?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(format!("write {}: {error}", temporary.display()));
    }
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("publish {}: {error}", path.display()));
    }
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync {}: {error}", parent.display()))?;
    Ok(())
}

fn write_json<T: Serialize>(path: &Path, value: &T, limit: usize) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("serialize {}: {error}", path.display()))?;
    bytes.push(b'\n');
    atomic_write(path, &bytes, 0o600, limit)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{} must be a regular file", path.display()));
    }
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok(digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn valid_relative_path(raw: &str) -> bool {
    let path = Path::new(raw);
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

fn packaged_file(root: &Path, relative: &str) -> Result<PathBuf, String> {
    if !valid_relative_path(relative) {
        return Err(format!("unsafe packaged source path {relative:?}"));
    }
    let mut current = root.to_path_buf();
    let components = Path::new(relative).components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .map_err(|error| format!("inspect packaged source {}: {error}", current.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "packaged source path contains symlink {}",
                current.display()
            ));
        }
        let is_last = index + 1 == components.len();
        if (is_last && !metadata.is_file()) || (!is_last && !metadata.is_dir()) {
            return Err(format!(
                "invalid packaged source component {}",
                current.display()
            ));
        }
    }
    Ok(current)
}

fn validate_manifest(root: &Path) -> Result<BuildManifest, String> {
    let manifest: BuildManifest = read_json(&root.join("build-manifest.json"), MANIFEST_LIMIT)?;
    if manifest.format_version != 1
        || manifest.build_id.is_empty()
        || manifest.build_id.len() > 160
        || !manifest
            .build_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        || manifest.release_id.is_empty()
        || !matches!(manifest.config_generation.as_str(), "1" | "1.1")
        || manifest.satellites.len() != 5
    {
        return Err("build-manifest.json has invalid identity or unsupported schema".into());
    }
    let expected_artifacts = [
        (
            "telegram-bot",
            "telegram",
            "bin/doh-health-monitor-telegram-bot",
            "/usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot",
        ),
        (
            "management-broker",
            "telegram",
            "bin/doh-health-monitor-management-broker",
            "/usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker",
        ),
        (
            "plugin-management",
            "telegram",
            "scripts/plugin-management.sh",
            "/usr/local/libexec/doh-health-monitor/plugin-management.sh",
        ),
        (
            "telegram-cleanup",
            "telegram",
            "scripts/telegram-bot-cleanup.sh",
            "/usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh",
        ),
        (
            "plugin-backup",
            "always",
            "scripts/plugin-backup.sh",
            "/usr/local/libexec/doh-health-monitor/plugin-backup.sh",
        ),
    ];
    for (name, scope, source, target) in expected_artifacts {
        if !manifest.satellites.iter().any(|artifact| {
            artifact.name == name
                && artifact.scope == scope
                && artifact.source == source
                && artifact.target == target
        }) {
            return Err(format!(
                "build manifest is missing or changes required artifact {name}"
            ));
        }
    }
    let mut names = std::collections::BTreeSet::new();
    let mut targets = std::collections::BTreeSet::new();
    for artifact in &manifest.satellites {
        if artifact.name.is_empty()
            || !matches!(artifact.scope.as_str(), "always" | "telegram")
            || !names.insert(artifact.name.clone())
            || !valid_relative_path(&artifact.source)
            || !artifact.target.starts_with(&format!("{HOST_LIBEXEC}/"))
            || !valid_relative_path(
                artifact
                    .target
                    .strip_prefix(&format!("{HOST_LIBEXEC}/"))
                    .unwrap_or(""),
            )
            || !targets.insert(artifact.target.clone())
            || artifact.sha256.len() != 64
            || !artifact.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || artifact.mode != 0o755
        {
            return Err(format!(
                "invalid satellite manifest entry {:?}",
                artifact.name
            ));
        }
        let source = packaged_file(root, &artifact.source)?;
        if sha256_file(&source)? != artifact.sha256 {
            return Err(format!(
                "SHA-256 mismatch for packaged satellite {}",
                artifact.name
            ));
        }
    }
    let schema: serde_json::Value = read_json(&root.join("config-schema.json"), MANIFEST_LIMIT)?;
    if schema
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
        || schema
            .get("current_generation")
            .and_then(serde_json::Value::as_str)
            != Some(manifest.config_generation.as_str())
    {
        return Err("config-schema.json does not describe the build manifest generation".into());
    }
    Ok(manifest)
}

fn config_generation(raw: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|error| format!("parse config.json: {error}"))?;
    let object = value
        .as_object()
        .ok_or("config.json root must be an object")?;
    match object.get("config_generation") {
        None => Ok("1".into()),
        Some(serde_json::Value::String(generation))
            if matches!(generation.as_str(), "1" | "1.1") =>
        {
            Ok(generation.clone())
        }
        _ => Err("config.json has an unsupported config_generation".into()),
    }
}

fn prepare_config_migration(
    data_dir: &Path,
    target_generation: &str,
) -> Result<Option<String>, String> {
    let config_path = data_dir.join("config.json");
    let raw = crate::config_sources::read_regular_text(&config_path, CONFIG_LIMIT)?;
    let source_generation = config_generation(&raw)?;
    if source_generation == target_generation {
        crate::config::Config::from_json(&raw)?;
        return Ok(None);
    }
    if source_generation != "1" || target_generation != "1.1" {
        return Err(format!(
            "no supported config migration from generation {source_generation} to {target_generation}"
        ));
    }
    let backup_name = "config.json.gen-1.bak";
    atomic_write(
        &data_dir.join(backup_name),
        raw.as_bytes(),
        0o600,
        CONFIG_LIMIT,
    )?;
    Ok(Some(backup_name.into()))
}

fn apply_config_migration(data_dir: &Path, target_generation: &str) -> Result<(), String> {
    let config_path = data_dir.join("config.json");
    let raw = crate::config_sources::read_regular_text(&config_path, CONFIG_LIMIT)?;
    let source_generation = config_generation(&raw)?;
    if source_generation == target_generation {
        crate::config::Config::from_json(&raw)?;
        return Ok(());
    }
    if source_generation != "1" || target_generation != "1.1" {
        return Err(format!(
            "no supported config migration from generation {source_generation} to {target_generation}"
        ));
    }
    let mut value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| format!("parse config.json for migration: {error}"))?;
    let object = value
        .as_object_mut()
        .ok_or("config.json root must be an object")?;
    // The synthetic generation-1 compatibility contract predates the explicit
    // initialized flag. Preserve the effective state represented by its fixture:
    // both configured DNS listeners mean initialized; no listeners mean fresh.
    // This is a forward-looking compatibility model, not evidence of a deployed
    // Rust generation-1 release. Never override an explicitly stored value.
    if !object.contains_key("initialized") {
        let has_dns_listener = |key: &str| {
            object
                .get(key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|address| !address.trim().is_empty())
        };
        let initialized = has_dns_listener("dns_listen_udp") && has_dns_listener("dns_listen_tcp");
        object.insert("initialized".into(), serde_json::Value::Bool(initialized));
    }
    object.insert(
        "config_generation".into(),
        serde_json::Value::String("1.1".into()),
    );
    let mut migrated = serde_json::to_vec_pretty(&value)
        .map_err(|error| format!("serialize migrated config: {error}"))?;
    migrated.push(b'\n');
    let migrated_text = std::str::from_utf8(&migrated)
        .map_err(|error| format!("migrated config is not UTF-8: {error}"))?;
    crate::config::Config::from_json(migrated_text)
        .map_err(|error| format!("validate migrated config: {error}"))?;
    atomic_write(&config_path, &migrated, 0o600, CONFIG_LIMIT)
}
const SYSTEMCTL_PATHS: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];
const SYSTEMCTL_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const SYSTEMCTL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

fn systemctl_path() -> Option<&'static str> {
    SYSTEMCTL_PATHS.iter().copied().find(|path| {
        fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

fn run_systemctl_with_path(
    executable: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let command = args.join(" ");
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("execute systemctl {command}: {error}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "systemctl {command} timed out after {} seconds",
                    timeout.as_secs_f64()
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait for systemctl {command}: {error}"));
            }
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("collect systemctl {command} output: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "systemctl {command} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn run_systemctl(args: &[&str]) -> Result<String, String> {
    let executable = systemctl_path().ok_or_else(|| {
        "systemctl is unavailable at /usr/bin/systemctl or /bin/systemctl".to_owned()
    })?;
    run_systemctl_with_path(Path::new(executable), args, SYSTEMCTL_COMMAND_TIMEOUT)
}

fn systemctl_available() -> bool {
    systemctl_path().is_some_and(|path| {
        run_systemctl_with_path(Path::new(path), &["--version"], SYSTEMCTL_PROBE_TIMEOUT).is_ok()
    })
}

fn unit_file_exists(unit: &str) -> bool {
    Path::new(UNIT_DIR).join(unit).is_file()
}

fn service_is_active(unit: &str) -> bool {
    run_systemctl(&["is-active", "--quiet", unit]).is_ok()
}

fn service_restart_count(unit: &str) -> Option<u64> {
    run_systemctl(&["show", "--property=NRestarts", "--value", unit])
        .ok()?
        .parse()
        .ok()
}

fn ensure_no_restart_growth(unit: &str, before: Option<u64>) -> Result<(), String> {
    let before =
        before.ok_or_else(|| format!("could not capture {unit} NRestarts before update"))?;
    let after = service_restart_count(unit)
        .ok_or_else(|| format!("could not read {unit} NRestarts after update"))?;
    if after > before {
        return Err(format!(
            "{unit} restarted automatically during the update (NRestarts {before} -> {after})"
        ));
    }
    Ok(())
}

fn capture_services() -> ServiceState {
    ServiceState {
        bot: service_is_active(MANAGED_SERVICES[0]),
        broker: service_is_active(MANAGED_SERVICES[1]),
        cleanup_timer: service_is_active(MANAGED_SERVICES[2]),
        backup_timer: service_is_active(MANAGED_SERVICES[3]),
        bot_n_restarts: service_restart_count(MANAGED_SERVICES[0]),
        broker_n_restarts: service_restart_count(MANAGED_SERVICES[1]),
    }
}

fn wait_for_oneshot_idle(unit: &str, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while service_is_active(unit) {
        if Instant::now() >= deadline {
            return Err(format!(
                "{unit} did not finish within {} seconds",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    log_update_event("UPDATE_ONESHOT_IDLE", &format!("unit={unit}"));
    Ok(())
}

fn stop_update_services(services: &ServiceState) -> Result<(), String> {
    let any_managed_unit = MANAGED_SERVICES.iter().any(|unit| unit_file_exists(unit));
    if !any_managed_unit {
        return Ok(());
    }
    if !systemctl_available() {
        return Err("systemd units exist but systemctl is unavailable".into());
    }
    if services.cleanup_timer {
        run_systemctl(&["stop", MANAGED_SERVICES[2]])?;
    }
    if services.backup_timer {
        run_systemctl(&["stop", MANAGED_SERVICES[3]])?;
    }
    if unit_file_exists("doh-health-monitor-telegram-bot-cleanup.service") {
        wait_for_oneshot_idle(
            "doh-health-monitor-telegram-bot-cleanup.service",
            Duration::from_secs(60),
        )?;
    }
    if unit_file_exists("doh-health-monitor-backup.service") {
        wait_for_oneshot_idle(
            "doh-health-monitor-backup.service",
            Duration::from_secs(300),
        )?;
    }
    let mut stop = Vec::new();
    if services.bot {
        stop.push(MANAGED_SERVICES[0]);
    }
    if services.broker {
        stop.push(MANAGED_SERVICES[1]);
    }
    if !stop.is_empty() {
        let mut args = vec!["stop"];
        args.extend(stop);
        run_systemctl(&args)?;
    }
    for unit in services.active_units() {
        if service_is_active(unit) {
            return Err(format!("{} remained active after systemctl stop", unit));
        }
    }
    Ok(())
}

fn start_services(services: &ServiceState) -> Result<(), String> {
    let units = services.active_units();
    if units.is_empty() {
        return Ok(());
    }
    if !systemctl_available() {
        return Err("cannot restore active Telegram services: systemctl is unavailable".into());
    }
    let mut args = vec!["start"];
    args.extend(units.iter().copied());
    run_systemctl(&args)?;
    for unit in units.iter().copied() {
        if !service_is_active(unit) {
            return Err(format!("{} did not become active", unit));
        }
    }
    if services.bot {
        ensure_no_restart_growth(MANAGED_SERVICES[0], services.bot_n_restarts)?;
    }
    if services.broker {
        ensure_no_restart_growth(MANAGED_SERVICES[1], services.broker_n_restarts)?;
    }
    Ok(())
}

fn copy_regular_file(source: &Path, destination: &Path, mode: u32) -> Result<(), String> {
    copy_regular_file_with_owner(source, destination, mode, true)
}

fn copy_regular_file_with_owner(
    source: &Path,
    destination: &Path,
    mode: u32,
    require_root_owner: bool,
) -> Result<(), String> {
    let mut input_options = fs::OpenOptions::new();
    input_options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut input = input_options
        .open(source)
        .map_err(|error| format!("open {}: {error}", source.display()))?;
    let metadata = input
        .metadata()
        .map_err(|error| format!("inspect {}: {error}", source.display()))?;
    if !metadata.is_file()
        || (require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0))
        || (!require_root_owner
            && (metadata.uid() != unsafe { libc::geteuid() }
                || metadata.gid() != unsafe { libc::getegid() }))
    {
        return Err(format!(
            "{} has an unsafe owner or is not a regular file",
            source.display()
        ));
    }
    let parent = destination.parent().ok_or("destination has no parent")?;
    fs::create_dir_all(parent).map_err(|error| format!("create {}: {error}", parent.display()))?;
    require_plugin_directory(parent, require_root_owner)?;
    match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {}
        Ok(_) => {
            return Err(format!(
                "destination {} is not a regular file",
                destination.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect {}: {error}", destination.display())),
    }
    let temporary = parent.join(format!(
        ".{}.{}.{}.tmp",
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("artifact"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|error| format!("create {}: {error}", temporary.display()))?;
    let result = std::io::copy(&mut input, &mut output)
        .and_then(|_| output.sync_all())
        .map_err(|error| format!("copy {}: {error}", source.display()));
    drop(output);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Err(error) = fs::set_permissions(&temporary, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("chmod {}: {error}", temporary.display()));
    }
    if require_root_owner
        && unsafe {
            libc::chown(
                std::ffi::CString::new(temporary.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0,
                0,
            )
        } != 0
    {
        let error = std::io::Error::last_os_error();
        let _ = fs::remove_file(&temporary);
        return Err(format!("chown {}: {error}", temporary.display()));
    }
    fs::File::open(&temporary)
        .and_then(|file| file.sync_all())
        .map_err(|error| format!("sync {}: {error}", temporary.display()))?;
    if let Err(error) = fs::rename(&temporary, destination) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("install {}: {error}", destination.display()));
    }
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync {}: {error}", parent.display()))?;
    Ok(())
}

fn install_satellites_with_paths(
    root: &Path,
    manifest: &BuildManifest,
    registration: &Path,
    host_libexec: &Path,
) -> Result<bool, String> {
    let telegram_registered = match fs::symlink_metadata(registration) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.uid() != 0
                || metadata.gid() != 0 =>
        {
            return Err("Telegram registration must be a root:root regular file".into());
        }
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(format!("inspect Telegram registration: {error}"));
        }
    };

    let mut installed_any = false;
    for artifact in &manifest.satellites {
        if artifact.scope == "telegram" && !telegram_registered {
            continue;
        }
        let source = packaged_file(root, &artifact.source)?;
        let relative_target = artifact
            .target
            .strip_prefix(&format!("{HOST_LIBEXEC}/"))
            .ok_or("satellite target is outside the managed host libexec directory")?;
        let target = host_libexec.join(relative_target);
        copy_regular_file(&source, &target, artifact.mode)?;
        let installed_hash = sha256_file(&target)?;
        if installed_hash != artifact.sha256 {
            return Err(format!(
                "installed SHA-256 mismatch for satellite {}",
                artifact.name
            ));
        }
        installed_any = true;
    }
    Ok(installed_any)
}

fn copy_tree(source: &Path, destination: &Path, skip_runtime_data: bool) -> Result<(), String> {
    copy_tree_with_owner(source, destination, skip_runtime_data, true)
}

fn copy_tree_with_owner(
    source: &Path,
    destination: &Path,
    skip_runtime_data: bool,
    require_root_owner: bool,
) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|error| format!("inspect {}: {error}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{} must be a real directory", source.display()));
    }
    fs::create_dir_all(destination)
        .map_err(|error| format!("create {}: {error}", destination.display()))?;
    let directory_mode = metadata.permissions().mode() & 0o777;
    fs::set_permissions(destination, fs::Permissions::from_mode(directory_mode))
        .map_err(|error| format!("set permissions on {}: {error}", destination.display()))?;
    for entry in
        fs::read_dir(source).map_err(|error| format!("list {}: {error}", source.display()))?
    {
        let entry = entry.map_err(|error| format!("read directory entry: {error}"))?;
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if skip_runtime_data && matches!(name_text.as_ref(), "data" | "backup" | "plugin.log") {
            continue;
        }
        let from = entry.path();
        let to = destination.join(&name);
        let item_meta = fs::symlink_metadata(&from)
            .map_err(|error| format!("inspect {}: {error}", from.display()))?;
        if item_meta.file_type().is_symlink() {
            return Err(format!("refusing to snapshot symlink {}", from.display()));
        }
        if item_meta.is_dir() {
            copy_tree_with_owner(&from, &to, false, require_root_owner)?;
        } else if item_meta.is_file() {
            let mode = item_meta.permissions().mode() & 0o777;
            copy_regular_file_with_owner(&from, &to, mode, require_root_owner)?;
        } else {
            return Err(format!("unsupported filesystem object {}", from.display()));
        }
    }
    Ok(())
}

fn sync_directory_tree(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect directory {} before sync: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "{} must be a real directory before sync",
            path.display()
        ));
    }
    for entry in fs::read_dir(path)
        .map_err(|error| format!("list {} before sync: {error}", path.display()))?
    {
        let entry = entry.map_err(|error| format!("read directory entry before sync: {error}"))?;
        let child = entry.path();
        let child_metadata = fs::symlink_metadata(&child)
            .map_err(|error| format!("inspect {} before sync: {error}", child.display()))?;
        if child_metadata.file_type().is_symlink() {
            return Err(format!("refusing to sync symlink {}", child.display()));
        }
        if child_metadata.is_dir() {
            sync_directory_tree(&child)?;
        } else if !child_metadata.is_file() {
            return Err(format!("unsupported filesystem object {}", child.display()));
        }
    }
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync directory {}: {error}", path.display()))
}

fn snapshot_host_with_paths(
    snapshot: &Path,
    host_libexec: &Path,
    unit_dir: &Path,
) -> Result<(), String> {
    let host = snapshot.join("host");
    let libexec_source = host_libexec;
    if libexec_source.is_dir() {
        require_root_directory(libexec_source)?;
        copy_tree(libexec_source, &host.join("libexec"), false)?;
    }
    require_root_directory(unit_dir)?;
    let units_dir = host.join("systemd");
    fs::create_dir_all(&units_dir)
        .map_err(|error| format!("create snapshot systemd directory: {error}"))?;
    for unit in UNITS {
        let source = unit_dir.join(unit);
        if source.is_file() {
            copy_regular_file(&source, &units_dir.join(unit), 0o644)?;
        }
    }
    Ok(())
}

fn snapshot_current_with_paths(
    root: &Path,
    destination: &Path,
    host_libexec: &Path,
    unit_dir: &Path,
) -> Result<(), String> {
    snapshot_current_with_paths_and_hooks(
        root,
        destination,
        host_libexec,
        unit_dir,
        no_op_snapshot_rotation_hook,
        no_op_snapshot_rotation_hook,
    )
}

fn no_op_snapshot_rotation_hook() {}

fn snapshot_current_with_paths_and_hooks(
    root: &Path,
    destination: &Path,
    host_libexec: &Path,
    unit_dir: &Path,
    after_previous_preserved: fn(),
    after_new_published: fn(),
) -> Result<(), String> {
    let parent = destination.parent().ok_or("last-good path has no parent")?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("create last-good parent {}: {error}", parent.display()))?;
    require_root_directory(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("secure last-good parent: {error}"))?;
    let temporary = parent.join(format!(".last-good.next.{}", std::process::id()));
    if let Ok(metadata) = fs::symlink_metadata(&temporary) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("last-good staging path is not a real directory".into());
        }
        fs::remove_dir_all(&temporary)
            .map_err(|error| format!("remove stale snapshot staging: {error}"))?;
    }
    fs::create_dir(&temporary).map_err(|error| format!("create snapshot staging: {error}"))?;
    if let Err(error) = copy_tree(root, &temporary.join("plugin"), true)
        .and_then(|_| snapshot_host_with_paths(&temporary, host_libexec, unit_dir))
    {
        let _ = fs::remove_dir_all(&temporary);
        return Err(error);
    }
    write_snapshot_integrity_manifest(&temporary)?;
    sync_directory_tree(&temporary)?;
    validate_last_good_snapshot(&temporary, true)?;
    let previous = parent.join(".last-good.previous");
    if let Ok(metadata) = fs::symlink_metadata(&previous) {
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.gid() != 0
        {
            return Err("previous last-good slot is not a root:root real directory".into());
        }
        fs::remove_dir_all(&previous)
            .map_err(|error| format!("remove stale previous snapshot: {error}"))?;
    }
    if let Ok(metadata) = fs::symlink_metadata(destination) {
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.gid() != 0
        {
            return Err("last-good destination is not a root:root real directory".into());
        }
        fs::rename(destination, &previous)
            .map_err(|error| format!("preserve current last-good: {error}"))?;
        after_previous_preserved();
    }
    if let Err(error) = fs::rename(&temporary, destination) {
        if previous.exists() {
            let _ = fs::rename(&previous, destination);
        }
        let _ = fs::remove_dir_all(&temporary);
        return Err(format!("publish last-good snapshot: {error}"));
    }
    after_new_published();
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync last-good parent: {error}"))?;
    if previous.exists() {
        fs::remove_dir_all(previous)
            .map_err(|error| format!("remove previous last-good: {error}"))?;
    }
    Ok(())
}

fn validate_snapshot_tree(path: &Path, require_root_owner: bool) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect snapshot {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "snapshot {} must be a real directory",
            path.display()
        ));
    }
    if require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0) {
        return Err(format!(
            "snapshot directory {} must be root:root",
            path.display()
        ));
    }
    for entry in
        fs::read_dir(path).map_err(|error| format!("list snapshot {}: {error}", path.display()))?
    {
        let entry = entry.map_err(|error| format!("read snapshot entry: {error}"))?;
        let child = entry.path();
        let child_metadata = fs::symlink_metadata(&child)
            .map_err(|error| format!("inspect snapshot entry {}: {error}", child.display()))?;
        if child_metadata.file_type().is_symlink() {
            return Err(format!("snapshot contains symlink {}", child.display()));
        }
        if require_root_owner && (child_metadata.uid() != 0 || child_metadata.gid() != 0) {
            return Err(format!(
                "snapshot entry {} must be root:root",
                child.display()
            ));
        }
        if child_metadata.is_dir() {
            validate_snapshot_tree(&child, require_root_owner)?;
        } else if !child_metadata.is_file() {
            return Err(format!(
                "snapshot contains unsupported object {}",
                child.display()
            ));
        }
    }
    Ok(())
}

fn collect_snapshot_integrity_entries(
    root: &Path,
    current: &Path,
    entries: &mut Vec<SnapshotIntegrityEntry>,
) -> Result<(), String> {
    let metadata = fs::symlink_metadata(current)
        .map_err(|error| format!("inspect snapshot entry {}: {error}", current.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("snapshot contains symlink {}", current.display()));
    }
    let relative = current
        .strip_prefix(root)
        .map_err(|error| format!("resolve snapshot relative path: {error}"))?;
    let path = if relative.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        relative
            .to_str()
            .ok_or_else(|| format!("snapshot path is not UTF-8: {}", current.display()))?
            .to_owned()
    };
    let kind = if metadata.is_dir() {
        "directory"
    } else if metadata.is_file() {
        "file"
    } else {
        return Err(format!(
            "snapshot contains unsupported object {}",
            current.display()
        ));
    };
    let sha256 = if kind == "file" {
        Some(sha256_file(current)?)
    } else {
        None
    };
    entries.push(SnapshotIntegrityEntry {
        path,
        kind: kind.to_owned(),
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        size: if kind == "file" { metadata.len() } else { 0 },
        sha256,
    });
    if metadata.is_dir() {
        for entry in fs::read_dir(current)
            .map_err(|error| format!("list snapshot directory {}: {error}", current.display()))?
        {
            let entry = entry.map_err(|error| format!("read snapshot directory entry: {error}"))?;
            if current == root && entry.file_name() == std::ffi::OsStr::new("integrity.json") {
                continue;
            }
            collect_snapshot_integrity_entries(root, &entry.path(), entries)?;
        }
    }
    Ok(())
}

fn snapshot_integrity_entries(root: &Path) -> Result<Vec<SnapshotIntegrityEntry>, String> {
    let mut entries = Vec::new();
    collect_snapshot_integrity_entries(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

fn write_snapshot_integrity_manifest(snapshot: &Path) -> Result<(), String> {
    let manifest = SnapshotIntegrityManifest {
        format_version: 1,
        entries: snapshot_integrity_entries(snapshot)?,
    };
    let mut bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("serialize snapshot integrity manifest: {error}"))?;
    bytes.push(b'\n');
    atomic_write(
        &snapshot.join("integrity.json"),
        &bytes,
        0o600,
        SNAPSHOT_MANIFEST_LIMIT,
    )
}

fn validate_last_good_snapshot(snapshot: &Path, require_root_owner: bool) -> Result<(), String> {
    validate_snapshot_tree(snapshot, require_root_owner)?;
    let manifest_path = snapshot.join("integrity.json");
    let metadata = fs::symlink_metadata(&manifest_path)
        .map_err(|error| format!("last-good integrity manifest is missing: {error}"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || (require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0))
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > SNAPSHOT_MANIFEST_LIMIT as u64
    {
        return Err("last-good integrity manifest is unsafe or oversized".into());
    }
    let manifest: SnapshotIntegrityManifest = read_json(&manifest_path, SNAPSHOT_MANIFEST_LIMIT)?;
    if manifest.format_version != 1 {
        return Err("unsupported last-good integrity manifest version".into());
    }
    let actual = snapshot_integrity_entries(snapshot)?;
    if actual != manifest.entries {
        return Err(
            "last-good snapshot integrity mismatch (tree, metadata, or SHA-256 differs)".into(),
        );
    }
    Ok(())
}

fn optional_safe_plugin_entry(path: &Path, require_root_owner: bool) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
                return Err(format!(
                    "{} is not a regular file or directory",
                    path.display()
                ));
            }
            if require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0) {
                return Err(format!("{} must be root:root", path.display()));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("inspect {}: {error}", path.display())),
    }
}

fn move_plugin_entry_to_previous(
    target: &Path,
    previous: &Path,
    require_root_owner: bool,
) -> Result<(), String> {
    if !optional_safe_plugin_entry(target, require_root_owner)? {
        return Ok(());
    }
    if optional_safe_plugin_entry(previous, require_root_owner)? {
        return Err(format!(
            "ambiguous plugin restore state: both {} and {} exist",
            target.display(),
            previous.display()
        ));
    }
    let previous_parent = previous
        .parent()
        .ok_or("plugin previous-entry path has no parent")?;
    fs::create_dir_all(previous_parent)
        .map_err(|error| format!("create {}: {error}", previous_parent.display()))?;
    require_plugin_directory(previous_parent, require_root_owner)?;
    fs::rename(target, previous).map_err(|error| {
        format!(
            "move existing plugin entry {} to previous: {error}",
            target.display()
        )
    })?;
    sync_parent_directory(target)?;
    sync_parent_directory(previous)?;
    Ok(())
}

fn restore_staged_plugin_entry(
    staged: &Path,
    target: &Path,
    previous: &Path,
    require_root_owner: bool,
) -> Result<(), String> {
    let staged_exists = optional_safe_plugin_entry(staged, require_root_owner)?;
    let target_exists = optional_safe_plugin_entry(target, require_root_owner)?;
    let previous_exists = optional_safe_plugin_entry(previous, require_root_owner)?;

    if !staged_exists {
        // No staged entry means either the snapshot intentionally omitted it,
        // or a previous attempt already published it. The previous tree is
        // retained until the entire plugin restore (including the executable)
        // has completed.
        return Ok(());
    }
    if target_exists && previous_exists {
        return Err(format!(
            "ambiguous staged plugin entry state for {}",
            target.display()
        ));
    }
    if target_exists {
        move_plugin_entry_to_previous(target, previous, require_root_owner)?;
    }
    let parent = target.parent().ok_or("plugin target entry has no parent")?;
    fs::rename(staged, target)
        .map_err(|error| format!("publish staged plugin entry {}: {error}", target.display()))?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync plugin directory {}: {error}", parent.display()))?;
    sync_parent_directory(staged)?;
    Ok(())
}

fn require_plugin_directory(path: &Path, require_root_owner: bool) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect plugin directory {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{} must be a real directory", path.display()));
    }
    if require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0) {
        return Err(format!("{} must be root:root", path.display()));
    }
    Ok(())
}

fn restore_plugin_snapshot(snapshot: &Path, root: &Path, executable: &Path) -> Result<(), String> {
    validate_last_good_snapshot(snapshot, true)?;
    let source = snapshot.join("plugin");
    validate_snapshot_tree(&source, true)?;
    if executable.parent() != Some(root.join("bin").as_path()) {
        return Err("recovery executable target is not directly inside plugin-root/bin".into());
    }
    let executable_name = executable
        .file_name()
        .ok_or("plugin executable target has no file name")?;
    restore_plugin_tree(&source, root, executable_name, true)
}

fn restore_plugin_tree(
    source: &Path,
    root: &Path,
    executable_name: &std::ffi::OsStr,
    require_root_owner: bool,
) -> Result<(), String> {
    validate_snapshot_tree(source, require_root_owner)?;
    require_plugin_directory(root, require_root_owner)?;
    let parent = root.parent().ok_or("plugin root has no parent directory")?;
    require_plugin_directory(parent, require_root_owner)?;
    let root_name = root
        .file_name()
        .ok_or("plugin root has no directory name")?
        .to_string_lossy();
    let staging = parent.join(format!(".{root_name}.rollback-stage"));
    let previous = parent.join(format!(".{root_name}.rollback-previous"));

    let staging_exists = optional_real_directory(&staging, require_root_owner)?;
    let previous_exists = optional_real_directory(&previous, require_root_owner)?;
    if !staging_exists && previous_exists {
        fs::remove_dir_all(&previous)
            .map_err(|error| format!("remove completed plugin previous tree: {error}"))?;
        sync_parent_directory(root)?;
        return Ok(());
    }
    if !previous_exists {
        // No live entry has been moved yet. Rebuild the stage from the
        // immutable snapshot so an interrupted/partial stage copy cannot be
        // mistaken for a complete restore image.
        if staging_exists {
            fs::remove_dir_all(&staging)
                .map_err(|error| format!("remove incomplete plugin staging tree: {error}"))?;
        }
        copy_tree_with_owner(source, &staging, false, require_root_owner)?;
        validate_snapshot_tree(&staging, require_root_owner)?;
        sync_directory_tree(&staging)?;
        fs::create_dir(&previous)
            .map_err(|error| format!("create plugin previous tree: {error}"))?;
        sync_parent_directory(&previous)?;
    } else {
        if !staging_exists {
            return Err("plugin rollback previous tree exists but staging tree is missing".into());
        }
        validate_snapshot_tree(&staging, require_root_owner)?;
    }

    for (name, expect_dir) in [("data", true), ("backup", true), ("plugin.log", false)] {
        let path = root.join(name);
        if optional_safe_plugin_entry(&path, require_root_owner)? {
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| format!("inspect preserved {}: {error}", path.display()))?;
            if expect_dir != metadata.is_dir() {
                return Err(format!(
                    "preserved runtime path {} has wrong type",
                    path.display()
                ));
            }
        }
    }

    let target_bin = root.join("bin");
    let staged_bin = staging.join("bin");
    let previous_bin = previous.join("bin");
    let source_bin = source.join("bin");
    require_plugin_directory(&target_bin, require_root_owner)?;
    require_plugin_directory(&staged_bin, require_root_owner)?;
    require_plugin_directory(&source_bin, require_root_owner)?;
    let snapshot_executable = source_bin.join(executable_name);
    let snapshot_executable_metadata =
        fs::symlink_metadata(&snapshot_executable).map_err(|error| {
            format!(
                "inspect snapshot executable {}: {error}",
                snapshot_executable.display()
            )
        })?;
    if snapshot_executable_metadata.file_type().is_symlink()
        || !snapshot_executable_metadata.is_file()
        || (require_root_owner
            && (snapshot_executable_metadata.uid() != 0 || snapshot_executable_metadata.gid() != 0))
    {
        return Err(
            "snapshot does not contain a safe executable matching the running daemon".into(),
        );
    }
    let current_executable = target_bin.join(executable_name);
    let current_executable_metadata =
        fs::symlink_metadata(&current_executable).map_err(|error| {
            format!(
                "inspect current executable {}: {error}",
                current_executable.display()
            )
        })?;
    if current_executable_metadata.file_type().is_symlink()
        || !current_executable_metadata.is_file()
        || (require_root_owner
            && (current_executable_metadata.uid() != 0 || current_executable_metadata.gid() != 0))
    {
        return Err("current plugin executable is not a safe regular file".into());
    }
    let source_root_names = fs::read_dir(source)
        .map_err(|error| format!("list plugin snapshot root: {error}"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read plugin snapshot root: {error}"))?;
    let source_bin_names = fs::read_dir(&source_bin)
        .map_err(|error| format!("list plugin snapshot bin: {error}"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read plugin snapshot bin: {error}"))?;
    fs::create_dir_all(&previous_bin)
        .map_err(|error| format!("create plugin bin previous directory: {error}"))?;
    require_plugin_directory(&previous_bin, require_root_owner)?;

    let staged_root_names = fs::read_dir(&staging)
        .map_err(|error| format!("list plugin staging root: {error}"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read plugin staging root: {error}"))?;
    for name in &staged_root_names {
        if name.as_os_str() == std::ffi::OsStr::new("bin") {
            continue;
        }
        restore_staged_plugin_entry(
            &staging.join(name),
            &root.join(name),
            &previous.join(name),
            require_root_owner,
        )?;
    }
    for entry in fs::read_dir(root).map_err(|error| format!("list current plugin root: {error}"))? {
        let entry = entry.map_err(|error| format!("read current plugin root entry: {error}"))?;
        let name = entry.file_name();
        if matches!(
            name.to_string_lossy().as_ref(),
            "data" | "backup" | "plugin.log" | "bin"
        ) {
            continue;
        }
        if !source_root_names
            .iter()
            .any(|snapshot_name| snapshot_name == &name)
            && !optional_safe_plugin_entry(&previous.join(&name), require_root_owner)?
        {
            move_plugin_entry_to_previous(
                &root.join(&name),
                &previous.join(&name),
                require_root_owner,
            )?;
        }
    }

    let staged_bin_names = fs::read_dir(&staged_bin)
        .map_err(|error| format!("list staged plugin bin: {error}"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read staged plugin bin: {error}"))?;
    for name in &staged_bin_names {
        if name.as_os_str() == executable_name {
            continue;
        }
        restore_staged_plugin_entry(
            &staged_bin.join(name),
            &target_bin.join(name),
            &previous_bin.join(name),
            require_root_owner,
        )?;
    }
    for entry in
        fs::read_dir(&target_bin).map_err(|error| format!("list current plugin bin: {error}"))?
    {
        let entry = entry.map_err(|error| format!("read current plugin bin entry: {error}"))?;
        let name = entry.file_name();
        if name.as_os_str() != executable_name
            && !source_bin_names
                .iter()
                .any(|snapshot_name| snapshot_name == &name)
            && !optional_safe_plugin_entry(&previous_bin.join(&name), require_root_owner)?
        {
            move_plugin_entry_to_previous(
                &target_bin.join(&name),
                &previous_bin.join(&name),
                require_root_owner,
            )?;
        }
    }

    let staged_executable = staged_bin.join(executable_name);
    let target_executable = target_bin.join(executable_name);
    if optional_safe_plugin_entry(&staged_executable, require_root_owner)? {
        let staged_metadata = fs::symlink_metadata(&staged_executable)
            .map_err(|error| format!("inspect staged plugin executable: {error}"))?;
        if !staged_metadata.is_file() {
            return Err("staged plugin executable is not a regular file".into());
        }
        match fs::symlink_metadata(&target_executable) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err("current plugin executable is not a regular file".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("inspect current plugin executable: {error}")),
        }
        fs::rename(&staged_executable, &target_executable)
            .map_err(|error| format!("publish restored plugin executable: {error}"))?;
        fs::File::open(&target_bin)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("sync restored plugin executable directory: {error}"))?;
        sync_parent_directory(&staged_executable)?;
    } else {
        let expected = sha256_file(&source.join("bin").join(executable_name))?;
        let actual = sha256_file(&target_executable)?;
        if actual != expected {
            return Err("staged plugin executable is absent and published executable does not match snapshot".into());
        }
    }

    fs::remove_dir_all(&previous)
        .map_err(|error| format!("remove plugin previous tree: {error}"))?;
    fs::remove_dir_all(&staging).map_err(|error| format!("remove plugin staging tree: {error}"))?;
    sync_parent_directory(root)?;
    Ok(())
}
fn optional_real_directory(path: &Path, require_root_owner: bool) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!("{} must be a real directory", path.display()));
            }
            if require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0) {
                return Err(format!("{} must be root:root", path.display()));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("inspect {}: {error}", path.display())),
    }
}

fn sync_parent_directory(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("directory path has no parent")?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync directory parent {}: {error}", parent.display()))
}

// Reconcile the three durable states left by a directory replacement:
// old target + stage, backup + stage, or new target + backup.
fn recover_directory_swap(
    target: &Path,
    staging: &Path,
    previous: &Path,
    require_root_owner: bool,
) -> Result<(), String> {
    let target_exists = optional_real_directory(target, require_root_owner)?;
    let staging_exists = optional_real_directory(staging, require_root_owner)?;
    let previous_exists = optional_real_directory(previous, require_root_owner)?;

    match (target_exists, staging_exists, previous_exists) {
        (true, true, false) => {
            fs::remove_dir_all(staging).map_err(|error| {
                format!("remove abandoned staging {}: {error}", staging.display())
            })?;
        }
        (false, true, true) => {
            fs::rename(staging, target).map_err(|error| {
                format!(
                    "finish staged directory restore {}: {error}",
                    target.display()
                )
            })?;
            sync_parent_directory(target)?;
            fs::remove_dir_all(previous).map_err(|error| {
                format!("remove previous directory {}: {error}", previous.display())
            })?;
            sync_parent_directory(target)?;
        }
        (false, false, true) => {
            fs::rename(previous, target).map_err(|error| {
                format!("recover previous directory {}: {error}", target.display())
            })?;
            sync_parent_directory(target)?;
        }
        (true, false, true) => {
            fs::remove_dir_all(previous).map_err(|error| {
                format!(
                    "remove superseded directory {}: {error}",
                    previous.display()
                )
            })?;
            sync_parent_directory(target)?;
        }
        (false, true, false) => {
            fs::rename(staging, target).map_err(|error| {
                format!("publish staged directory {}: {error}", target.display())
            })?;
            sync_parent_directory(target)?;
        }
        (true, false, false) | (false, false, false) => {}
        (true, true, true) => {
            return Err(format!(
                "ambiguous directory restore state for {} (target, staging and previous all exist)",
                target.display()
            ));
        }
    }
    Ok(())
}

fn publish_staged_directory(
    staging: &Path,
    target: &Path,
    previous: &Path,
    require_root_owner: bool,
) -> Result<(), String> {
    if !optional_real_directory(staging, require_root_owner)? {
        return Err(format!("staged directory {} is missing", staging.display()));
    }
    if optional_real_directory(previous, require_root_owner)? {
        return Err(format!(
            "previous directory slot {} is occupied",
            previous.display()
        ));
    }
    if optional_real_directory(target, require_root_owner)? {
        fs::rename(target, previous)
            .map_err(|error| format!("preserve current directory {}: {error}", target.display()))?;
        sync_parent_directory(target)?;
    }
    if let Err(error) = fs::rename(staging, target) {
        if optional_real_directory(previous, require_root_owner)? {
            let _ = fs::rename(previous, target);
            let _ = sync_parent_directory(target);
        }
        return Err(format!(
            "publish staged directory {}: {error}",
            target.display()
        ));
    }
    sync_parent_directory(target)?;
    if optional_real_directory(previous, require_root_owner)? {
        fs::remove_dir_all(previous).map_err(|error| {
            format!("remove previous directory {}: {error}", previous.display())
        })?;
        sync_parent_directory(target)?;
    }
    Ok(())
}

fn remove_unit_file_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {
            fs::remove_file(path)
                .map_err(|error| format!("remove unit file {}: {error}", path.display()))?;
        }
        Ok(_) => {
            return Err(format!(
                "managed systemd unit path {} is not a regular file",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect unit file {}: {error}", path.display())),
    }
    Ok(())
}

const RETRYABLE_ROLLBACK_PREFIX: &str = "retryable rollback: ";
const RETRYABLE_READINESS_PREFIX: &str = "retryable readiness: ";
const TERMINAL_READINESS_PREFIX: &str = "terminal readiness: ";

fn restore_systemd_units_snapshot_with_paths<F>(
    snapshot_units: &Path,
    units_dir: &Path,
    staging_parent: &Path,
    require_root_owner: bool,
    mut after_unit: F,
) -> Result<(), String>
where
    F: FnMut(usize) -> Result<(), String>,
{
    validate_snapshot_tree(snapshot_units, require_root_owner)?;
    require_plugin_directory(units_dir, require_root_owner)?;
    require_plugin_directory(staging_parent, require_root_owner)?;
    let staging = staging_parent.join(".doh-health-monitor-systemd-rollback-stage");
    match fs::symlink_metadata(&staging) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || (require_root_owner && (metadata.uid() != 0 || metadata.gid() != 0)) =>
        {
            return Err("systemd rollback staging path is unsafe".into());
        }
        Ok(_) => fs::remove_dir_all(&staging)
            .map_err(|error| format!("remove stale systemd rollback stage: {error}"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect systemd rollback stage: {error}")),
    }
    fs::create_dir(&staging).map_err(|error| format!("create systemd rollback stage: {error}"))?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("secure systemd rollback stage: {error}"))?;

    for entry in fs::read_dir(snapshot_units)
        .map_err(|error| format!("list snapshot systemd units: {error}"))?
    {
        let entry = entry.map_err(|error| format!("read snapshot systemd entry: {error}"))?;
        if !UNITS
            .iter()
            .any(|unit| entry.file_name() == std::ffi::OsStr::new(unit))
        {
            return Err(format!(
                "snapshot contains unexpected systemd unit {}",
                entry.path().display()
            ));
        }
    }

    for unit in UNITS {
        let source = snapshot_units.join(unit);
        match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                copy_regular_file_with_owner(
                    &source,
                    &staging.join(unit),
                    0o644,
                    require_root_owner,
                )?;
            }
            Ok(_) => {
                return Err(format!(
                    "snapshot systemd unit {} is not a regular file",
                    source.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "inspect snapshot unit {}: {error}",
                    source.display()
                ));
            }
        }
    }
    sync_directory_tree(&staging)?;

    // Publication is atomic per file and deliberately replayable. If recovery
    // stops between unit files, rollback_pending remains durable and the next
    // start rebuilds this stage from the immutable snapshot and reapplies all
    // managed units before daemon-reload.
    for (index, unit) in UNITS.iter().enumerate() {
        let staged = staging.join(unit);
        let target = units_dir.join(unit);
        match fs::symlink_metadata(&staged) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                copy_regular_file_with_owner(&staged, &target, 0o644, require_root_owner)?;
            }
            Ok(_) => {
                return Err(format!(
                    "staged systemd unit {} is not a regular file",
                    staged.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                remove_unit_file_if_present(&target)?;
            }
            Err(error) => return Err(format!("inspect staged unit {}: {error}", staged.display())),
        }
        after_unit(index)?;
    }
    fs::File::open(units_dir)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync restored systemd units: {error}"))?;
    fs::remove_dir_all(&staging)
        .map_err(|error| format!("remove systemd rollback stage: {error}"))?;
    fs::File::open(staging_parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync systemd staging parent: {error}"))?;
    Ok(())
}

fn restore_host_snapshot_with_paths(
    snapshot: &Path,
    host_libexec: &Path,
    unit_dir: &Path,
    reload_systemd: bool,
    systemd_reload: fn() -> Result<(), String>,
) -> Result<(), String> {
    require_root_directory(unit_dir)?;
    let host = snapshot.join("host");
    let has_host = optional_real_directory(&host, true)?;
    let libexec = host.join("libexec");
    let has_libexec = if has_host {
        optional_real_directory(&libexec, true)?
    } else {
        false
    };
    let target_libexec = host_libexec;
    let parent = target_libexec
        .parent()
        .ok_or("host satellite path has no parent")?;
    require_root_directory(parent)?;
    let name = target_libexec
        .file_name()
        .ok_or("host satellite path has no file name")?
        .to_string_lossy();
    let staging = parent.join(format!(".{name}.restore-stage"));
    let previous = parent.join(format!(".{name}.restore-previous"));

    recover_directory_swap(target_libexec, &staging, &previous, true)?;
    if has_libexec {
        validate_snapshot_tree(&libexec, true)?;
        if optional_real_directory(&staging, true)? {
            fs::remove_dir_all(&staging)
                .map_err(|error| format!("remove stale host staging directory: {error}"))?;
        }
        copy_tree(&libexec, &staging, false)?;
        validate_snapshot_tree(&staging, true)?;
        sync_directory_tree(&staging)?;
        publish_staged_directory(&staging, target_libexec, &previous, true)?;
    } else if optional_real_directory(target_libexec, true)? {
        // The snapshot intentionally has no host satellites. Build an empty
        // staged directory and publish it through the same recoverable swap.
        fs::create_dir(&staging)
            .map_err(|error| format!("create empty host staging directory: {error}"))?;
        sync_directory_tree(&staging)?;
        publish_staged_directory(&staging, target_libexec, &previous, true)?;
    }

    let units = host.join("systemd");
    if has_host && optional_real_directory(&units, true)? {
        let staging_parent = unit_dir
            .parent()
            .ok_or("systemd unit directory has no parent")?;
        restore_systemd_units_snapshot_with_paths(&units, unit_dir, staging_parent, true, |_| {
            Ok(())
        })?;
        if reload_systemd {
            systemd_reload()?;
        }
    }
    Ok(())
}
fn last_good_path() -> PathBuf {
    PathBuf::from(LAST_GOOD_ROOT)
}

fn read_installed_state(data_dir: &Path) -> Result<Option<InstalledState>, String> {
    let path = data_dir.join("installed-state.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_json(&path, STATE_LIMIT).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("inspect installed state: {error}")),
    }
}

fn write_installed_state(data_dir: &Path, state: &InstalledState) -> Result<(), String> {
    write_json(&data_dir.join("installed-state.json"), state, STATE_LIMIT)
}

fn read_update_state(data_dir: &Path) -> Result<Option<UpdateState>, String> {
    let path = data_dir.join("update-state.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_json(&path, STATE_LIMIT).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("inspect update state: {error}")),
    }
}

fn write_update_state(data_dir: &Path, state: &UpdateState) -> Result<(), String> {
    write_json(&data_dir.join("update-state.json"), state, STATE_LIMIT)
}

fn update_is_pending(state: &UpdateState) -> bool {
    matches!(
        state.status.as_str(),
        "update_pending"
            | "satellites_stopped"
            | "satellites_installed"
            | "config_backup_created"
            | "migration_applied"
            | "starting"
            | "rollback_pending"
    )
}

fn claim_readiness_retry(data_dir: &Path, state: &UpdateState) -> Result<bool, String> {
    if state.status != "starting" || state.phase != "readiness_pending" {
        return Ok(false);
    }
    let mut retry = state.clone();
    retry.phase = "readiness_retry".into();
    write_update_state(data_dir, &retry)?;
    Ok(true)
}

fn persist_readiness_failure(data_dir: &Path, error: &str) -> Result<(), String> {
    let Some(mut state) = read_update_state(data_dir)? else {
        return Ok(());
    };
    if state.status != "starting" {
        return Ok(());
    }

    let retryable = error.starts_with(RETRYABLE_READINESS_PREFIX);
    if retryable && state.phase == "readiness_pending" {
        // Keep the first transient failure pending. startup_gate durably claims
        // the one allowed process-restart retry before readiness is attempted.
    } else {
        // A terminal readiness failure, or a second transient failure after
        // the retry was claimed, must roll back on the next process start.
        state.status = "rollback_pending".into();
        state.phase = "readiness_failed".into();
    }
    write_update_state(data_dir, &state)?;
    let classification = if retryable && state.status == "starting" {
        "retryable"
    } else {
        "terminal"
    };
    log_update_event(
        "UPDATE_READINESS_FAILED",
        &format!("classification={classification}"),
    );
    Ok(())
}

fn persist_rollback_failure(
    data_dir: &Path,
    state: &UpdateState,
    error: &str,
) -> Result<(), String> {
    let mut failed = state.clone();
    failed.rollback_attempted = true;
    if error.starts_with(RETRYABLE_ROLLBACK_PREFIX) {
        // Keep the transaction pending so the next process start can replay
        // the idempotent restore and retry daemon-reload. A transient
        // systemd/D-Bus failure must not permanently disable recovery.
        failed.status = "rollback_pending".into();
        failed.phase = "rollback_retry_pending".into();
    } else {
        failed.status = "rollback_failed".into();
        failed.phase = "manual_recovery_required".into();
    }
    write_update_state(data_dir, &failed)?;
    let classification = if failed.status == "rollback_pending" {
        "retryable"
    } else {
        "manual_recovery_required"
    };
    log_update_event(
        "UPDATE_ROLLBACK_FAILED",
        &format!("classification={classification}"),
    );
    Ok(())
}

fn no_op_after_plugin_restored() -> Result<(), String> {
    Ok(())
}

fn no_op_after_host_restored() -> Result<(), String> {
    Ok(())
}

fn no_op_after_config_restored() -> Result<(), String> {
    Ok(())
}

fn run_systemd_daemon_reload() -> Result<(), String> {
    if !systemctl_available() {
        return Err(format!(
            "{RETRYABLE_ROLLBACK_PREFIX}systemctl is unavailable after restoring managed unit files"
        ));
    }
    run_systemctl(&["daemon-reload"])
        .map(|_| ())
        .map_err(|error| {
            format!("{RETRYABLE_ROLLBACK_PREFIX}systemd daemon-reload failed: {error}")
        })
}

struct RollbackRecoveryPaths<'a> {
    snapshot_root: &'a Path,
    host_libexec: &'a Path,
    unit_dir: &'a Path,
    capture_services: fn() -> ServiceState,
    stop_services: fn(&ServiceState) -> Result<(), String>,
    start_services: fn(&ServiceState) -> Result<(), String>,
    reload_systemd: bool,
    systemd_reload: fn() -> Result<(), String>,
    after_plugin_restored: fn() -> Result<(), String>,
    after_host_restored: fn() -> Result<(), String>,
    after_config_restored: fn() -> Result<(), String>,
}

fn recover_rollback_with_paths(
    data_dir: &Path,
    root: &Path,
    executable: &Path,
    mut state: UpdateState,
    paths: RollbackRecoveryPaths<'_>,
) -> Result<(), String> {
    if state.status == "rollback_failed" {
        return Err(
            "previous rollback attempt was marked failed; manual recovery is required".into(),
        );
    }
    state.rollback_attempted = true;
    state.status = "rollback_pending".into();
    state.phase = "rollback_started".into();
    write_update_state(data_dir, &state)?;
    log_update_event(
        "UPDATE_ROLLBACK_BEGIN",
        &format!("previous_build_id={}", state.previous_build_id),
    );

    // Verify the complete snapshot before stopping any service or mutating
    // plugin/host state. A corrupt backup must not turn rollback into downtime.
    let snapshot = restore_previous_snapshot_slot(paths.snapshot_root)?;
    validate_last_good_snapshot(&snapshot, true)?;
    (paths.stop_services)(&(paths.capture_services)())?;
    let plugin_snapshot = snapshot.join("plugin");
    validate_snapshot_tree(&plugin_snapshot, true)?;
    let host_libexec_snapshot = snapshot.join("host/libexec");
    if host_libexec_snapshot.exists() {
        validate_snapshot_tree(&host_libexec_snapshot, true)?;
    }
    let host_units_snapshot = snapshot.join("host/systemd");
    if host_units_snapshot.exists() {
        validate_snapshot_tree(&host_units_snapshot, true)?;
    }
    restore_plugin_snapshot(&snapshot, root, executable)?;
    (paths.after_plugin_restored)()?;
    restore_host_snapshot_with_paths(
        &snapshot,
        paths.host_libexec,
        paths.unit_dir,
        paths.reload_systemd,
        paths.systemd_reload,
    )?;
    (paths.after_host_restored)()?;

    if let Some(backup) = &state.config_backup {
        if backup != "config.json.gen-1.bak" {
            return Err(
                "transaction config backup path is not an allowed generation backup".into(),
            );
        }
        let backup_path = data_dir.join(backup);
        let text = crate::config_sources::read_regular_text(&backup_path, CONFIG_LIMIT)?;
        crate::config::Config::from_json(&text)
            .map_err(|error| format!("rollback config is incompatible: {error}"))?;
        atomic_write(
            &data_dir.join("config.json"),
            text.as_bytes(),
            0o600,
            CONFIG_LIMIT,
        )?;
    }
    let restored_config =
        crate::config_sources::read_regular_text(&data_dir.join("config.json"), CONFIG_LIMIT)?;
    let restored_generation = config_generation(&restored_config)?;
    if restored_generation != state.previous_config_generation {
        return Err(format!(
            "restored config generation {} does not match previous installed generation {}",
            restored_generation, state.previous_config_generation
        ));
    }
    crate::config::Config::from_json(&restored_config)
        .map_err(|error| format!("restored config is incompatible: {error}"))?;

    write_installed_state(
        data_dir,
        &InstalledState {
            installed_build_id: state.previous_build_id.clone(),
            release_id: state.previous_release_id.clone(),
            config_generation: state.previous_config_generation.clone(),
            satellites_build_id: state.previous_satellites_build_id.clone(),
        },
    )?;
    (paths.after_config_restored)()?;
    let mut rollback_services = state.services.clone();
    rollback_services.bot_n_restarts = service_restart_count(MANAGED_SERVICES[0]);
    rollback_services.broker_n_restarts = service_restart_count(MANAGED_SERVICES[1]);
    (paths.start_services)(&rollback_services)?;
    state.status = "rolled_back".into();
    state.phase = "rollback_complete".into();
    write_update_state(data_dir, &state)?;
    log_update_event(
        "UPDATE_ROLLBACK_RESTORED",
        &format!("restored_build_id={}", state.previous_build_id),
    );
    Ok(())
}

/// Recover a pending transaction from the host-level copy of this executable.
/// This entry point deliberately does not derive the plugin root from current_exe():
/// the recovery executable lives outside the replaceable plugin tree.
fn ensure_external_recovery_target(root: &Path, helper: &Path) -> Result<PathBuf, String> {
    require_root_directory(root)?;
    // The host-level helper is not inside plugin-root/bin. Ensure the expected
    // plugin executable slot exists so the staged restore can atomically
    // replace it, using this verified root-owned helper as a temporary image
    // only when the live plugin executable is missing.
    let bin = root.join("bin");
    match fs::symlink_metadata(&bin) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != 0
                || metadata.gid() != 0 =>
        {
            return Err("plugin bin directory is unsafe for external recovery".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&bin)
                .map_err(|error| format!("create plugin bin directory for recovery: {error}"))?;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
                .map_err(|error| format!("secure plugin bin directory for recovery: {error}"))?;
        }
        Err(error) => {
            return Err(format!(
                "inspect plugin bin directory for recovery: {error}"
            ));
        }
    }
    let executable = bin.join("doh-health-monitor");
    match fs::symlink_metadata(&executable) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.uid() != 0
                || metadata.gid() != 0 =>
        {
            return Err("live plugin executable slot is unsafe for external recovery".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            copy_regular_file(helper, &executable, 0o755)?;
        }
        Err(error) => return Err(format!("inspect live plugin executable slot: {error}")),
    }
    Ok(executable)
}

pub fn recover_pending_rollback(data_dir: &Path) -> Result<bool, String> {
    recover_pending_rollback_with_paths(
        data_dir,
        None,
        None,
        RollbackRecoveryPaths {
            snapshot_root: &last_good_path(),
            host_libexec: Path::new(HOST_LIBEXEC),
            unit_dir: Path::new(UNIT_DIR),
            capture_services,
            stop_services: stop_update_services,
            start_services,
            reload_systemd: true,
            systemd_reload: run_systemd_daemon_reload,
            after_plugin_restored: no_op_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: no_op_after_config_restored,
        },
    )
}

fn recover_pending_rollback_with_paths(
    data_dir: &Path,
    root_override: Option<&Path>,
    helper_override: Option<&Path>,
    paths: RollbackRecoveryPaths<'_>,
) -> Result<bool, String> {
    require_root_directory(data_dir)?;
    let Some(state) = read_update_state(data_dir)? else {
        return Ok(false);
    };
    if state.status == "rollback_failed" {
        return Err(
            "previous rollback attempt was marked failed; manual recovery is required".into(),
        );
    }
    if state.status == "committed" || state.status == "rolled_back" {
        return Ok(false);
    }
    // Preserve the single readiness restart retry. The normal Plugin Manager
    // start will claim it in startup_gate(); an external helper must not claim
    // it and then cause the daemon's next gate to roll back immediately.
    if state.status == "starting" && state.phase == "readiness_pending" {
        return Ok(false);
    }
    if !update_is_pending(&state) {
        return Err(format!(
            "unknown update transaction status {:?}; refusing external recovery",
            state.status
        ));
    }
    let root = match root_override {
        Some(root) => root,
        None => data_dir
            .parent()
            .ok_or("plugin data directory has no plugin root parent")?,
    };
    require_root_directory(root)?;
    let current_exe;
    let helper = match helper_override {
        Some(helper) => helper,
        None => {
            current_exe = std::env::current_exe()
                .map_err(|error| format!("resolve host recovery executable: {error}"))?;
            &current_exe
        }
    };
    let executable = ensure_external_recovery_target(root, helper)?;
    if let Err(error) =
        recover_rollback_with_paths(data_dir, root, &executable, state.clone(), paths)
    {
        persist_rollback_failure(data_dir, &state, &error)?;
        return Err(format!("external update rollback failed: {error}"));
    }
    Ok(true)
}

fn snapshot_matches_build(snapshot: &Path, build_id: &str) -> bool {
    if validate_last_good_snapshot(snapshot, true).is_err() {
        return false;
    }
    let path = snapshot.join("plugin/build-manifest.json");
    read_json::<BuildManifest>(&path, MANIFEST_LIMIT)
        .is_ok_and(|manifest| manifest.build_id == build_id)
}

fn ensure_snapshot_slot(snapshot: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(snapshot) {
        Ok(_) => {
            restore_previous_snapshot_slot(snapshot)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let previous = snapshot
                .parent()
                .ok_or("last-good path has no parent")?
                .join(".last-good.previous");
            match fs::symlink_metadata(&previous) {
                Ok(_) => {
                    restore_previous_snapshot_slot(snapshot)?;
                    Ok(true)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(format!("inspect previous last-good slot: {error}")),
            }
        }
        Err(error) => Err(format!("inspect last-good slot: {error}")),
    }
}

fn restore_previous_snapshot_slot(snapshot: &Path) -> Result<PathBuf, String> {
    if let Ok(metadata) = fs::symlink_metadata(snapshot) {
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.gid() != 0
        {
            return Err("last-good snapshot root is unsafe".into());
        }
        let plugin = snapshot.join("plugin");
        let plugin_metadata = fs::symlink_metadata(&plugin)
            .map_err(|error| format!("inspect last-good plugin snapshot: {error}"))?;
        if plugin_metadata.file_type().is_symlink() || !plugin_metadata.is_dir() {
            return Err("last-good plugin snapshot is missing or unsafe".into());
        }
        return Ok(snapshot.to_path_buf());
    }
    let previous = snapshot
        .parent()
        .ok_or("last-good path has no parent")?
        .join(".last-good.previous");
    let metadata = fs::symlink_metadata(&previous)
        .map_err(|error| format!("inspect previous last-good slot: {error}"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
    {
        return Err("previous last-good slot is unsafe".into());
    }
    let plugin = previous.join("plugin");
    let plugin_metadata = fs::symlink_metadata(&plugin)
        .map_err(|error| format!("inspect previous plugin snapshot: {error}"))?;
    if plugin_metadata.file_type().is_symlink() || !plugin_metadata.is_dir() {
        return Err("previous last-good plugin snapshot is missing or unsafe".into());
    }
    fs::rename(&previous, snapshot)
        .map_err(|error| format!("recover previous last-good slot: {error}"))?;
    Ok(snapshot.to_path_buf())
}

#[cfg(test)]
type RollbackRecoveryFn = fn(&Path, &Path, &Path, UpdateState) -> Result<(), String>;

pub fn startup_gate(data_dir: &Path) -> Result<StartupGate, String> {
    require_root_directory(data_dir)?;
    let root = plugin_root()?;
    let executable = std::env::current_exe()
        .map_err(|error| format!("resolve plugin executable before startup gate: {error}"))?;
    startup_gate_with_runtime(
        data_dir,
        &root,
        &executable,
        recover_rollback_with_startup_paths,
        StartupGatePaths {
            snapshot_root: Path::new(LAST_GOOD_ROOT),
            host_libexec: Path::new(HOST_LIBEXEC),
            unit_dir: Path::new(UNIT_DIR),
            registration_file: Path::new(REGISTRATION_FILE),
            capture_services,
            stop_services: stop_update_services,
            start_services,
            reload_systemd: true,
            systemd_reload: run_systemd_daemon_reload,
        },
    )
}

struct StartupGatePaths<'a> {
    snapshot_root: &'a Path,
    host_libexec: &'a Path,
    unit_dir: &'a Path,
    registration_file: &'a Path,
    capture_services: fn() -> ServiceState,
    stop_services: fn(&ServiceState) -> Result<(), String>,
    start_services: fn(&ServiceState) -> Result<(), String>,
    reload_systemd: bool,
    systemd_reload: fn() -> Result<(), String>,
}

fn recover_rollback_with_startup_paths(
    data_dir: &Path,
    root: &Path,
    executable: &Path,
    state: UpdateState,
    paths: &StartupGatePaths<'_>,
) -> Result<(), String> {
    recover_rollback_with_paths(
        data_dir,
        root,
        executable,
        state,
        RollbackRecoveryPaths {
            snapshot_root: paths.snapshot_root,
            host_libexec: paths.host_libexec,
            unit_dir: paths.unit_dir,
            capture_services: paths.capture_services,
            stop_services: paths.stop_services,
            start_services: paths.start_services,
            reload_systemd: paths.reload_systemd,
            systemd_reload: paths.systemd_reload,
            after_plugin_restored: no_op_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: no_op_after_config_restored,
        },
    )
}

#[cfg(test)]
fn startup_gate_with_paths(
    data_dir: &Path,
    root: &Path,
    executable: &Path,
    recover: RollbackRecoveryFn,
) -> Result<StartupGate, String> {
    startup_gate_with_runtime(
        data_dir,
        root,
        executable,
        |data_dir, root, executable, state, _paths| recover(data_dir, root, executable, state),
        StartupGatePaths {
            snapshot_root: Path::new(LAST_GOOD_ROOT),
            host_libexec: Path::new(HOST_LIBEXEC),
            unit_dir: Path::new(UNIT_DIR),
            registration_file: Path::new(REGISTRATION_FILE),
            capture_services,
            stop_services: stop_update_services,
            start_services,
            reload_systemd: true,
            systemd_reload: run_systemd_daemon_reload,
        },
    )
}

fn startup_gate_with_runtime<F>(
    data_dir: &Path,
    root: &Path,
    executable: &Path,
    recover: F,
    paths: StartupGatePaths<'_>,
) -> Result<StartupGate, String>
where
    F: Fn(&Path, &Path, &Path, UpdateState, &StartupGatePaths<'_>) -> Result<(), String>,
{
    if let Some(state) = read_update_state(data_dir)? {
        // The durable action is shared with the cross-process startup-gate test:
        // one readiness retry is claimed once, then the next startup rolls back.
        match startup_gate_pending_action(data_dir, &state)? {
            Some(StartupGatePendingAction::RetryReadiness) => {
                return Ok(StartupGate::Continue {
                    update_pending: true,
                });
            }
            Some(StartupGatePendingAction::Rollback) => {
                if let Err(error) = recover(data_dir, root, executable, state.clone(), &paths) {
                    persist_rollback_failure(data_dir, &state, &error)?;
                    return Err(format!("update rollback failed: {error}"));
                }
                return Ok(StartupGate::RolledBack {
                    executable: executable.to_path_buf(),
                });
            }
            None => {}
        }
        match state.status.as_str() {
            "rollback_failed" => {
                return Err(
                    "update transaction is rollback_failed; manual recovery is required".into(),
                );
            }
            "committed" | "rolled_back" => {}
            other => {
                return Err(format!(
                    "unknown update transaction status {other:?}; refusing startup"
                ));
            }
        }
    }
    // A pending transaction must be recovered even when the new package
    // manifest or one of its artifacts is corrupt. Validate the current build
    // only after the rollback gate has had a chance to restore last-good.
    let manifest = validate_manifest(root)?;

    let installed = read_installed_state(data_dir)?;
    let raw_config =
        crate::config_sources::read_regular_text(&data_dir.join("config.json"), CONFIG_LIMIT)?;
    let actual_generation = config_generation(&raw_config)?;

    if let Some(state) = read_update_state(data_dir)?
        && state.status == "rolled_back"
        && state.target_build_id == manifest.build_id
        && state.previous_config_generation == actual_generation
    {
        // The one automatic rollback for this build has already happened.
        // Keep the compatible previous config and wait for a later build.
        crate::config::Config::from_json(&raw_config)?;
        return Ok(StartupGate::Continue {
            update_pending: false,
        });
    }

    if let Some(installed) = installed.as_ref() {
        if installed.installed_build_id == manifest.build_id
            && installed.config_generation == manifest.config_generation
            && actual_generation == manifest.config_generation
        {
            crate::config::Config::from_json(&raw_config)?;
            let snapshot = paths.snapshot_root.to_path_buf();
            let snapshot_available = ensure_snapshot_slot(&snapshot)?;
            if !snapshot_available || !snapshot_matches_build(&snapshot, &manifest.build_id) {
                // Commit metadata is durable before last-good rotation. If the
                // process stopped between those writes, finish the snapshot now.
                snapshot_current_with_paths(root, &snapshot, paths.host_libexec, paths.unit_dir)?;
            }
            return Ok(StartupGate::Continue {
                update_pending: false,
            });
        }
        if actual_generation != installed.config_generation {
            return Err(format!(
                "installed-state config generation {} differs from config.json generation {}",
                installed.config_generation, actual_generation
            ));
        }
    }

    let snapshot = paths.snapshot_root.to_path_buf();
    let previous_build_id = installed
        .as_ref()
        .map(|state| state.installed_build_id.clone())
        .unwrap_or_else(|| manifest.build_id.clone());
    let previous_release_id = installed
        .as_ref()
        .map(|state| state.release_id.clone())
        .unwrap_or_else(|| manifest.release_id.clone());
    let previous_config_generation = installed
        .as_ref()
        .map(|state| state.config_generation.clone())
        .unwrap_or_else(|| actual_generation.clone());
    let previous_satellites_build_id = installed
        .as_ref()
        .and_then(|state| state.satellites_build_id.clone());

    if installed.is_none() {
        // First adoption has no old plugin binary to recover: the ZIP overlay
        // has already happened. Snapshot the current package plus the existing
        // host-level files so a failed metadata migration can still restore the
        // exact pre-transaction config and satellite executables.
        snapshot_current_with_paths(root, &snapshot, paths.host_libexec, paths.unit_dir)?;
    } else {
        if !ensure_snapshot_slot(&snapshot)? {
            return Err("last-good snapshot is missing; refusing unsafe update".into());
        }
        if !snapshot_matches_build(&snapshot, &previous_build_id) {
            return Err("last-good does not match installed-state; refusing unsafe update".into());
        }
    }

    let services = (paths.capture_services)();
    let mut state = UpdateState {
        status: "update_pending".into(),
        phase: "prepared".into(),
        previous_build_id,
        previous_release_id,
        previous_config_generation,
        previous_satellites_build_id,
        target_build_id: manifest.build_id.clone(),
        target_release_id: manifest.release_id.clone(),
        target_config_generation: manifest.config_generation.clone(),
        services,
        config_backup: None,
        rollback_attempted: false,
    };
    write_update_state(data_dir, &state)?;
    log_update_event(
        "UPDATE_BEGIN",
        &format!(
            "previous_build_id={} target_build_id={}",
            state.previous_build_id, state.target_build_id
        ),
    );

    (paths.stop_services)(&state.services)?;
    log_update_event("UPDATE_SERVICE_STOPPED", "scope=previously_active");
    state.phase = "satellites_stopped".into();
    write_update_state(data_dir, &state)?;

    let satellites_installed = install_satellites_with_paths(
        root,
        &manifest,
        paths.registration_file,
        paths.host_libexec,
    )?;
    state.phase = "satellites_installed".into();
    write_update_state(data_dir, &state)?;
    log_update_event(
        "UPDATE_SATELLITE_INSTALLED",
        &format!("installed_any={satellites_installed}"),
    );

    state.config_backup = prepare_config_migration(data_dir, &manifest.config_generation)?;
    state.phase = "config_backup_created".into();
    write_update_state(data_dir, &state)?;
    if let Some(backup) = state.config_backup.as_deref() {
        log_update_event("UPDATE_CONFIG_BACKUP_CREATED", &format!("file={backup}"));
    }
    apply_config_migration(data_dir, &manifest.config_generation)?;
    state.status = "migration_applied".into();
    state.phase = "migration_applied".into();
    write_update_state(data_dir, &state)?;
    if state.previous_config_generation != state.target_config_generation {
        log_update_event(
            "UPDATE_CONFIG_MIGRATED",
            &format!(
                "from={} to={}",
                state.previous_config_generation, state.target_config_generation
            ),
        );
    }

    (paths.start_services)(&state.services)?;
    state.status = "starting".into();
    state.phase = "readiness_pending".into();
    write_update_state(data_dir, &state)?;
    log_update_event("UPDATE_SERVICE_STARTED", "scope=previously_active");
    let _ = satellites_installed;
    Ok(StartupGate::Continue {
        update_pending: true,
    })
}
pub fn verify_satellite_readiness(data_dir: &Path) -> Result<(), String> {
    let Some(state) = read_update_state(data_dir)? else {
        return Ok(());
    };
    if state.status != "starting" {
        return Ok(());
    }
    for unit in state.services.active_units() {
        if !service_is_active(unit) {
            return Err(format!(
                "{RETRYABLE_READINESS_PREFIX}required satellite {} is not active",
                unit
            ));
        }
    }
    if state.services.bot {
        ensure_no_restart_growth(MANAGED_SERVICES[0], state.services.bot_n_restarts)
            .map_err(|error| format!("{TERMINAL_READINESS_PREFIX}{error}"))?;
    }
    if state.services.broker {
        ensure_no_restart_growth(MANAGED_SERVICES[1], state.services.broker_n_restarts)
            .map_err(|error| format!("{TERMINAL_READINESS_PREFIX}{error}"))?;
    }
    if unit_file_exists("doh-health-monitor-telegram-bot-cleanup.service") {
        wait_for_oneshot_idle(
            "doh-health-monitor-telegram-bot-cleanup.service",
            Duration::from_secs(60),
        )
        .map_err(|error| format!("{TERMINAL_READINESS_PREFIX}{error}"))?;
    }
    if unit_file_exists("doh-health-monitor-backup.service") {
        wait_for_oneshot_idle(
            "doh-health-monitor-backup.service",
            Duration::from_secs(300),
        )
        .map_err(|error| format!("{TERMINAL_READINESS_PREFIX}{error}"))?;
    }
    if state.services.broker && !Path::new("/run/doh-health-monitor/management.sock").exists() {
        return Err(format!(
            "{RETRYABLE_READINESS_PREFIX}management broker socket is not ready"
        ));
    }
    Ok(())
}

pub fn verify_update_readiness(
    data_dir: &Path,
    http_address: std::net::SocketAddr,
) -> Result<(), String> {
    let result =
        verify_main_readiness(http_address).and_then(|_| verify_satellite_readiness(data_dir));
    if let Err(error) = &result {
        persist_readiness_failure(data_dir, error)?;
    }
    result
}

pub fn verify_main_readiness(address: std::net::SocketAddr) -> Result<(), String> {
    verify_main_readiness_with_timeout(address, Duration::from_secs(5))
}

fn http_response_is_200(response: &[u8]) -> bool {
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let mut header_lines: Vec<&[u8]> = response[..header_end + 2]
        .split(|byte| *byte == b'\n')
        .collect();
    if header_lines.last().is_some_and(|line| line.is_empty()) {
        header_lines.pop();
    }
    if header_lines.iter().any(|line| line.last() != Some(&b'\r')) {
        return false;
    }
    let Some(status_line) = header_lines.first().map(|line| &line[..line.len() - 1]) else {
        return false;
    };
    let mut fields = status_line.splitn(3, |byte| *byte == b' ');
    let version = fields.next().unwrap_or_default();
    let status = fields.next().unwrap_or_default();
    let Some(reason) = fields.next() else {
        return false;
    };
    if (version != b"HTTP/1.0" && version != b"HTTP/1.1")
        || status.len() != 3
        || !status.iter().all(u8::is_ascii_digit)
        || status != b"200"
        || !reason
            .iter()
            .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte) || *byte >= 0x80)
    {
        return false;
    }

    header_lines.iter().skip(1).all(|line| {
        let line = &line[..line.len() - 1];
        if line.is_empty() || matches!(line.first(), Some(b' ' | b'\t')) {
            return false;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return false;
        };
        let name = &line[..colon];
        let value = &line[colon + 1..];
        !name.is_empty()
            && name.iter().all(|byte| {
                byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(byte) || *byte == 0x60
            })
            && value
                .iter()
                .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte) || *byte >= 0x80)
    })
}

const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

fn read_http_response_headers(
    stream: &mut std::net::TcpStream,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    use std::io::Read;

    let mut response = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("main plugin HTTP readiness deadline expired while reading headers".into());
        }
        let capacity = MAX_HTTP_RESPONSE_HEADER_BYTES.saturating_sub(response.len());
        if capacity == 0 {
            return Err("main plugin HTTP response headers exceeded 16384 bytes".into());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| format!("set HTTP readiness read timeout: {error}"))?;
        let limit = capacity.min(chunk.len());
        match stream.read(&mut chunk[..limit]) {
            Ok(0) => return Err("HTTP connection closed before response headers completed".into()),
            Ok(length) => {
                response.extend_from_slice(&chunk[..length]);
                if Instant::now() >= deadline {
                    return Err(
                        "main plugin HTTP readiness deadline expired while reading headers".into(),
                    );
                }
                if response.windows(4).any(|window| window == b"\r\n\r\n") {
                    return Ok(response);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(
                        "main plugin HTTP readiness deadline expired while reading headers".into(),
                    );
                }
            }
            Err(error) => return Err(format!("read HTTP readiness headers: {error}")),
        }
    }
}

fn verify_main_readiness_with_timeout(
    address: std::net::SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    use std::io::Write;
    use std::net::TcpStream;
    let deadline = Instant::now() + timeout;
    let mut last_error = String::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let connect_timeout = remaining.min(Duration::from_millis(250));
        match TcpStream::connect_timeout(&address, connect_timeout) {
            Ok(mut stream) => {
                let io_timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(1));
                if io_timeout.is_zero() {
                    last_error = "main plugin HTTP readiness deadline expired".into();
                    break;
                }
                if let Err(error) = stream.set_write_timeout(Some(io_timeout)) {
                    last_error = format!("set HTTP readiness write timeout: {error}");
                } else if let Err(error) = stream.write_all(
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                ) {
                    last_error = error.to_string();
                } else {
                    match read_http_response_headers(&mut stream, deadline) {
                        Ok(response) if http_response_is_200(&response) => return Ok(()),
                        Ok(_) => last_error = "health endpoint did not return HTTP 200".into(),
                        Err(error) => last_error = error,
                    }
                }
            }
            Err(error) => last_error = error.to_string(),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
    Err(format!(
        "{RETRYABLE_READINESS_PREFIX}main plugin HTTP readiness failed: {last_error}"
    ))
}

pub fn commit_after_ready(data_dir: &Path) -> Result<(), String> {
    let root = plugin_root()?;
    let running_executable = std::env::current_exe()
        .map_err(|error| format!("resolve running executable for recovery publication: {error}"))?;
    commit_after_ready_with_paths(
        data_dir,
        &root,
        Path::new(HOST_LIBEXEC),
        Path::new(UNIT_DIR),
        &last_good_path(),
        &running_executable,
    )
}

fn commit_after_ready_with_paths(
    data_dir: &Path,
    root: &Path,
    host_libexec: &Path,
    unit_dir: &Path,
    snapshot_root: &Path,
    running_executable: &Path,
) -> Result<(), String> {
    let Some(mut state) = read_update_state(data_dir)? else {
        return Ok(());
    };
    if state.status != "starting" {
        return Ok(());
    }
    verify_satellite_readiness(data_dir)?;
    log_update_event("UPDATE_READINESS_OK", "checks=main_http,satellites");
    let manifest = validate_manifest(root)?;
    // Publish a standalone recovery image only after readiness has passed.
    // copy_regular_file uses O_NOFOLLOW, a same-directory temporary file,
    // fsync and atomic rename; the host snapshot below then captures it.
    let management_script = packaged_file(root, "scripts/plugin-management.sh")?;
    copy_regular_file(
        &management_script,
        &host_libexec.join("plugin-management.sh"),
        0o755,
    )?;
    let recovery_executable = host_libexec.join("doh-health-monitor-recovery");
    copy_regular_file(running_executable, &recovery_executable, 0o755)?;
    if manifest.build_id != state.target_build_id
        || manifest.config_generation != state.target_config_generation
    {
        return Err("build manifest changed during update transaction".into());
    }
    let satellites_installed = host_libexec.join("plugin-backup.sh").is_file();
    let installed = InstalledState {
        installed_build_id: manifest.build_id.clone(),
        release_id: manifest.release_id.clone(),
        config_generation: manifest.config_generation.clone(),
        satellites_build_id: satellites_installed.then(|| manifest.build_id.clone()),
    };
    write_installed_state(data_dir, &installed)?;
    state.status = "committed".into();
    state.phase = "committed".into();
    write_update_state(data_dir, &state)?;
    // Rotate last-good only after the commit record is durable. A crash before
    // this point keeps the old rollback snapshot; a crash after it is repaired
    // on the next startup by comparing the snapshot build_id.
    snapshot_current_with_paths(root, snapshot_root, host_libexec, unit_dir)?;
    log_update_event(
        "UPDATE_COMMITTED",
        &format!("build_id={}", manifest.build_id),
    );
    Ok(())
}

pub fn reexec_after_rollback(executable: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let metadata = fs::symlink_metadata(executable).map_err(|error| {
        format!(
            "inspect restored plugin executable {}: {error}",
            executable.display()
        )
    })?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != 0
    {
        return Err("restored plugin executable is not a root:root regular file".into());
    }
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let error = Command::new(executable).args(arguments).exec();
    Err(format!(
        "execute restored plugin binary {}: {error}",
        executable.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    static TX03_DAEMON_RELOAD_ATTEMPTS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    static TX03_STOP_SERVICE_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TX03_STOP_SERVICE_MASK: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TX03_START_SERVICE_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TX03_START_SERVICE_MASK: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TX03_AFTER_PLUGIN_RESTORE_ATTEMPTS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static TX03_AFTER_CONFIG_RESTORE_ATTEMPTS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    fn tx03_service_mask(services: &ServiceState) -> usize {
        usize::from(services.bot)
            | (usize::from(services.broker) << 1)
            | (usize::from(services.cleanup_timer) << 2)
            | (usize::from(services.backup_timer) << 3)
    }

    fn tx03_capture_current_services() -> ServiceState {
        ServiceState {
            bot: true,
            broker: true,
            cleanup_timer: false,
            backup_timer: false,
            bot_n_restarts: Some(8),
            broker_n_restarts: Some(3),
        }
    }

    fn tx03_record_stopped_services(services: &ServiceState) -> Result<(), String> {
        TX03_STOP_SERVICE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        TX03_STOP_SERVICE_MASK.store(
            tx03_service_mask(services),
            std::sync::atomic::Ordering::SeqCst,
        );
        Ok(())
    }

    fn tx03_record_started_services(services: &ServiceState) -> Result<(), String> {
        TX03_START_SERVICE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_MASK.store(
            tx03_service_mask(services),
            std::sync::atomic::Ordering::SeqCst,
        );
        Ok(())
    }

    fn tx03_fail_stop_services(services: &ServiceState) -> Result<(), String> {
        TX03_STOP_SERVICE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        TX03_STOP_SERVICE_MASK.store(
            tx03_service_mask(services),
            std::sync::atomic::Ordering::SeqCst,
        );
        Err("injected service stop failure".into())
    }

    fn tx03_fail_start_services(services: &ServiceState) -> Result<(), String> {
        TX03_START_SERVICE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_MASK.store(
            tx03_service_mask(services),
            std::sync::atomic::Ordering::SeqCst,
        );
        Err("injected service activation failure".into())
    }

    fn tx03_noop_daemon_reload() -> Result<(), String> {
        Ok(())
    }

    fn tx03_fail_first_after_plugin_restored() -> Result<(), String> {
        if TX03_AFTER_PLUGIN_RESTORE_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
        {
            Err(format!(
                "{RETRYABLE_ROLLBACK_PREFIX}injected interruption after plugin root restoration"
            ))
        } else {
            Ok(())
        }
    }

    fn tx03_fail_first_after_config_restored() -> Result<(), String> {
        if TX03_AFTER_CONFIG_RESTORE_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
        {
            Err(format!(
                "{RETRYABLE_ROLLBACK_PREFIX}injected interruption after config and installed-state restoration"
            ))
        } else {
            Ok(())
        }
    }

    fn tx03_fail_first_daemon_reload() -> Result<(), String> {
        if TX03_DAEMON_RELOAD_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            Err(format!(
                "{RETRYABLE_ROLLBACK_PREFIX}systemd daemon-reload failed: injected D-Bus outage"
            ))
        } else {
            Ok(())
        }
    }

    fn tx03_process_daemon_reload() -> Result<(), String> {
        match std::env::var("TX03_DAEMON_RELOAD_MODE").as_deref() {
            Ok("fail") => Err(format!(
                "{RETRYABLE_ROLLBACK_PREFIX}systemd daemon-reload failed: injected process-boundary outage"
            )),
            Ok("success" | "crash-after-plugin" | "crash-after-host" | "crash-after-config") => {
                Ok(())
            }
            _ => Err("missing or invalid TX03_DAEMON_RELOAD_MODE".into()),
        }
    }

    fn tx03_process_record_service_event(
        event: &str,
        services: &ServiceState,
    ) -> Result<(), String> {
        use std::io::Write as _;

        let path =
            std::env::var_os("TX03_RECOVERY_EVENTS").ok_or("missing TX03_RECOVERY_EVENTS")?;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| format!("open recovery event log: {error}"))?;
        writeln!(file, "{event}:{}", tx03_service_mask(services))
            .map_err(|error| format!("write recovery event log: {error}"))
    }

    fn tx03_process_stop_services(services: &ServiceState) -> Result<(), String> {
        tx03_process_record_service_event("stop", services)
    }

    fn tx03_process_start_services(services: &ServiceState) -> Result<(), String> {
        tx03_process_record_service_event("start", services)
    }

    fn tx03_process_startup_gate_recover(
        data_dir: &Path,
        root: &Path,
        _executable: &Path,
        state: UpdateState,
        paths: &StartupGatePaths<'_>,
    ) -> Result<(), String> {
        let required_path = |key: &str| {
            std::path::PathBuf::from(
                std::env::var_os(key).unwrap_or_else(|| panic!("missing {key}")),
            )
        };
        let helper = required_path("TX03_HELPER");
        let executable = ensure_external_recovery_target(root, &helper)?;
        recover_rollback_with_paths(
            data_dir,
            root,
            &executable,
            state,
            RollbackRecoveryPaths {
                snapshot_root: paths.snapshot_root,
                host_libexec: paths.host_libexec,
                unit_dir: paths.unit_dir,
                capture_services: paths.capture_services,
                stop_services: paths.stop_services,
                start_services: paths.start_services,
                reload_systemd: paths.reload_systemd,
                systemd_reload: paths.systemd_reload,
                after_plugin_restored: tx03_process_after_plugin_restored,
                after_host_restored: tx03_process_after_host_restored,
                after_config_restored: tx03_process_after_config_restored,
            },
        )
    }

    fn tx03_process_after_plugin_restored() -> Result<(), String> {
        if std::env::var("TX03_DAEMON_RELOAD_MODE").as_deref() == Ok("crash-after-plugin") {
            // Simulate SIGKILL/power-loss semantics: bypass Rust destructors,
            // panic hooks and rollback error persistence.
            unsafe { libc::_exit(86) };
        }
        Ok(())
    }

    fn tx03_process_after_host_restored() -> Result<(), String> {
        if std::env::var("TX03_DAEMON_RELOAD_MODE").as_deref() == Ok("crash-after-host") {
            // Exit after plugin, host libexec and unit files are restored,
            // before config.json and installed-state are rolled back.
            unsafe { libc::_exit(89) };
        }
        Ok(())
    }

    fn tx03_process_after_config_restored() -> Result<(), String> {
        if std::env::var("TX03_DAEMON_RELOAD_MODE").as_deref() == Ok("crash-after-config") {
            // Exit after durable plugin/host/config/installed-state restore,
            // but before any previously active service is started.
            unsafe { libc::_exit(87) };
        }
        Ok(())
    }

    fn tx03_run_recovery_child() {
        let required_path = |key: &str| {
            std::path::PathBuf::from(
                std::env::var_os(key).unwrap_or_else(|| panic!("missing {key}")),
            )
        };
        let data_dir = required_path("TX03_DATA_DIR");
        let root = required_path("TX03_PLUGIN_ROOT");
        let executable = required_path("TX03_HELPER");
        let snapshot = required_path("TX03_SNAPSHOT");
        let host_libexec = required_path("TX03_HOST_LIBEXEC");
        let unit_dir = required_path("TX03_UNIT_DIR");
        let registration_file = required_path("TX03_REGISTRATION_FILE");
        let mode =
            std::env::var("TX03_DAEMON_RELOAD_MODE").expect("missing TX03_DAEMON_RELOAD_MODE");
        if mode == "first" {
            let error =
                verify_update_readiness(&data_dir, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                    .unwrap_err();
            assert!(
                error.contains(RETRYABLE_READINESS_PREFIX),
                "unavailable HTTP readiness endpoint must be retryable: {error}"
            );
            let failed_readiness = read_update_state(&data_dir).unwrap().unwrap();
            assert_eq!(failed_readiness.status, "starting");
            assert_eq!(failed_readiness.phase, "readiness_pending");
            assert!(!failed_readiness.rollback_attempted);
        }
        if mode == "fail" {
            let error =
                verify_update_readiness(&data_dir, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                    .unwrap_err();
            assert!(
                error.contains(RETRYABLE_READINESS_PREFIX),
                "second unavailable HTTP readiness check must be classified as retryable: {error}"
            );
            let failed_readiness = read_update_state(&data_dir).unwrap().unwrap();
            assert_eq!(failed_readiness.status, "rollback_pending");
            assert_eq!(failed_readiness.phase, "readiness_failed");
            assert!(!failed_readiness.rollback_attempted);
        }
        let result = startup_gate_with_runtime(
            &data_dir,
            &root,
            &executable,
            tx03_process_startup_gate_recover,
            StartupGatePaths {
                snapshot_root: &snapshot,
                host_libexec: &host_libexec,
                unit_dir: &unit_dir,
                registration_file: &registration_file,
                capture_services: tx03_capture_current_services,
                stop_services: tx03_process_stop_services,
                start_services: tx03_process_start_services,
                reload_systemd: true,
                systemd_reload: tx03_process_daemon_reload,
            },
        );
        match mode.as_str() {
            "first" => assert!(
                matches!(
                    result.unwrap(),
                    StartupGate::Continue {
                        update_pending: true
                    }
                ),
                "first startup-gate process must claim the single readiness retry"
            ),
            "fail" => {
                let error = result.unwrap_err();
                assert!(
                    error.contains("process-boundary outage"),
                    "startup gate did not surface the injected retryable recovery failure: {error}"
                );
            }
            "success" => assert!(
                matches!(
                    result.unwrap(),
                    StartupGate::RolledBack { executable: path } if path == executable
                ),
                "fresh startup-gate process must complete the persisted rollback"
            ),
            _ => panic!("missing or invalid TX03_DAEMON_RELOAD_MODE"),
        }
    }

    #[test]
    fn sys01_systemctl_runner_distinguishes_success_failure_and_timeout() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-systemctl-runner-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let executable = directory.join("systemctl");

        fs::write(&executable, "#!/bin/sh\nprintf 'ok\n'\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run_systemctl_with_path(&executable, &["status"], Duration::from_secs(1)).unwrap(),
            "ok"
        );

        fs::write(
            &executable,
            "#!/bin/sh\necho 'dbus unavailable' >&2\nexit 1\n",
        )
        .unwrap();
        assert!(
            run_systemctl_with_path(&executable, &["daemon-reload"], Duration::from_secs(1))
                .unwrap_err()
                .contains("dbus unavailable")
        );

        fs::write(&executable, "#!/bin/sh\nsleep 5\n").unwrap();
        let error = run_systemctl_with_path(
            &executable,
            &["stop", "example.service"],
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(error.contains("timed out"), "{error}");

        assert!(
            run_systemctl_with_path(
                &directory.join("missing-systemctl"),
                &["--version"],
                Duration::from_secs(1)
            )
            .unwrap_err()
            .contains("No such file")
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn update_lifecycle_event_messages_have_stable_structured_fields() {
        let events = [
            "UPDATE_BEGIN",
            "UPDATE_SERVICE_STOPPED",
            "UPDATE_ONESHOT_IDLE",
            "UPDATE_SATELLITE_INSTALLED",
            "UPDATE_CONFIG_BACKUP_CREATED",
            "UPDATE_CONFIG_MIGRATED",
            "UPDATE_SERVICE_STARTED",
            "UPDATE_READINESS_OK",
            "UPDATE_READINESS_FAILED",
            "UPDATE_COMMITTED",
            "UPDATE_ROLLBACK_BEGIN",
            "UPDATE_ROLLBACK_RESTORED",
            "UPDATE_ROLLBACK_FAILED",
        ];
        for event in events {
            let message = update_event_message(event, "phase=unit_test");
            assert!(message.starts_with(&format!("event={event} ")), "{message}");
            assert!(!message.contains('\n'));
            assert!(!message.contains('\r'));
        }

        assert_eq!(
            update_event_message("UPDATE_ROLLBACK_FAILED", "classification=retryable"),
            "event=UPDATE_ROLLBACK_FAILED classification=retryable"
        );
    }

    #[test]
    fn update_lifecycle_event_is_emitted_to_stderr_as_a_single_structured_line() {
        const CHILD_ENV: &str = "RUST_CORE_UPDATE_EVENT_STDERR_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            log_update_event(
                "UPDATE_BEGIN",
                "previous_build_id=previous target_build_id=next",
            );
            return;
        }

        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transaction::tests::update_lifecycle_event_is_emitted_to_stderr_as_a_single_structured_line",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child test failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        let event_line = stderr
            .lines()
            .find(|line| line.contains("event=UPDATE_BEGIN"))
            .expect("structured update event was not written to stderr");
        assert!(event_line.contains("[INFO] event=UPDATE_BEGIN"));
        assert!(event_line.contains("previous_build_id=previous"));
        assert!(event_line.contains("target_build_id=next"));
        assert!(!event_line.contains("token="));
        assert!(!event_line.contains("password="));
        assert!(!event_line.contains('\n'));
        assert!(!event_line.contains('\r'));
    }

    #[test]
    fn tx02_rollback_reexecutes_restored_binary_after_live_executable_is_replaced() {
        const TEST_NAME: &str = "transaction::tests::tx02_rollback_reexecutes_restored_binary_after_live_executable_is_replaced";

        // The production re-exec guard deliberately accepts only root:root
        // executables. Re-run this one test under sudo when the test harness
        // itself is unprivileged, matching the daemon's installation model.
        if std::env::var_os("TX02_REEXEC_MARKER").is_some() {
            let marker = std::env::var_os("TX02_REEXEC_MARKER").unwrap();
            fs::write(marker, b"restored binary executed").unwrap();
            return;
        }

        if std::env::var_os("TX02_CHILD").is_some() {
            let ready = PathBuf::from(std::env::var_os("TX02_READY").unwrap());
            let go = PathBuf::from(std::env::var_os("TX02_GO").unwrap());
            let target = PathBuf::from(std::env::var_os("TX02_TARGET").unwrap());
            let marker = std::env::var_os("TX02_MARKER").unwrap();
            fs::write(&ready, b"ready").unwrap();

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !go.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for the parent to finish plugin restore"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }

            let running_image = fs::read_link("/proc/self/exe").unwrap();
            assert!(
                running_image.to_string_lossy().ends_with(" (deleted)"),
                "the old executable should have been replaced before re-exec: {}",
                running_image.display()
            );

            // Keep the marker but remove child mode so the freshly exec'd test
            // binary takes the success branch above instead of restoring again.
            unsafe {
                std::env::remove_var("TX02_CHILD");
                std::env::set_var("TX02_REEXEC_MARKER", marker);
            }
            reexec_after_rollback(&target).unwrap();
            panic!("exec of the restored plugin binary unexpectedly returned");
        }

        if std::env::var_os("TX02_ROOT_MODE").is_none() {
            let executable = std::env::current_exe().unwrap();
            let output = std::process::Command::new("sudo")
                .args(["-n", "env", "TX02_ROOT_MODE=1"])
                .arg(executable)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("run the TX-02 integration test as root (sudo -n)");
            assert!(
                output.status.success(),
                "root-mode TX-02 test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("dhm-tx02-reexec-{}-{nonce}", std::process::id()));
        let root = directory.join("plugin");
        let source = directory.join("snapshot/plugin");
        let root_bin = root.join("bin");
        let source_bin = source.join("bin");
        fs::create_dir_all(&root_bin).unwrap();
        fs::create_dir_all(&source_bin).unwrap();

        let test_binary = std::env::current_exe().unwrap();
        let live_executable = root_bin.join("daemon");
        let snapshot_executable = source_bin.join("daemon");
        fs::copy(&test_binary, &live_executable).unwrap();
        fs::copy(&test_binary, &snapshot_executable).unwrap();

        let ready = directory.join("child.ready");
        let go = directory.join("parent.finished-restore");
        let marker = directory.join("restored.executed");
        let child = std::process::Command::new(&live_executable)
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env("TX02_CHILD", "1")
            .env("TX02_READY", &ready)
            .env("TX02_GO", &go)
            .env("TX02_TARGET", &live_executable)
            .env("TX02_MARKER", &marker)
            .spawn()
            .expect("start the old plugin executable as a separate process");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for the old plugin process to start"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // This is the same staged plugin-tree restore routine used by
        // restore_plugin_snapshot(), with ownership checks enabled.
        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), true)
            .expect("publish the last-good plugin executable over the live image");
        fs::write(&go, b"continue").unwrap();

        let mut child = child;
        let status = loop {
            if marker.exists() {
                break child.wait().expect("wait for restored executable");
            }
            if let Some(status) = child.try_wait().expect("poll restored executable") {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for the restored executable to run"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };

        assert!(status.success(), "restored executable exited with {status}");
        assert_eq!(
            fs::read(&marker).unwrap(),
            b"restored binary executed",
            "the restored binary must create the completion marker after exec"
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn systemd_unit_restore_replays_after_interruption_between_publications() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-systemd-restore-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snapshot = directory.join("snapshot");
        let units_dir = directory.join("systemd");
        fs::create_dir_all(&snapshot).unwrap();
        fs::create_dir_all(&units_dir).unwrap();
        fs::write(snapshot.join(UNITS[0]), b"restored-first").unwrap();
        fs::write(snapshot.join(UNITS[1]), b"restored-second").unwrap();
        fs::write(units_dir.join(UNITS[0]), b"old-first").unwrap();
        fs::write(units_dir.join(UNITS[1]), b"old-second").unwrap();
        fs::write(units_dir.join(UNITS[2]), b"obsolete").unwrap();

        let interrupted = restore_systemd_units_snapshot_with_paths(
            &snapshot,
            &units_dir,
            &directory,
            false,
            |index| {
                if index == 0 {
                    Err("simulated interruption after first unit".into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(interrupted.unwrap_err().contains("simulated interruption"));
        assert_eq!(
            fs::read(units_dir.join(UNITS[0])).unwrap(),
            b"restored-first"
        );
        assert_eq!(fs::read(units_dir.join(UNITS[1])).unwrap(), b"old-second");
        assert!(
            directory
                .join(".doh-health-monitor-systemd-rollback-stage")
                .is_dir()
        );

        restore_systemd_units_snapshot_with_paths(&snapshot, &units_dir, &directory, false, |_| {
            Ok(())
        })
        .unwrap();
        assert_eq!(
            fs::read(units_dir.join(UNITS[0])).unwrap(),
            b"restored-first"
        );
        assert_eq!(
            fs::read(units_dir.join(UNITS[1])).unwrap(),
            b"restored-second"
        );
        assert!(!units_dir.join(UNITS[2]).exists());
        assert!(
            !directory
                .join(".doh-health-monitor-systemd-rollback-stage")
                .exists()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn remove_unit_file_if_present_handles_missing_regular_and_symlink_paths() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-unit-remove-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let regular = directory.join("managed.service");
        fs::write(&regular, b"[Unit]").unwrap();
        remove_unit_file_if_present(&regular).unwrap();
        assert!(!regular.exists());
        remove_unit_file_if_present(&regular).unwrap();

        let target = directory.join("target");
        let link = directory.join("masked.service");
        fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        remove_unit_file_if_present(&link).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());

        let directory_target = directory.join("directory.service");
        fs::create_dir(&directory_target).unwrap();
        assert!(remove_unit_file_if_present(&directory_target).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn last_good_integrity_detects_modified_added_removed_and_mode_changed_files() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-snapshot-integrity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snapshot = directory.join("snapshot");
        fs::create_dir_all(snapshot.join("plugin/bin")).unwrap();
        fs::create_dir_all(snapshot.join("host/systemd")).unwrap();
        fs::write(snapshot.join("plugin/bin/daemon"), b"known-good").unwrap();
        fs::write(snapshot.join("host/systemd/example.service"), b"[Unit]\n").unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();
        validate_last_good_snapshot(&snapshot, false).unwrap();

        fs::write(snapshot.join("plugin/bin/daemon"), b"tampered").unwrap();
        assert!(
            validate_last_good_snapshot(&snapshot, false)
                .unwrap_err()
                .contains("integrity mismatch")
        );

        fs::write(snapshot.join("plugin/bin/daemon"), b"known-good").unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();
        fs::write(snapshot.join("plugin/bin/unexpected"), b"extra").unwrap();
        assert!(
            validate_last_good_snapshot(&snapshot, false)
                .unwrap_err()
                .contains("integrity mismatch")
        );

        fs::remove_file(snapshot.join("plugin/bin/unexpected")).unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();
        fs::remove_file(snapshot.join("host/systemd/example.service")).unwrap();
        assert!(
            validate_last_good_snapshot(&snapshot, false)
                .unwrap_err()
                .contains("integrity mismatch")
        );

        fs::write(snapshot.join("host/systemd/example.service"), b"[Unit]\n").unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();
        fs::set_permissions(
            snapshot.join("plugin/bin/daemon"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            validate_last_good_snapshot(&snapshot, false)
                .unwrap_err()
                .contains("integrity mismatch")
        );

        fs::remove_file(snapshot.join("integrity.json")).unwrap();
        assert!(validate_last_good_snapshot(&snapshot, false).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    fn tx01_snapshot_crash_after_previous_preserved() {
        if std::env::var("TX01_SNAPSHOT_ROTATION_CRASH_AT").as_deref()
            == Ok("after-previous")
        {
            unsafe { libc::_exit(88) };
        }
    }

    fn tx01_snapshot_crash_after_new_published() {
        if std::env::var("TX01_SNAPSHOT_ROTATION_CRASH_AT").as_deref() == Ok("after-publish") {
            unsafe { libc::_exit(89) };
        }
    }

    #[test]
    fn snapshot_rotation_recovers_previous_slot_after_interrupted_publish() {
        const TEST_NAME: &str = "transaction::tests::snapshot_rotation_recovers_previous_slot_after_interrupted_publish";
        if std::env::var_os("TX01_SNAPSHOT_ROTATION_CHILD").is_some() {
            let required_path = |key: &str| {
                std::path::PathBuf::from(
                    std::env::var_os(key).unwrap_or_else(|| panic!("missing {key}")),
                )
            };
            snapshot_current_with_paths_and_hooks(
                &required_path("TX01_SNAPSHOT_ROOT"),
                &required_path("TX01_SNAPSHOT_DESTINATION"),
                &required_path("TX01_SNAPSHOT_HOST"),
                &required_path("TX01_SNAPSHOT_UNITS"),
                tx01_snapshot_crash_after_previous_preserved,
                tx01_snapshot_crash_after_new_published,
            )
            .unwrap();
            panic!("snapshot rotation crash hook did not terminate the child");
        }
        if std::env::var_os("TX01_SNAPSHOT_ROTATION_ROOT").is_none() {
            let output = std::process::Command::new("sudo")
                .args(["-n", "env", "TX01_SNAPSHOT_ROTATION_ROOT=1"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("run last-good rotation test as root (sudo -n)");
            assert!(
                output.status.success(),
                "root-mode snapshot rotation test failed\\nstdout:\\n{}\\nstderr:\\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "dhm-snapshot-rotation-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = directory.join("plugin-root");
        let host = directory.join("host-libexec");
        let units = directory.join("systemd");
        let snapshot = directory.join("last-good");
        let previous = directory.join(".last-good.previous");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(&host).unwrap();
        fs::create_dir_all(&units).unwrap();
        fs::create_dir_all(snapshot.join("plugin/bin")).unwrap();
        fs::create_dir_all(snapshot.join("host/libexec")).unwrap();
        fs::create_dir_all(snapshot.join("host/systemd")).unwrap();
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host.join("host.marker"), b"new-host").unwrap();
        fs::write(units.join(UNITS[0]), b"new-unit").unwrap();
        fs::write(snapshot.join("plugin/old.marker"), b"previous-good").unwrap();
        fs::write(snapshot.join("host/libexec/host.marker"), b"old-host").unwrap();
        fs::write(snapshot.join("host/systemd").join(UNITS[0]), b"old-unit").unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();
        assert!(validate_last_good_snapshot(&snapshot, true).is_ok());

        let run_crash = |mode: &str, expected_code: i32| {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env("TX01_SNAPSHOT_ROTATION_CHILD", "1")
                .env("TX01_SNAPSHOT_ROTATION_CRASH_AT", mode)
                .env("TX01_SNAPSHOT_ROOT", &root)
                .env("TX01_SNAPSHOT_DESTINATION", &snapshot)
                .env("TX01_SNAPSHOT_HOST", &host)
                .env("TX01_SNAPSHOT_UNITS", &units)
                .output()
                .expect("spawn snapshot rotation crash process");
            assert_eq!(
                output.status.code(),
                Some(expected_code),
                "snapshot rotation child must exit at {mode}\\nstdout:\\n{}\\nstderr:\\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };

        // Crash after old last-good has been renamed away but before the staged
        // replacement is published. Startup must restore the old slot.
        run_crash("after-previous", 88);
        assert!(!snapshot.exists());
        assert!(previous.is_dir());
        assert!(validate_last_good_snapshot(&previous, true).is_ok());
        assert!(ensure_snapshot_slot(&snapshot).unwrap());
        assert_eq!(
            fs::read(snapshot.join("plugin/old.marker")).unwrap(),
            b"previous-good"
        );
        assert!(validate_last_good_snapshot(&snapshot, true).is_ok());

        // Crash after the new snapshot is published but before parent fsync and
        // old-slot cleanup. The published snapshot must win and remain valid.
        run_crash("after-publish", 89);
        assert!(snapshot.is_dir());
        assert!(previous.is_dir());
        assert_eq!(
            fs::read(snapshot.join("plugin/plugin.marker")).unwrap(),
            b"new-plugin"
        );
        assert!(validate_last_good_snapshot(&snapshot, true).is_ok());
        assert!(ensure_snapshot_slot(&snapshot).unwrap());
        assert_eq!(
            fs::read(snapshot.join("plugin/plugin.marker")).unwrap(),
            b"new-plugin"
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn snapshot_validation_rejects_nested_symlink_before_restore_mutation() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-snapshot-validation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snapshot = directory.join("snapshot");
        let current = directory.join("current");
        fs::create_dir_all(snapshot.join("nested")).unwrap();
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("working-binary"), b"still-working").unwrap();
        fs::write(directory.join("outside"), b"outside").unwrap();
        std::os::unix::fs::symlink(directory.join("outside"), snapshot.join("nested/escape"))
            .unwrap();

        assert!(
            validate_snapshot_tree(&snapshot, false)
                .unwrap_err()
                .contains("symlink")
        );
        assert_eq!(
            fs::read(current.join("working-binary")).unwrap(),
            b"still-working"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn staged_directory_restore_recovers_each_rename_boundary() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-directory-swap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let target = directory.join("target");
        let staging = directory.join(".target.restore-stage");
        let previous = directory.join(".target.restore-previous");

        // Crash before target rotation: discard incomplete staging and retain target.
        fs::create_dir(&target).unwrap();
        fs::write(target.join("old"), b"old").unwrap();
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("new"), b"new").unwrap();
        recover_directory_swap(&target, &staging, &previous, false).unwrap();
        assert!(target.join("old").exists());
        assert!(!staging.exists());

        // Crash after target -> previous but before staging -> target: finish restore.
        fs::rename(&target, &previous).unwrap();
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("new"), b"new").unwrap();
        recover_directory_swap(&target, &staging, &previous, false).unwrap();
        assert!(target.join("new").exists());
        assert!(!previous.exists());

        // Crash after staging -> target but before previous cleanup: retain new target.
        fs::create_dir(&previous).unwrap();
        fs::write(previous.join("obsolete"), b"obsolete").unwrap();
        recover_directory_swap(&target, &staging, &previous, false).unwrap();
        assert!(target.join("new").exists());
        assert!(!previous.exists());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-plugin-restore-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = directory.join("snapshot/plugin");
        let root = directory.join("plugin");
        let staging = directory.join(".plugin.rollback-stage");
        let previous = directory.join(".plugin.rollback-previous");

        fs::create_dir_all(source.join("bin")).unwrap();
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::write(source.join("bin/daemon"), b"restored-daemon").unwrap();
        fs::write(source.join("bin/helper"), b"restored-helper").unwrap();
        fs::write(source.join("bin/new-helper"), b"new-helper").unwrap();
        fs::write(source.join("etc/config"), b"snapshot-config").unwrap();
        fs::write(source.join("new-plugin-file"), b"new-plugin-file").unwrap();

        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("backup")).unwrap();
        fs::write(root.join("bin/daemon"), b"current-daemon").unwrap();
        fs::write(root.join("bin/helper"), b"current-helper").unwrap();
        fs::write(root.join("bin/obsolete"), b"obsolete-helper").unwrap();
        fs::write(root.join("etc/config"), b"current-config").unwrap();
        fs::write(root.join("obsolete"), b"obsolete-plugin-file").unwrap();
        fs::write(root.join("data/state.json"), b"persistent-state").unwrap();
        fs::write(root.join("backup/archive.tar.gz"), b"persistent-backup").unwrap();
        fs::write(root.join("plugin.log"), b"persistent-log").unwrap();

        // Simulate a crash after the old root entry was moved aside but before
        // the staged snapshot entry was published.
        fs::create_dir_all(staging.join("bin")).unwrap();
        fs::create_dir_all(staging.join("etc")).unwrap();
        fs::write(staging.join("bin/daemon"), b"restored-daemon").unwrap();
        fs::write(staging.join("bin/helper"), b"restored-helper").unwrap();
        fs::write(staging.join("bin/new-helper"), b"new-helper").unwrap();
        fs::write(staging.join("etc/config"), b"snapshot-config").unwrap();
        fs::write(staging.join("new-plugin-file"), b"new-plugin-file").unwrap();
        fs::create_dir_all(&previous).unwrap();
        fs::rename(root.join("etc"), previous.join("etc")).unwrap();

        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), false).unwrap();

        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        assert_eq!(
            fs::read(root.join("bin/helper")).unwrap(),
            b"restored-helper"
        );
        assert_eq!(
            fs::read(root.join("bin/new-helper")).unwrap(),
            b"new-helper"
        );
        assert!(!root.join("bin/obsolete").exists());
        assert_eq!(
            fs::read(root.join("etc/config")).unwrap(),
            b"snapshot-config"
        );
        assert_eq!(
            fs::read(root.join("new-plugin-file")).unwrap(),
            b"new-plugin-file"
        );
        assert!(!root.join("obsolete").exists());
        assert_eq!(
            fs::read(root.join("data/state.json")).unwrap(),
            b"persistent-state"
        );
        assert_eq!(
            fs::read(root.join("backup/archive.tar.gz")).unwrap(),
            b"persistent-backup"
        );
        assert_eq!(
            fs::read(root.join("plugin.log")).unwrap(),
            b"persistent-log"
        );
        assert!(!staging.exists());
        assert!(!previous.exists());

        // Simulate a second crash after the snapshot entry and executable were
        // published, but before previous/staging cleanup completed.
        fs::create_dir_all(staging.join("bin")).unwrap();
        fs::create_dir_all(&previous).unwrap();
        fs::create_dir_all(previous.join("etc")).unwrap();
        fs::write(previous.join("etc/old-config"), b"old").unwrap();
        fs::write(staging.join("etc-config-placeholder"), b"not-in-snapshot").unwrap();
        fs::remove_file(staging.join("etc-config-placeholder")).unwrap();
        fs::write(root.join("bin/daemon"), b"restored-daemon").unwrap();

        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), false).unwrap();
        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        assert_eq!(
            fs::read(root.join("bin/new-helper")).unwrap(),
            b"new-helper"
        );
        assert_eq!(
            fs::read(root.join("new-plugin-file")).unwrap(),
            b"new-plugin-file"
        );
        assert_eq!(
            fs::read(root.join("data/state.json")).unwrap(),
            b"persistent-state"
        );
        assert!(!staging.exists());
        assert!(!previous.exists());

        // Simulate interruption immediately after the complete staging tree
        // and empty previous directory have been durably prepared, before any
        // live plugin entry is rotated.
        fs::create_dir_all(staging.join("bin")).unwrap();
        fs::create_dir_all(staging.join("etc")).unwrap();
        fs::write(staging.join("bin/daemon"), b"restored-daemon").unwrap();
        fs::write(staging.join("bin/helper"), b"restored-helper").unwrap();
        fs::write(staging.join("bin/new-helper"), b"new-helper").unwrap();
        fs::write(staging.join("etc/config"), b"snapshot-config").unwrap();
        fs::write(staging.join("new-plugin-file"), b"new-plugin-file").unwrap();
        fs::create_dir(&previous).unwrap();
        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), false).unwrap();
        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        assert_eq!(
            fs::read(root.join("etc/config")).unwrap(),
            b"snapshot-config"
        );
        assert!(!staging.exists());
        assert!(!previous.exists());

        // Simulate interruption after previous-tree cleanup but before the
        // staging directory cleanup/sync. Recovery must rebuild from the
        // immutable snapshot rather than trust the leftover partial stage.
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("partial"), b"incomplete").unwrap();
        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), false).unwrap();
        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        assert_eq!(
            fs::read(root.join("bin/new-helper")).unwrap(),
            b"new-helper"
        );
        assert_eq!(
            fs::read(root.join("etc/config")).unwrap(),
            b"snapshot-config"
        );
        assert!(!staging.exists());
        assert!(!previous.exists());

        // Simulate interruption after the restored executable has been
        // published, while the staging and previous trees still await cleanup.
        // The retry must verify the published executable and finish cleanup.
        fs::create_dir_all(staging.join("bin")).unwrap();
        fs::create_dir(&previous).unwrap();
        fs::write(previous.join("obsolete-entry"), b"old-plugin-entry").unwrap();
        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        restore_plugin_tree(&source, &root, std::ffi::OsStr::new("daemon"), false).unwrap();
        assert_eq!(
            fs::read(root.join("bin/daemon")).unwrap(),
            b"restored-daemon"
        );
        assert_eq!(
            fs::read(root.join("bin/new-helper")).unwrap(),
            b"new-helper"
        );
        assert!(!staging.exists());
        assert!(!previous.exists());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn packaged_sources_reject_symlinked_parent_directories() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-packaged-source-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = directory.join("plugin");
        let outside = directory.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("tool"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("bin")).unwrap();

        assert!(packaged_file(&root, "bin/tool").is_err());
        assert!(packaged_file(&root, "../outside/tool").is_err());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn relative_manifest_paths_reject_absolute_and_parent_components() {
        assert!(valid_relative_path("bin/doh-health-monitor-telegram-bot"));
        assert!(!valid_relative_path("/usr/local/bin/tool"));
        assert!(!valid_relative_path("../outside"));
        assert!(!valid_relative_path("bin/../outside"));
        assert!(!valid_relative_path(""));
    }

    #[test]
    fn config_generation_defaults_to_legacy_one() {
        assert_eq!(config_generation(r#"{"initialized":false}"#).unwrap(), "1");
        assert_eq!(
            config_generation(r#"{"config_generation":"1.1"}"#).unwrap(),
            "1.1"
        );
        assert!(config_generation(r#"{"config_generation":"2"}"#).is_err());
    }

    #[test]
    fn config_migration_backs_up_generation_one_before_atomic_upgrade() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-config-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config_path = directory.join("config.json");
        // Exact defaults/config.json from historical release c2b5a134.
        // That release stored DNS listeners but had no initialized field.
        let original =
            include_str!("../tests/fixtures/config-generation-1-c2b5a134.json").to_owned();
        fs::write(&config_path, &original).unwrap();

        let backup = prepare_config_migration(&directory, "1.1").unwrap();
        assert_eq!(backup.as_deref(), Some("config.json.gen-1.bak"));
        assert_eq!(
            fs::read(directory.join("config.json.gen-1.bak")).unwrap(),
            original.as_bytes()
        );

        apply_config_migration(&directory, "1.1").unwrap();
        let migrated = fs::read_to_string(&config_path).unwrap();
        assert_eq!(config_generation(&migrated).unwrap(), "1.1");
        let migrated_config = crate::config::Config::from_json(&migrated).unwrap();
        assert_eq!(migrated_config.config_generation, "1.1");
        assert!(migrated_config.initialized);
        assert_eq!(
            migrated_config.dns_listen_udp,
            Some("127.0.0.1:5355".parse().unwrap())
        );
        assert_eq!(
            migrated_config.dns_listen_tcp,
            Some("127.0.0.1:5355".parse().unwrap())
        );
        assert_eq!(
            fs::read(directory.join("config.json.gen-1.bak")).unwrap(),
            original.as_bytes()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn generation_one_config_without_dns_listeners_migrates_as_uninitialized() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-config-uninitialized-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config_path = directory.join("config.json");
        let mut legacy: serde_json::Value =
            serde_json::from_str(&crate::config::Config::default_config().to_json_pretty())
                .unwrap();
        let object = legacy.as_object_mut().unwrap();
        object.remove("config_generation");
        object.remove("initialized");
        let original = serde_json::to_string_pretty(&legacy).unwrap() + "\n";
        fs::write(&config_path, original).unwrap();

        apply_config_migration(&directory, "1.1").unwrap();
        let migrated = fs::read_to_string(&config_path).unwrap();
        let config = crate::config::Config::from_json(&migrated).unwrap();
        assert_eq!(config.config_generation, "1.1");
        assert!(!config.initialized);
        assert_eq!(config.dns_listen_udp, None);
        assert_eq!(config.dns_listen_tcp, None);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn migration_does_not_override_explicit_uninitialized_state() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-config-explicit-uninitialized-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config_path = directory.join("config.json");
        let mut legacy: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/config-generation-1-c2b5a134.json"
        ))
        .unwrap();
        legacy["initialized"] = serde_json::Value::Bool(false);
        let original = serde_json::to_string_pretty(&legacy).unwrap() + "\n";
        fs::write(&config_path, &original).unwrap();

        assert!(apply_config_migration(&directory, "1.1").is_err());
        assert_eq!(fs::read_to_string(&config_path).unwrap(), original);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn migration_does_not_create_backup_for_an_unchanged_generation() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-config-noop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let mut current = crate::config::Config::default_config();
        current.config_generation = "1.1".into();
        fs::write(directory.join("config.json"), current.to_json_pretty()).unwrap();
        assert!(
            prepare_config_migration(&directory, "1.1")
                .unwrap()
                .is_none()
        );
        assert!(!directory.join("config.json.gen-1.bak").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn config_generation_rejects_malformed_and_non_string_values() {
        for raw in [
            "{",
            "null",
            "[]",
            r#"{"config_generation":null}"#,
            r#"{"config_generation":1}"#,
            r#"{"config_generation":true}"#,
            r#"{"config_generation":"1.0"}"#,
            r#"{"config_generation":"2"}"#,
        ] {
            assert!(
                config_generation(raw).is_err(),
                "unexpectedly accepted config generation input: {raw}"
            );
        }
    }

    #[test]
    fn invalid_migration_never_replaces_working_config() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-config-invalid-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config_path = directory.join("config.json");
        let mut value: serde_json::Value =
            serde_json::from_str(&crate::config::Config::default_config().to_json_pretty())
                .unwrap();
        value["config_generation"] = serde_json::Value::String("1".into());
        value["initialized"] = serde_json::Value::String("not-a-boolean".into());
        let original = serde_json::to_string_pretty(&value).unwrap() + "\n";
        fs::write(&config_path, &original).unwrap();

        let backup = prepare_config_migration(&directory, "1.1").unwrap();
        assert_eq!(backup.as_deref(), Some("config.json.gen-1.bak"));
        assert!(apply_config_migration(&directory, "1.1").is_err());

        assert_eq!(fs::read_to_string(&config_path).unwrap(), original);
        assert_eq!(
            fs::read_to_string(directory.join("config.json.gen-1.bak")).unwrap(),
            original
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn tx03_readiness_failure_classification_controls_retry_and_rollback() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-readiness-classification-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let state = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };

        write_update_state(&directory, &state).unwrap();
        persist_readiness_failure(
            &directory,
            &format!("{RETRYABLE_READINESS_PREFIX}management socket is not ready"),
        )
        .unwrap();
        let first_failure = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(first_failure.status, "starting");
        assert_eq!(first_failure.phase, "readiness_pending");
        assert!(claim_readiness_retry(&directory, &first_failure).unwrap());

        let retry_claimed = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(retry_claimed.phase, "readiness_retry");
        persist_readiness_failure(
            &directory,
            &format!("{RETRYABLE_READINESS_PREFIX}management socket is still not ready"),
        )
        .unwrap();
        let second_failure = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(second_failure.status, "rollback_pending");
        assert_eq!(second_failure.phase, "readiness_failed");

        write_update_state(&directory, &state).unwrap();
        persist_readiness_failure(
            &directory,
            &format!("{TERMINAL_READINESS_PREFIX}satellite restart count increased"),
        )
        .unwrap();
        let terminal_failure = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(terminal_failure.status, "rollback_pending");
        assert_eq!(terminal_failure.phase, "readiness_failed");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn tx03_readiness_failure_allows_one_durable_restart_retry() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-readiness-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let state = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };

        assert!(claim_readiness_retry(&directory, &state).unwrap());
        let claimed = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(claimed.status, "starting");
        assert_eq!(claimed.phase, "readiness_retry");
        assert!(!claim_readiness_retry(&directory, &claimed).unwrap());
        assert!(update_is_pending(&claimed));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn tx03_external_recovery_stages_missing_executable_safely() {
        const TEST_NAME: &str =
            "transaction::tests::tx03_external_recovery_stages_missing_executable_safely";
        if std::env::var_os("TX03_EXTERNAL_ROOT_MODE").is_none() {
            let executable = std::env::current_exe().unwrap();
            let output = std::process::Command::new("sudo")
                .args(["-n", "env", "TX03_EXTERNAL_ROOT_MODE=1"])
                .arg(executable)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("run TX-03 executable staging test as root (sudo -n)");
            assert!(
                output.status.success(),
                "root-mode executable staging test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-executable-stage-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = directory.join("plugin");
        let host = directory.join("host");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&host).unwrap();
        let helper = host.join("doh-health-monitor-recovery");
        fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
        let chown = std::process::Command::new("chown")
            .args(["root:root"])
            .arg(&helper)
            .status()
            .expect("chown staged helper fixture");
        assert!(chown.success(), "could not set root:root on helper fixture");

        let executable = ensure_external_recovery_target(&root, &helper).unwrap();
        let metadata = fs::symlink_metadata(&executable).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.gid(), 0);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read(&executable).unwrap(), fs::read(&helper).unwrap());

        let unsafe_bin_root = directory.join("unsafe-bin-root");
        let outside_bin = directory.join("outside-bin");
        fs::create_dir_all(&unsafe_bin_root).unwrap();
        fs::create_dir_all(&outside_bin).unwrap();
        std::os::unix::fs::symlink(&outside_bin, unsafe_bin_root.join("bin")).unwrap();
        assert!(
            ensure_external_recovery_target(&unsafe_bin_root, &helper).is_err(),
            "external recovery must reject a symlinked plugin bin directory"
        );

        let unsafe_executable_root = directory.join("unsafe-executable-root");
        let unsafe_bin = unsafe_executable_root.join("bin");
        fs::create_dir_all(&unsafe_bin).unwrap();
        std::os::unix::fs::symlink(&helper, unsafe_bin.join("doh-health-monitor")).unwrap();
        assert!(
            ensure_external_recovery_target(&unsafe_executable_root, &helper).is_err(),
            "external recovery must reject a symlinked executable slot"
        );

        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn tx03_external_recovery_restores_plugin_host_config_and_installed_state() {
        const TEST_NAME: &str = "transaction::tests::tx03_external_recovery_restores_plugin_host_config_and_installed_state";
        if std::env::var_os("TX03_RECOVERY_CHILD").is_some() {
            tx03_run_recovery_child();
            return;
        }
        if std::env::var_os("TX03_EXTERNAL_ROOT_MODE").is_none() {
            let executable = std::env::current_exe().unwrap();
            let output = std::process::Command::new("sudo")
                .args(["-n", "env", "TX03_EXTERNAL_ROOT_MODE=1"])
                .arg(executable)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("run TX-03 full recovery test as root (sudo -n)");
            assert!(
                output.status.success(),
                "root-mode full recovery test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-full-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = directory.join("plugin");
        let data_dir = root.join("data");
        let snapshot = directory.join("last-good");
        let host_parent = directory.join("host");
        let host_libexec = host_parent.join("doh-health-monitor");
        let unit_parent = directory.join("systemd-root");
        let unit_dir = unit_parent.join("system");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&host_libexec).unwrap();
        fs::create_dir_all(&unit_dir).unwrap();
        fs::create_dir_all(snapshot.join("plugin/bin")).unwrap();
        fs::create_dir_all(snapshot.join("host/libexec")).unwrap();
        fs::create_dir_all(snapshot.join("host/systemd")).unwrap();

        let helper_fixture = directory.join("host-recovery-helper");
        fs::copy(std::env::current_exe().unwrap(), &helper_fixture).unwrap();
        assert!(
            std::process::Command::new("chown")
                .args(["root:root"])
                .arg(&helper_fixture)
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(&helper_fixture, fs::Permissions::from_mode(0o755)).unwrap();
        fs::copy(&helper_fixture, root.join("bin/doh-health-monitor")).unwrap();
        fs::copy(
            &helper_fixture,
            snapshot.join("plugin/bin/doh-health-monitor"),
        )
        .unwrap();
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(snapshot.join("plugin/plugin.marker"), b"old-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(snapshot.join("host/libexec/recovery.marker"), b"old-host").unwrap();
        let previous_config = include_str!("../../defaults/config.json");
        fs::write(data_dir.join("config.json.gen-1.bak"), previous_config).unwrap();
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        fs::write(
            snapshot.join("host/systemd").join(UNITS[0]),
            b"old-bot-unit",
        )
        .unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(
            snapshot.join("host/systemd").join(UNITS[1]),
            b"old-broker-unit",
        )
        .unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }

        let state = UpdateState {
            status: "update_pending".into(),
            phase: "update_started".into(),
            previous_build_id: "old-build".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1.1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new-build".into(),
            target_release_id: "2.0".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: true,
                broker: false,
                cleanup_timer: true,
                backup_timer: false,
                bot_n_restarts: Some(4),
                broker_n_restarts: Some(2),
            },
            config_backup: Some("config.json.gen-1.bak".into()),
            rollback_attempted: false,
        };
        let mut startup_state = state.clone();
        startup_state.status = "starting".into();
        startup_state.phase = "readiness_pending".into();
        write_update_state(&data_dir, &startup_state).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        write_snapshot_integrity_manifest(&snapshot).unwrap();

        TX03_DAEMON_RELOAD_ATTEMPTS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_STOP_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_STOP_SERVICE_MASK.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_MASK.store(0, std::sync::atomic::Ordering::SeqCst);
        let recovery_events = directory.join("recovery-events.log");
        let run_recovery_process = |mode: &str| {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env("TX03_RECOVERY_CHILD", "1")
                .env("TX03_DAEMON_RELOAD_MODE", mode)
                .env("TX03_RECOVERY_EVENTS", &recovery_events)
                .env("TX03_DATA_DIR", &data_dir)
                .env("TX03_PLUGIN_ROOT", &root)
                .env("TX03_HELPER", &helper_fixture)
                .env("TX03_SNAPSHOT", &snapshot)
                .env("TX03_HOST_LIBEXEC", &host_libexec)
                .env("TX03_UNIT_DIR", &unit_dir)
                .env(
                    "TX03_REGISTRATION_FILE",
                    directory.join("registration.json"),
                )
                .output()
                .expect("spawn independent rollback recovery process");
            let expected_crash = match mode {
                "crash-after-plugin" => Some(86),
                "crash-after-host" => Some(89),
                "crash-after-config" => Some(87),
                _ => None,
            };
            if let Some(expected_code) = expected_crash {
                assert_eq!(
                    output.status.code(),
                    Some(expected_code),
                    "recovery child must terminate abruptly in mode {mode}\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            } else {
                assert!(
                    output.status.success(),
                    "recovery child ({mode}) failed\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        };
        run_recovery_process("first");
        let readiness_retry = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(readiness_retry.status, "starting");
        assert_eq!(readiness_retry.phase, "readiness_retry");
        assert!(!readiness_retry.rollback_attempted);
        assert_eq!(
            fs::read(root.join("plugin.marker")).unwrap(),
            b"new-plugin",
            "claiming readiness retry must not start rollback"
        );
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"new-host"
        );
        assert!(
            !recovery_events.exists(),
            "readiness retry must not stop services or enter rollback recovery"
        );

        run_recovery_process("fail");
        let pending = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(pending.status, "rollback_pending");
        assert_eq!(pending.phase, "rollback_retry_pending");
        assert!(pending.rollback_attempted);
        assert!(update_is_pending(&pending));
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(
            fs::read(unit_dir.join(UNITS[0])).unwrap(),
            b"old-bot-unit",
            "unit files are restored before daemon-reload is attempted"
        );
        assert_eq!(
            fs::read(unit_dir.join(UNITS[1])).unwrap(),
            b"old-broker-unit"
        );
        for unit in UNITS.iter().skip(2) {
            assert!(
                !unit_dir.join(unit).exists(),
                "unit absent from last-good snapshot must be removed: {unit}"
            );
        }
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes(),
            "a daemon-reload failure leaves the config checkpoint for the next recovery"
        );
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\n",
            "the first independent process stops the active Bot and Broker and exits"
        );

        run_recovery_process("success");
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\nstop:3\nstart:5\n",
            "the fresh process replays rollback, stops the in-flight services, and restores the saved Bot/cleanup-timer state"
        );

        let recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(recovered.status, "rolled_back");
        assert_eq!(recovered.phase, "rollback_complete");
        assert!(recovered.rollback_attempted);
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        assert_eq!(
            fs::read(unit_dir.join(UNITS[1])).unwrap(),
            b"old-broker-unit"
        );
        for unit in UNITS.iter().skip(2) {
            assert!(
                !unit_dir.join(unit).exists(),
                "retry must keep units absent from last-good snapshot removed: {unit}"
            );
        }
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            previous_config.as_bytes(),
            "the retry must finish config restoration after daemon-reload recovers"
        );
        let installed = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(installed.installed_build_id, "old-build");
        assert_eq!(installed.release_id, "1.0");
        assert_eq!(installed.config_generation, "1.1");
        assert_eq!(
            crate::config_sources::read_regular_text(&data_dir.join("config.json"), CONFIG_LIMIT)
                .unwrap(),
            include_str!("../../defaults/config.json")
        );

        // Simulate an abrupt process death after the plugin root has been
        // restored but before host-level files, config and installed-state.
        // Unlike a returned error, _exit bypasses cleanup and rollback error
        // persistence; a fresh startup-gate process must replay recovery.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        let mut crash_state = state.clone();
        crash_state.status = "starting".into();
        crash_state.phase = "readiness_retry".into();
        crash_state.rollback_attempted = false;
        write_update_state(&data_dir, &crash_state).unwrap();
        fs::write(&recovery_events, b"").unwrap();

        run_recovery_process("crash-after-plugin");
        let crashed = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(crashed.status, "rollback_pending");
        assert_eq!(crashed.phase, "rollback_started");
        assert!(crashed.rollback_attempted);
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"new-host",
            "abrupt exit must leave host files at the target generation"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"new-bot-unit");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes()
        );
        assert_eq!(
            read_installed_state(&data_dir)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "new-build"
        );
        assert_eq!(fs::read_to_string(&recovery_events).unwrap(), "stop:3\n");

        run_recovery_process("success");
        let crash_recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(crash_recovered.status, "rolled_back");
        assert_eq!(crash_recovered.phase, "rollback_complete");
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            previous_config.as_bytes()
        );
        assert_eq!(
            read_installed_state(&data_dir)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "old-build"
        );
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\nstop:3\nstart:5\n"
        );

        // Crash after plugin + host libexec + unit restoration, before config
        // and installed-state restoration. A fresh process must finish the rest.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        let mut host_crash_state = state.clone();
        host_crash_state.status = "starting".into();
        host_crash_state.phase = "readiness_retry".into();
        host_crash_state.rollback_attempted = false;
        write_update_state(&data_dir, &host_crash_state).unwrap();
        fs::write(&recovery_events, b"").unwrap();

        run_recovery_process("crash-after-host");
        let host_crash = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(host_crash.status, "rollback_pending");
        assert_eq!(host_crash.phase, "rollback_started");
        assert!(host_crash.rollback_attempted);
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes()
        );
        assert_eq!(
            read_installed_state(&data_dir)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "new-build"
        );
        assert_eq!(fs::read_to_string(&recovery_events).unwrap(), "stop:3\n");

        run_recovery_process("success");
        let host_crash_recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(host_crash_recovered.status, "rolled_back");
        assert_eq!(host_crash_recovered.phase, "rollback_complete");
        assert_eq!(
            read_installed_state(&data_dir)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "old-build"
        );
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\nstop:3\nstart:5\n"
        );

        // Simulate abrupt process death after the full filesystem/config/
        // installed-state restore but immediately before service activation.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        let mut service_crash_state = state.clone();
        service_crash_state.status = "starting".into();
        service_crash_state.phase = "readiness_retry".into();
        service_crash_state.rollback_attempted = false;
        write_update_state(&data_dir, &service_crash_state).unwrap();
        fs::write(&recovery_events, b"").unwrap();

        run_recovery_process("crash-after-config");
        let service_crash = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(service_crash.status, "rollback_pending");
        assert_eq!(service_crash.phase, "rollback_started");
        assert!(service_crash.rollback_attempted);
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            previous_config.as_bytes()
        );
        assert_eq!(
            read_installed_state(&data_dir)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "old-build"
        );
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\n",
            "abrupt exit must happen before the start-services callback"
        );

        run_recovery_process("success");
        let service_crash_recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(service_crash_recovered.status, "rolled_back");
        assert_eq!(service_crash_recovered.phase, "rollback_complete");
        assert_eq!(
            fs::read_to_string(&recovery_events).unwrap(),
            "stop:3\nstop:3\nstart:5\n"
        );

        // Fault-inject a retryable interruption after config.json and installed-state
        // have been restored, but before any previously active service is started.
        // The second recovery attempt must safely replay the already completed
        // filesystem/config work and then activate services.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        write_update_state(&data_dir, &state).unwrap();
        TX03_AFTER_CONFIG_RESTORE_ATTEMPTS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let post_config_paths = || RollbackRecoveryPaths {
            snapshot_root: &snapshot,
            host_libexec: &host_libexec,
            unit_dir: &unit_dir,
            capture_services: tx03_capture_current_services,
            stop_services: tx03_record_stopped_services,
            start_services: tx03_record_started_services,
            reload_systemd: true,
            systemd_reload: tx03_noop_daemon_reload,
            after_plugin_restored: no_op_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: tx03_fail_first_after_config_restored,
        };
        let interrupted = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            post_config_paths(),
        )
        .unwrap_err();
        assert!(
            interrupted.contains("injected interruption after config"),
            "{interrupted}"
        );
        let pending = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(pending.status, "rollback_pending");
        assert_eq!(pending.phase, "rollback_retry_pending");
        assert!(pending.rollback_attempted);
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            previous_config.as_bytes()
        );
        let installed = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(installed.installed_build_id, "old-build");
        assert_eq!(installed.release_id, "1.0");
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "services must remain stopped when recovery is interrupted before activation"
        );

        assert!(
            recover_pending_rollback_with_paths(
                &data_dir,
                Some(&root),
                Some(&helper_fixture),
                post_config_paths(),
            )
            .unwrap()
        );
        let recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(recovered.status, "rolled_back");
        assert_eq!(recovered.phase, "rollback_complete");
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the retry must activate the previously active services exactly once"
        );

        // Fault-inject the earlier boundary after the plugin root has been
        // restored but before host-level satellites and units are restored.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        write_update_state(&data_dir, &state).unwrap();
        TX03_AFTER_PLUGIN_RESTORE_ATTEMPTS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let post_plugin_paths = || RollbackRecoveryPaths {
            snapshot_root: &snapshot,
            host_libexec: &host_libexec,
            unit_dir: &unit_dir,
            capture_services: tx03_capture_current_services,
            stop_services: tx03_record_stopped_services,
            start_services: tx03_record_started_services,
            reload_systemd: true,
            systemd_reload: tx03_noop_daemon_reload,
            after_plugin_restored: tx03_fail_first_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: no_op_after_config_restored,
        };
        let interrupted_plugin = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            post_plugin_paths(),
        )
        .unwrap_err();
        assert!(
            interrupted_plugin.contains("injected interruption after plugin root"),
            "{interrupted_plugin}"
        );
        let pending_plugin = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(pending_plugin.status, "rollback_pending");
        assert_eq!(pending_plugin.phase, "rollback_retry_pending");
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"new-host",
            "host-level satellites must remain untouched at the plugin/host boundary"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"new-bot-unit");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes()
        );
        let installed_before_host_restore = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(
            installed_before_host_restore.installed_build_id,
            "new-build"
        );
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        assert!(
            recover_pending_rollback_with_paths(
                &data_dir,
                Some(&root),
                Some(&helper_fixture),
                post_plugin_paths(),
            )
            .unwrap()
        );
        let plugin_boundary_recovered = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(plugin_boundary_recovered.status, "rolled_back");
        assert_eq!(plugin_boundary_recovered.phase, "rollback_complete");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        let plugin_boundary_installed = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(plugin_boundary_installed.installed_build_id, "old-build");
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // A service activation failure happens after the filesystem/config
        // snapshot has been restored. It must never be reported as a completed
        // rollback; persist the manual-recovery state instead.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        write_update_state(&data_dir, &state).unwrap();
        TX03_DAEMON_RELOAD_ATTEMPTS.store(1, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let start_failure_paths = || RollbackRecoveryPaths {
            snapshot_root: &snapshot,
            host_libexec: &host_libexec,
            unit_dir: &unit_dir,
            capture_services: tx03_capture_current_services,
            stop_services: tx03_record_stopped_services,
            start_services: tx03_fail_start_services,
            reload_systemd: true,
            systemd_reload: tx03_fail_first_daemon_reload,
            after_plugin_restored: no_op_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: no_op_after_config_restored,
        };
        let start_failure = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            start_failure_paths(),
        )
        .unwrap_err();
        assert!(
            start_failure.contains("injected service activation failure"),
            "{start_failure}"
        );
        let failed = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(failed.status, "rollback_failed");
        assert_eq!(failed.phase, "manual_recovery_required");
        assert!(failed.rollback_attempted);
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"old-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"old-bot-unit");
        assert_eq!(
            fs::read(unit_dir.join(UNITS[1])).unwrap(),
            b"old-broker-unit"
        );
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            previous_config.as_bytes()
        );
        let repeated_start_failure = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            start_failure_paths(),
        )
        .unwrap_err();
        assert!(
            repeated_start_failure.contains("previous rollback attempt was marked failed"),
            "{repeated_start_failure}"
        );
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "manual-recovery state must prevent another service activation attempt"
        );
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"old-plugin");

        // If services cannot be stopped, no plugin/host/config mutation may
        // begin. The external recovery wrapper must persist manual recovery.
        fs::write(root.join("plugin.marker"), b"new-plugin").unwrap();
        fs::write(host_libexec.join("recovery.marker"), b"new-host").unwrap();
        fs::write(unit_dir.join(UNITS[0]), b"new-bot-unit").unwrap();
        fs::write(unit_dir.join(UNITS[1]), b"new-broker-unit").unwrap();
        for unit in UNITS.iter().skip(2) {
            fs::write(unit_dir.join(unit), b"new-unit-not-in-snapshot").unwrap();
        }
        fs::write(data_dir.join("config.json"), format!("{previous_config}\n")).unwrap();
        write_installed_state(
            &data_dir,
            &InstalledState {
                installed_build_id: "new-build".into(),
                release_id: "2.0".into(),
                config_generation: "1.1".into(),
                satellites_build_id: None,
            },
        )
        .unwrap();
        write_update_state(&data_dir, &state).unwrap();
        TX03_STOP_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_STOP_SERVICE_MASK.store(0, std::sync::atomic::Ordering::SeqCst);
        TX03_START_SERVICE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let stop_failure_paths = || RollbackRecoveryPaths {
            snapshot_root: &snapshot,
            host_libexec: &host_libexec,
            unit_dir: &unit_dir,
            capture_services: tx03_capture_current_services,
            stop_services: tx03_fail_stop_services,
            start_services: tx03_record_started_services,
            reload_systemd: true,
            systemd_reload: tx03_fail_first_daemon_reload,
            after_plugin_restored: no_op_after_plugin_restored,
            after_host_restored: no_op_after_host_restored,
            after_config_restored: no_op_after_config_restored,
        };
        let stop_failure = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            stop_failure_paths(),
        )
        .unwrap_err();
        assert!(
            stop_failure.contains("injected service stop failure"),
            "{stop_failure}"
        );
        let failed = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(failed.status, "rollback_failed");
        assert_eq!(failed.phase, "manual_recovery_required");
        assert!(failed.rollback_attempted);
        assert_eq!(
            TX03_STOP_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            TX03_STOP_SERVICE_MASK.load(std::sync::atomic::Ordering::SeqCst),
            0b0011
        );
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "services must not be restarted when the stop operation fails"
        );
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"new-plugin");
        assert_eq!(
            fs::read(host_libexec.join("recovery.marker")).unwrap(),
            b"new-host"
        );
        assert_eq!(fs::read(unit_dir.join(UNITS[0])).unwrap(), b"new-bot-unit");
        assert_eq!(
            fs::read(unit_dir.join(UNITS[1])).unwrap(),
            b"new-broker-unit"
        );
        for unit in UNITS.iter().skip(2) {
            assert_eq!(
                fs::read(unit_dir.join(unit)).unwrap(),
                b"new-unit-not-in-snapshot"
            );
        }
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes()
        );
        let installed = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(installed.installed_build_id, "new-build");
        assert_eq!(installed.release_id, "2.0");
        assert_eq!(installed.config_generation, "1.1");
        let repeated_stop_failure = recover_pending_rollback_with_paths(
            &data_dir,
            Some(&root),
            Some(&helper_fixture),
            stop_failure_paths(),
        )
        .unwrap_err();
        assert!(
            repeated_stop_failure.contains("previous rollback attempt was marked failed"),
            "{repeated_stop_failure}"
        );
        assert_eq!(
            TX03_STOP_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "manual-recovery state must prevent another service stop attempt"
        );
        assert_eq!(
            TX03_START_SERVICE_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(fs::read(root.join("plugin.marker")).unwrap(), b"new-plugin");
        assert_eq!(
            fs::read(data_dir.join("config.json")).unwrap(),
            format!("{previous_config}\n").as_bytes()
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn tx03_external_recovery_preserves_readiness_retry_checkpoint() {
        const TEST_NAME: &str =
            "transaction::tests::tx03_external_recovery_preserves_readiness_retry_checkpoint";
        if std::env::var_os("TX03_EXTERNAL_ROOT_MODE").is_none() {
            let executable = std::env::current_exe().unwrap();
            let output = std::process::Command::new("sudo")
                .args(["-n", "env", "TX03_EXTERNAL_ROOT_MODE=1"])
                .arg(executable)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("run TX-03 external recovery test as root (sudo -n)");
            assert!(
                output.status.success(),
                "root-mode external recovery test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-external-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = directory.join("plugin");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let readiness = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };
        write_update_state(&data_dir, &readiness).unwrap();

        assert!(
            !recover_pending_rollback(&data_dir).unwrap(),
            "host recovery must leave readiness_pending for the one permitted daemon restart"
        );
        let unchanged = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(unchanged.status, "starting");
        assert_eq!(unchanged.phase, "readiness_pending");
        assert!(!unchanged.rollback_attempted);

        let committed = UpdateState {
            status: "committed".into(),
            phase: "commit_complete".into(),
            ..readiness
        };
        write_update_state(&data_dir, &committed).unwrap();
        assert!(
            !recover_pending_rollback(&data_dir).unwrap(),
            "host recovery must not roll back an already committed update"
        );
        let unchanged = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(unchanged.status, "committed");
        assert_eq!(unchanged.phase, "commit_complete");

        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn tx03_daemon_reload_failure_keeps_rollback_pending_for_retry() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-retry-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let state = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };

        persist_rollback_failure(
            &directory,
            &state,
            "retryable rollback: systemd daemon-reload failed: D-Bus unavailable",
        )
        .unwrap();
        let retry = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(retry.status, "rollback_pending");
        assert_eq!(retry.phase, "rollback_retry_pending");
        assert!(retry.rollback_attempted);
        assert!(update_is_pending(&retry));

        persist_rollback_failure(&directory, &state, "snapshot integrity validation failed")
            .unwrap();
        let fatal = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(fatal.status, "rollback_failed");
        assert_eq!(fatal.phase, "manual_recovery_required");
        assert!(!update_is_pending(&fatal));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn update_state_only_treats_incomplete_statuses_as_pending() {
        let state = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };
        assert!(update_is_pending(&state));
        let committed = UpdateState {
            status: "committed".into(),
            ..state.clone()
        };
        assert!(!update_is_pending(&committed));
        let rolled_back = UpdateState {
            status: "rolled_back".into(),
            ..state.clone()
        };
        assert!(!update_is_pending(&rolled_back));

        // A process killed during rollback leaves rollback_pending durable.
        // The next process must be allowed to resume even though the first
        // attempt already set rollback_attempted=true.
        let interrupted_rollback = UpdateState {
            status: "rollback_pending".into(),
            rollback_attempted: true,
            ..state.clone()
        };
        assert!(update_is_pending(&interrupted_rollback));

        // External Panel API recovery can be invoked at every durable
        // pre-readiness checkpoint, including the state after config backup
        // publication but before migration is applied.
        for status in [
            "update_pending",
            "satellites_stopped",
            "satellites_installed",
            "config_backup_created",
            "migration_applied",
            "starting",
            "rollback_pending",
        ] {
            let pending = UpdateState {
                status: status.into(),
                ..state.clone()
            };
            assert!(
                update_is_pending(&pending),
                "external recovery must accept durable pending status {status}"
            );
        }
    }

    #[test]
    #[ignore = "requires the CI-built repository-pinned baseline reader"]
    fn tx05_baseline_reader_reads_current_writer_state() {
        let binary = std::env::var("TX05_BASELINE_BINARY")
            .expect("TX05_BASELINE_BINARY must point to the repository-pinned baseline reader");
        let directory = std::env::temp_dir().join(format!(
            "dhm-tx05-binary-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();

        write_installed_state(
            &directory,
            &InstalledState {
                installed_build_id: "build-written-by-current".into(),
                release_id: "release-current".into(),
                config_generation: "1.1".into(),
                satellites_build_id: Some("satellites-current".into()),
            },
        )
        .unwrap();
        write_update_state(
            &directory,
            &UpdateState {
                status: "rollback_pending".into(),
                phase: "rollback_started".into(),
                previous_build_id: "build-previous".into(),
                previous_release_id: "release-previous".into(),
                previous_config_generation: "1".into(),
                previous_satellites_build_id: Some("satellites-previous".into()),
                target_build_id: "build-written-by-current".into(),
                target_release_id: "release-current".into(),
                target_config_generation: "1.1".into(),
                services: ServiceState {
                    bot: true,
                    broker: false,
                    cleanup_timer: true,
                    backup_timer: false,
                    bot_n_restarts: Some(4),
                    broker_n_restarts: Some(2),
                },
                config_backup: Some("config.json.gen-1.bak".into()),
                rollback_attempted: true,
            },
        )
        .unwrap();

        let output = std::process::Command::new(&binary)
            .arg("tx05-read-state")
            .arg(&directory)
            .output()
            .unwrap_or_else(|error| {
                panic!("run repository-pinned baseline reader {binary}: {error}")
            });
        assert!(
            output.status.success(),
            "baseline reader failed (status {:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        let decoded: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("baseline reader returned invalid JSON: {error}"));
        assert_eq!(
            decoded["installed"]["installed_build_id"],
            "build-written-by-current"
        );
        assert_eq!(decoded["installed"]["config_generation"], "1.1");
        assert_eq!(
            decoded["installed"]["satellites_build_id"],
            "satellites-current"
        );
        assert_eq!(decoded["update"]["status"], "rollback_pending");
        assert_eq!(
            decoded["update"]["target_build_id"],
            "build-written-by-current"
        );
        assert_eq!(decoded["update"]["services"]["bot_n_restarts"], 4);
        assert_eq!(decoded["update"]["config_backup"], "config.json.gen-1.bak");
        assert_eq!(decoded["update"]["rollback_attempted"], true);

        fs::remove_dir_all(directory).unwrap();
    }

    // Frozen v1 schema copied from the pre-TX-05 implementation at
    // 872b80369371854c086db3e791f40fa4fe92dc91. Keep deny_unknown_fields:
    // this is the compatibility constraint imposed by the previous reader.
    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct LegacyInstalledStateV1 {
        installed_build_id: String,
        release_id: String,
        config_generation: String,
        satellites_build_id: Option<String>,
    }

    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct LegacyServiceStateV1 {
        bot: bool,
        broker: bool,
        cleanup_timer: bool,
        backup_timer: bool,
        bot_n_restarts: Option<u64>,
        broker_n_restarts: Option<u64>,
    }

    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct LegacyUpdateStateV1 {
        status: String,
        phase: String,
        previous_build_id: String,
        previous_release_id: String,
        previous_config_generation: String,
        previous_satellites_build_id: Option<String>,
        target_build_id: String,
        target_release_id: String,
        target_config_generation: String,
        services: LegacyServiceStateV1,
        config_backup: Option<String>,
        rollback_attempted: bool,
    }

    #[test]
    fn tx05_state_v1_is_bidirectionally_compatible_with_frozen_previous_schema() {
        let directory = std::env::temp_dir().join(format!(
            "dhm-tx05-state-v1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();

        // New writer -> frozen previous-version reader. deny_unknown_fields
        // makes this fail as soon as a new field leaks into either JSON file.
        let installed = InstalledState {
            installed_build_id: "build-new".into(),
            release_id: "release-new".into(),
            config_generation: "1.1".into(),
            satellites_build_id: Some("satellites-new".into()),
        };
        write_installed_state(&directory, &installed).unwrap();
        let written_installed = fs::read(directory.join("installed-state.json")).unwrap();
        let old_installed: LegacyInstalledStateV1 =
            serde_json::from_slice(&written_installed).unwrap();
        assert_eq!(old_installed.installed_build_id, "build-new");
        assert_eq!(
            old_installed.satellites_build_id.as_deref(),
            Some("satellites-new")
        );

        let update = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "build-old".into(),
            previous_release_id: "release-old".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: Some("satellites-old".into()),
            target_build_id: "build-new".into(),
            target_release_id: "release-new".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: true,
                broker: true,
                cleanup_timer: false,
                backup_timer: true,
                bot_n_restarts: Some(3),
                broker_n_restarts: Some(1),
            },
            config_backup: Some("config.json.gen-1.bak".into()),
            rollback_attempted: false,
        };
        write_update_state(&directory, &update).unwrap();
        let written_update = fs::read(directory.join("update-state.json")).unwrap();
        let old_update: LegacyUpdateStateV1 = serde_json::from_slice(&written_update).unwrap();
        assert_eq!(old_update.target_build_id, "build-new");
        assert_eq!(old_update.services.bot_n_restarts, Some(3));
        assert_eq!(
            old_update.config_backup.as_deref(),
            Some("config.json.gen-1.bak")
        );

        // Frozen previous-version writer -> current reader.
        let legacy_installed = LegacyInstalledStateV1 {
            installed_build_id: "build-legacy".into(),
            release_id: "release-legacy".into(),
            config_generation: "1".into(),
            satellites_build_id: None,
        };
        fs::write(
            directory.join("installed-state.json"),
            serde_json::to_vec(&legacy_installed).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_installed_state(&directory)
                .unwrap()
                .unwrap()
                .installed_build_id,
            "build-legacy"
        );

        let legacy_update = LegacyUpdateStateV1 {
            status: "rollback_pending".into(),
            phase: "rollback_started".into(),
            previous_build_id: "build-legacy".into(),
            previous_release_id: "release-legacy".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "build-new".into(),
            target_release_id: "release-new".into(),
            target_config_generation: "1.1".into(),
            services: LegacyServiceStateV1 {
                bot: false,
                broker: true,
                cleanup_timer: true,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: Some(2),
            },
            config_backup: None,
            rollback_attempted: true,
        };
        fs::write(
            directory.join("update-state.json"),
            serde_json::to_vec(&legacy_update).unwrap(),
        )
        .unwrap();
        let current_update = read_update_state(&directory).unwrap().unwrap();
        assert_eq!(current_update.status, "rollback_pending");
        assert_eq!(current_update.services.broker_n_restarts, Some(2));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn tx03_main_readiness_accepts_only_http_200_health_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 256];
            let length = stream.read(&mut request).unwrap();
            assert!(request[..length].starts_with(b"GET /healthz HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .unwrap();
        });

        verify_main_readiness(address).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn tx03_main_readiness_rejects_non_200_health_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0_u8; 256];
                        let length = stream.read(&mut request).unwrap();
                        assert!(request[..length].starts_with(b"GET /healthz HTTP/1.1\r\n"));
                        stream
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                            )
                            .unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("HTTP readiness test server failed: {error}"),
                }
            }
        });

        let error =
            verify_main_readiness_with_timeout(address, Duration::from_millis(250)).unwrap_err();
        server.join().unwrap();

        assert!(error.starts_with(RETRYABLE_READINESS_PREFIX));
        assert!(error.contains("health endpoint did not return HTTP 200"));
    }

    #[test]
    fn tx03_main_readiness_respects_overall_http_deadline() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 256];
            let length = stream.read(&mut request).unwrap();
            assert!(request[..length].starts_with(b"GET /healthz HTTP/1.1\r\n"));
            std::thread::sleep(Duration::from_millis(700));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        });

        let started = Instant::now();
        let error =
            verify_main_readiness_with_timeout(address, Duration::from_millis(200)).unwrap_err();
        let elapsed = started.elapsed();
        server.join().unwrap();

        assert!(error.starts_with(RETRYABLE_READINESS_PREFIX));
        assert!(error.contains("main plugin HTTP readiness failed"));
        assert!(
            elapsed < Duration::from_millis(500),
            "readiness probe exceeded its 200 ms deadline: {elapsed:?}"
        );
    }

    #[test]
    fn tx03_main_readiness_retry_backoff_does_not_exceed_deadline() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let started = Instant::now();
        let error =
            verify_main_readiness_with_timeout(address, Duration::from_millis(50)).unwrap_err();
        let elapsed = started.elapsed();

        assert!(error.starts_with(RETRYABLE_READINESS_PREFIX));
        assert!(
            elapsed < Duration::from_millis(90),
            "retry backoff exceeded remaining deadline: {elapsed:?}"
        );
    }

    #[test]
    fn tx03_main_readiness_enforces_absolute_deadline_during_fragmented_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /healthz HTTP/1.1\r\n"));

            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: abcdefghijklmnopqrstuvwxyz\r\n\r\n" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        let error =
            verify_main_readiness_with_timeout(address, Duration::from_millis(180)).unwrap_err();
        server.join().unwrap();

        assert!(error.starts_with(RETRYABLE_READINESS_PREFIX));
        assert!(error.contains("deadline expired while reading headers"));
    }

    #[test]
    fn tx03_main_readiness_rejects_truncated_http_200_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 256];
            let length = stream.read(&mut request).unwrap();
            assert!(request[..length].starts_with(b"GET /healthz HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n")
                .unwrap();
        });

        let error =
            verify_main_readiness_with_timeout(address, Duration::from_millis(250)).unwrap_err();
        server.join().unwrap();

        assert!(error.starts_with(RETRYABLE_READINESS_PREFIX));
        assert!(error.contains("main plugin HTTP readiness failed"));
    }

    #[test]
    fn tx03_main_readiness_does_not_wait_for_http_body_or_connection_close() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (release_server, wait_for_release) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /healthz HTTP/1.1\r\n"));

            // Send headers and a partial body together, then keep the connection
            // open. Readiness is defined by the complete header block only.
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial-body")
                .unwrap();
            wait_for_release
                .recv_timeout(Duration::from_secs(2))
                .expect("readiness probe waited for the response body or connection close");
        });

        verify_main_readiness_with_timeout(address, Duration::from_secs(1)).unwrap();
        release_server.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn tx03_main_readiness_handles_fragmented_header_terminator_without_waiting_for_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (release_server, wait_for_release) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /healthz HTTP/1.1\r\n"));

            stream
                .write_all(b"HTTP/1.1 200 OK\r\nX-Fragmented: yes\r")
                .unwrap();
            std::thread::sleep(Duration::from_millis(20));
            stream.write_all(b"\n").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            stream.write_all(b"\r").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            stream.write_all(b"\n").unwrap();

            // Hold the connection open without sending a body. The test
            // releases this server only after readiness has returned.
            wait_for_release
                .recv_timeout(Duration::from_secs(2))
                .expect("readiness probe did not return before the connection closed");
        });

        verify_main_readiness_with_timeout(address, Duration::from_secs(1)).unwrap();
        release_server.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn tx03_http_response_header_reader_rejects_eof_before_header_terminator() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
                .unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();

        let error =
            read_http_response_headers(&mut stream, Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        server.join().unwrap();

        assert!(error.contains("connection closed before response headers completed"));
    }

    #[test]
    fn tx03_http_response_header_reader_rejects_oversized_headers() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(&vec![b'X'; MAX_HTTP_RESPONSE_HEADER_BYTES])
                .unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();

        let error =
            read_http_response_headers(&mut stream, Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        server.join().unwrap();

        assert!(error.contains("headers exceeded 16384 bytes"));
    }

    #[test]
    fn tx03_http_response_header_reader_enforces_exact_size_boundary() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let prefix = b"HTTP/1.1 200 OK\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let padding_length = MAX_HTTP_RESPONSE_HEADER_BYTES - prefix.len() - suffix.len();
        let mut response = prefix.to_vec();
        response.extend(vec![b'a'; padding_length]);
        response.extend_from_slice(suffix);

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_response = response.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&server_response).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        let headers =
            read_http_response_headers(&mut stream, Instant::now() + Duration::from_secs(1))
                .unwrap();
        server.join().unwrap();

        assert_eq!(headers.len(), MAX_HTTP_RESPONSE_HEADER_BYTES);
        assert!(http_response_is_200(&headers));

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let mut oversized_response = response;
        oversized_response.insert(oversized_response.len() - suffix.len(), b'a');
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&oversized_response).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        let error =
            read_http_response_headers(&mut stream, Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        server.join().unwrap();

        assert!(error.contains("headers exceeded 16384 bytes"));
    }

    #[test]
    fn tx03_http_response_header_reader_enforces_absolute_deadline() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: abcdefghijklmnopqrstuvwxyz\r\n\r\n" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        let mut stream = TcpStream::connect(address).unwrap();

        let started = Instant::now();
        let error = read_http_response_headers(&mut stream, started + Duration::from_millis(150))
            .unwrap_err();
        let elapsed = started.elapsed();
        server.join().unwrap();

        assert!(error.contains("deadline expired while reading headers"));
        assert!(
            elapsed < Duration::from_millis(400),
            "HTTP header reader exceeded its absolute deadline: {elapsed:?}"
        );
    }

    #[test]
    fn tx03_http_response_parser_requires_complete_valid_200_status() {
        assert!(http_response_is_200(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert!(http_response_is_200(b"HTTP/1.0 200 OK\r\n\r\n"));
        assert!(http_response_is_200(
            b"HTTP/1.1 200 Healthy service response\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\nConnection: close\r\nX-Trace_Id: abc-123\r\n\r\n"
        ));
        assert!(http_response_is_200(
            b"HTTP/1.1 200 \r\nX-Note:\tvalue\x80\r\n\r\n"
        ));
        assert!(http_response_is_200(
            b"HTTP/1.1 200 OK\r\nX-!#$%&'*+-.^_`|~: \r\nX-Repeat: first\r\nX-Repeat: second\r\n\r\n"
        ));
        assert!(!http_response_is_200(
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n"
        ));
        assert!(!http_response_is_200(b"HTTX/1.1 200 OK\r\n\r\n"));
        assert!(!http_response_is_200(b"HTTP/1.1 2000 OK\r\n\r\n"));
        assert!(!http_response_is_200(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        ));
    }

    #[test]
    fn tx03_http_response_parser_accepts_only_status_code_200() {
        for status in 0_u16..=999 {
            let response = format!("HTTP/1.1 {status:03} Status\r\n\r\n");
            assert_eq!(
                http_response_is_200(response.as_bytes()),
                status == 200,
                "unexpected HTTP readiness decision for status code {status:03}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_validates_every_header_name_byte() {
        for byte in 0_u8..=u8::MAX {
            if matches!(byte, b'\r' | b'\n' | b':') {
                continue;
            }
            let is_token = byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
            let mut response = b"HTTP/1.1 200 OK\r\nX".to_vec();
            response.push(byte);
            response.extend_from_slice(b"Y: value\r\n\r\n");
            assert_eq!(
                http_response_is_200(&response),
                is_token,
                "unexpected HTTP field-name byte classification: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_rejects_non_token_header_name_bytes() {
        for byte in b"()<>@,;?={} " {
            let mut response = b"HTTP/1.1 200 OK\r\nX-Test".to_vec();
            response.push(*byte);
            response.extend_from_slice(b": value\r\n\r\n");
            assert!(
                !http_response_is_200(&response),
                "invalid HTTP header-name byte was accepted: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_handles_empty_values_and_optional_whitespace() {
        for response in [
            &b"HTTP/1.1 200 \r\nX-Empty:\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Empty: \r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Empty:\t\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-OWS: \t \t\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-OWS:\tvalue \t\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-OWS:  value  \r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-First: one\r\nX-Second:\t\r\n\r\n"[..],
        ] {
            assert!(
                http_response_is_200(response),
                "valid empty header value or optional whitespace was rejected: {response:?}"
            );
        }

        for response in [
            &b"HTTP/1.1\t200 OK\r\n\r\n"[..],
            &b"HTTP/1.1  200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test : value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test\t: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: value\n\r\n"[..],
        ] {
            assert!(
                !http_response_is_200(response),
                "invalid whitespace placement was accepted: {response:?}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_accepts_obs_text_in_reason_and_header_values() {
        for byte in 0x80_u8..=0xff {
            let mut response = b"HTTP/1.1 200 ".to_vec();
            response.push(byte);
            response.extend_from_slice(b"\r\nX-Test: value");
            response.push(byte);
            response.extend_from_slice(b"\r\n\r\n");
            assert!(
                http_response_is_200(&response),
                "valid obs-text byte was rejected in HTTP fields: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_validates_every_reason_and_header_value_byte() {
        for byte in 0_u8..=u8::MAX {
            if matches!(byte, b'\r' | b'\n') {
                continue;
            }
            let is_field_value_byte =
                byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80;

            let mut reason_response = b"HTTP/1.1 200 ".to_vec();
            reason_response.push(byte);
            reason_response.extend_from_slice(b"\r\n\r\n");
            assert_eq!(
                http_response_is_200(&reason_response),
                is_field_value_byte,
                "unexpected HTTP reason-phrase byte classification: {byte:#04x}"
            );

            let mut value_response = b"HTTP/1.1 200 OK\r\nX-Test: ".to_vec();
            value_response.push(byte);
            value_response.extend_from_slice(b"\r\n\r\n");
            assert_eq!(
                http_response_is_200(&value_response),
                is_field_value_byte,
                "unexpected HTTP header-value byte classification: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_preserves_reason_and_header_value_byte_classification() {
        for byte in 0_u8..=u8::MAX {
            if matches!(byte, b'\r' | b'\n') {
                continue;
            }
            let is_field_value_byte =
                byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80;

            let mut reason_response = b"HTTP/1.1 200 reason-prefix-".to_vec();
            reason_response.push(byte);
            reason_response.extend_from_slice(b"-reason-suffix\r\n\r\n");
            assert_eq!(
                http_response_is_200(&reason_response),
                is_field_value_byte,
                "unexpected embedded HTTP reason-phrase byte classification: {byte:#04x}"
            );

            let mut value_response = b"HTTP/1.1 200 OK\r\nX-Test: value-prefix-".to_vec();
            value_response.push(byte);
            value_response.extend_from_slice(b"-value-suffix\r\n\r\n");
            assert_eq!(
                http_response_is_200(&value_response),
                is_field_value_byte,
                "unexpected embedded HTTP header-value byte classification: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_rejects_control_bytes_in_reason_and_header_values() {
        for byte in (0x00_u8..=0x1f)
            .chain(std::iter::once(0x7f))
            .filter(|byte| !matches!(*byte, b'\t' | b'\r' | b'\n'))
        {
            let mut reason_response = b"HTTP/1.1 200 ".to_vec();
            reason_response.push(byte);
            reason_response.extend_from_slice(b"reason\r\n\r\n");
            assert!(
                !http_response_is_200(&reason_response),
                "control byte in HTTP reason phrase was accepted: {byte:#04x}"
            );

            let mut value_response = b"HTTP/1.1 200 OK\r\nX-Test: value".to_vec();
            value_response.push(byte);
            value_response.extend_from_slice(b"tail\r\n\r\n");
            assert!(
                !http_response_is_200(&value_response),
                "control byte in HTTP header value was accepted: {byte:#04x}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_rejects_bare_line_breaks_in_status_and_header_values() {
        for response in [
            &b"HTTP/1.1 200 bad\rreason\r\n\r\n"[..],
            &b"HTTP/1.1 200 bad\nreason\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: bad\rvalue\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: bad\nvalue\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: first\r\n second\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: first\r\n\tsecond\r\n\r\n"[..],
        ] {
            assert!(
                !http_response_is_200(response),
                "bare line break or obsolete folded field was accepted: {response:?}"
            );
        }
    }

    #[test]
    fn tx03_http_response_parser_rejects_malformed_status_lines_and_headers() {
        for response in [
            &b"HTTP/1.1 200\r\n\r\n"[..],
            &b"HTTP/1.1 OK reason\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n\r\n"[..],
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\n\n"[..],
            &b"HTTP/1.1 200 OK\r\nMissingColon\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nBad Header: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n: empty-name\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test : whitespace-before-colon\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX/Test: invalid-name-separator\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Te\xffst: non-ascii-name\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n folded: value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: bad\x01value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: bad\x00value\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nX-Test: bad\x7fvalue\r\n\r\n"[..],
            &b"HTTP/1.1 200 bad\x01reason\r\n\r\n"[..],
        ] {
            assert!(
                !http_response_is_200(response),
                "malformed HTTP response was accepted: {response:?}"
            );
        }
    }

    #[test]
    fn tx03_startup_gate_retry_checkpoint_survives_process_restart() {
        fn test_recover_retry(
            _data_dir: &Path,
            _root: &Path,
            _executable: &Path,
            _state: UpdateState,
        ) -> Result<(), String> {
            Err(format!(
                "{RETRYABLE_ROLLBACK_PREFIX}injected daemon-reload outage"
            ))
        }

        fn test_recover_ok(
            data_dir: &Path,
            _root: &Path,
            _executable: &Path,
            mut state: UpdateState,
        ) -> Result<(), String> {
            state.status = "rolled_back".into();
            state.phase = "rollback_complete".into();
            write_update_state(data_dir, &state)
        }

        const TEST_NAME: &str =
            "transaction::tests::tx03_startup_gate_retry_checkpoint_survives_process_restart";
        if let Some(mode) = std::env::var_os("TX03_STARTUP_GATE_CHILD") {
            let data_dir =
                std::path::PathBuf::from(std::env::var_os("TX03_STARTUP_GATE_DATA").unwrap());
            let executable = std::env::current_exe().unwrap();
            let mode = mode.to_str().unwrap();
            let result = startup_gate_with_paths(
                &data_dir,
                &data_dir,
                &executable,
                if mode == "second-fail" {
                    test_recover_retry
                } else {
                    test_recover_ok
                },
            );
            match mode {
                "first" => assert!(matches!(
                    result.unwrap(),
                    StartupGate::Continue {
                        update_pending: true
                    }
                )),
                "second-fail" => {
                    let error = result.unwrap_err();
                    assert!(error.contains("injected daemon-reload outage"));
                }
                "third-success" => assert!(matches!(
                    result.unwrap(),
                    StartupGate::RolledBack { executable: path } if path == executable
                )),
                other => panic!("unknown startup-gate child mode: {other}"),
            }
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "dhm-tx03-startup-gate-process-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let state = UpdateState {
            status: "starting".into(),
            phase: "readiness_pending".into(),
            previous_build_id: "old".into(),
            previous_release_id: "1.0".into(),
            previous_config_generation: "1".into(),
            previous_satellites_build_id: None,
            target_build_id: "new".into(),
            target_release_id: "1.1".into(),
            target_config_generation: "1.1".into(),
            services: ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            },
            config_backup: None,
            rollback_attempted: false,
        };
        write_update_state(&directory, &state).unwrap();

        let executable = std::env::current_exe().unwrap();
        for (mode, expected_status, expected_phase) in [
            ("first", "starting", "readiness_retry"),
            ("second-fail", "rollback_pending", "rollback_retry_pending"),
            ("third-success", "rolled_back", "rollback_complete"),
        ] {
            let output = std::process::Command::new(&executable)
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env("TX03_STARTUP_GATE_CHILD", mode)
                .env("TX03_STARTUP_GATE_DATA", &directory)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "startup-gate child {mode} failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let persisted = read_update_state(&directory).unwrap().unwrap();
            assert_eq!(persisted.status, expected_status);
            assert_eq!(persisted.phase, expected_phase);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn e2e01_startup_gate_executes_update_with_injected_host_paths() {
        const TEST_NAME: &str =
            "transaction::tests::e2e01_startup_gate_executes_update_with_injected_host_paths";

        if std::env::var_os("TX03_RUNTIME_UPDATE_CHILD").is_none() {
            let base = std::env::temp_dir().join(format!(
                "dhm-e2e01-runtime-update-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let output = Command::new("sudo")
                .args(["-n", "env", "TX03_RUNTIME_UPDATE_CHILD=1"])
                .arg(format!("TX03_RUNTIME_UPDATE_ROOT={}", base.display()))
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .output()
                .expect("launch root-owned startup-gate integration test");
            assert!(
                output.status.success(),
                "root startup-gate test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        assert_eq!(unsafe { libc::geteuid() }, 0);
        let base = PathBuf::from(std::env::var_os("TX03_RUNTIME_UPDATE_ROOT").unwrap());
        let root = base.join("plugin");
        fs::create_dir_all(&root).unwrap();
        let data_dir = root.join("data");
        let bin_dir = root.join("bin");
        let host_libexec = base.join("host-libexec");
        let unit_dir = base.join("units");
        let snapshot_root = base.join("state/last-good");
        let registration_file = base.join("registration.json");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&host_libexec).unwrap();
        fs::create_dir_all(&unit_dir).unwrap();
        fs::write(bin_dir.join("doh-health-monitor"), b"current-daemon").unwrap();

        const LEGACY_CONFIG: &str = r#"{"initialized":true,"dns_listen_udp":"127.0.0.1:5533","dns_listen_tcp":"127.0.0.1:5533","http_listen":"127.0.0.1:18765","reload_interval_seconds":5,"dns_query_timeout_seconds":15,"doh_timeout_seconds":10,"dns_max_concurrent":256,"health":{"interval_seconds":1500,"timeout_seconds":5,"failure_threshold":1,"success_threshold":1},"cache":{"enabled":false,"min_ttl_seconds":0,"max_ttl_seconds":1,"negative_ttl_seconds":0,"stale_ttl_seconds":0,"max_entries":0,"max_bytes":0},"upstreams":[{"id":"one","name":"One"}],"groups":[{"id":"google","upstreams":["one"]}]}"#;
        fs::write(data_dir.join("config.json"), LEGACY_CONFIG).unwrap();

        let artifacts = [
            (
                "telegram-bot",
                "telegram",
                "bin/doh-health-monitor-telegram-bot",
                "/usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot",
            ),
            (
                "management-broker",
                "telegram",
                "bin/doh-health-monitor-management-broker",
                "/usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker",
            ),
            (
                "plugin-management",
                "telegram",
                "scripts/plugin-management.sh",
                "/usr/local/libexec/doh-health-monitor/plugin-management.sh",
            ),
            (
                "telegram-cleanup",
                "telegram",
                "scripts/telegram-bot-cleanup.sh",
                "/usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh",
            ),
            (
                "plugin-backup",
                "always",
                "scripts/plugin-backup.sh",
                "/usr/local/libexec/doh-health-monitor/plugin-backup.sh",
            ),
        ];
        let mut satellites = Vec::new();
        for (name, scope, source, target) in artifacts {
            let source_path = root.join(source);
            fs::create_dir_all(source_path.parent().unwrap()).unwrap();
            fs::write(&source_path, format!("fixture-{name}")).unwrap();
            fs::set_permissions(&source_path, fs::Permissions::from_mode(0o755)).unwrap();
            satellites.push(SatelliteArtifact {
                name: name.into(),
                scope: scope.into(),
                source: source.into(),
                target: target.into(),
                sha256: sha256_file(&source_path).unwrap(),
                mode: 0o755,
            });
        }
        let manifest = BuildManifest {
            format_version: 1,
            build_id: "e2e01-target-build".into(),
            release_id: "e2e01-target-release".into(),
            config_generation: "1.1".into(),
            satellites,
        };
        let manifest_json = serde_json::json!({
            "format_version": manifest.format_version,
            "build_id": manifest.build_id,
            "release_id": manifest.release_id,
            "config_generation": manifest.config_generation,
            "satellites": manifest
                .satellites
                .iter()
                .map(|artifact| serde_json::json!({
                    "name": artifact.name,
                    "scope": artifact.scope,
                    "source": artifact.source,
                    "target": artifact.target,
                    "sha256": artifact.sha256,
                    "mode": artifact.mode,
                }))
                .collect::<Vec<_>>(),
        });
        fs::write(
            root.join("build-manifest.json"),
            serde_json::to_vec_pretty(&manifest_json).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("config-schema.json"),
            br#"{"schema_version":1,"current_generation":"1.1"}"#,
        )
        .unwrap();

        let events = root.join("service-events");
        unsafe { std::env::set_var("TX03_RUNTIME_UPDATE_EVENTS", &events) };
        fn record_service_event(event: &str) {
            let path = PathBuf::from(std::env::var_os("TX03_RUNTIME_UPDATE_EVENTS").unwrap());
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            writeln!(file, "{event}").unwrap();
        }
        fn capture_test_services() -> ServiceState {
            record_service_event("capture");
            ServiceState {
                bot: false,
                broker: false,
                cleanup_timer: false,
                backup_timer: false,
                bot_n_restarts: None,
                broker_n_restarts: None,
            }
        }
        fn stop_test_services(_: &ServiceState) -> Result<(), String> {
            record_service_event("stop");
            Ok(())
        }
        fn start_test_services(_: &ServiceState) -> Result<(), String> {
            record_service_event("start");
            Ok(())
        }
        fn unused_test_recovery(
            _: &Path,
            _: &Path,
            _: &Path,
            _: UpdateState,
            _: &StartupGatePaths<'_>,
        ) -> Result<(), String> {
            Err("unexpected rollback callback".into())
        }

        let executable = bin_dir.join("doh-health-monitor");
        let result = startup_gate_with_runtime(
            &data_dir,
            &root,
            &executable,
            unused_test_recovery,
            StartupGatePaths {
                snapshot_root: &snapshot_root,
                host_libexec: &host_libexec,
                unit_dir: &unit_dir,
                registration_file: &registration_file,
                capture_services: capture_test_services,
                stop_services: stop_test_services,
                start_services: start_test_services,
                reload_systemd: false,
                systemd_reload: || Ok(()),
            },
        )
        .unwrap();

        assert_eq!(
            result,
            StartupGate::Continue {
                update_pending: true
            }
        );
        let state = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(state.status, "starting");
        assert_eq!(state.phase, "readiness_pending");
        assert_eq!(state.target_build_id, "e2e01-target-build");
        assert_eq!(state.previous_config_generation, "1");
        assert_eq!(state.target_config_generation, "1.1");
        let migrated =
            crate::config_sources::read_regular_text(&data_dir.join("config.json"), CONFIG_LIMIT)
                .unwrap();
        assert_eq!(config_generation(&migrated).unwrap(), "1.1");
        assert!(migrated.contains("\"initialized\": true"));
        assert_eq!(
            fs::read_to_string(&events).unwrap(),
            "capture\nstop\nstart\n"
        );
        assert!(snapshot_root.join("plugin/build-manifest.json").is_file());
        assert_eq!(
            fs::read(host_libexec.join("plugin-backup.sh")).unwrap(),
            b"fixture-plugin-backup"
        );
        assert!(
            !host_libexec
                .join("doh-health-monitor-telegram-bot")
                .exists()
        );
        assert!(data_dir.join("config.json.gen-1.bak").is_file());
        assert!(validate_last_good_snapshot(&snapshot_root, true).is_ok());
        assert!(read_installed_state(&data_dir).unwrap().is_none());

        // Exercise the same HTTP readiness probe used by the daemon before
        // allowing the durable update commit to proceed.
        let health_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let health_address = health_listener.local_addr().unwrap();
        let health_server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = health_listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /healthz HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .unwrap();
        });
        verify_update_readiness(&data_dir, health_address).unwrap();
        health_server.join().unwrap();
        let ready_state = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(ready_state.status, "starting");
        assert_eq!(ready_state.phase, "readiness_pending");

        let running_executable = bin_dir.join("doh-health-monitor");
        commit_after_ready_with_paths(
            &data_dir,
            &root,
            &host_libexec,
            &unit_dir,
            &snapshot_root,
            &running_executable,
        )
        .unwrap();

        let committed = read_update_state(&data_dir).unwrap().unwrap();
        assert_eq!(committed.status, "committed");
        assert_eq!(committed.phase, "committed");
        let installed = read_installed_state(&data_dir).unwrap().unwrap();
        assert_eq!(installed.installed_build_id, "e2e01-target-build");
        assert_eq!(installed.release_id, "e2e01-target-release");
        assert_eq!(installed.config_generation, "1.1");
        assert_eq!(
            installed.satellites_build_id.as_deref(),
            Some("e2e01-target-build")
        );
        assert!(host_libexec.join("plugin-management.sh").is_file());
        assert!(host_libexec.join("doh-health-monitor-recovery").is_file());
        assert!(snapshot_matches_build(&snapshot_root, "e2e01-target-build"));
        assert!(validate_last_good_snapshot(&snapshot_root, true).is_ok());

        fs::remove_dir_all(&base).unwrap();
    }
}
