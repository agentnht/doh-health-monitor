//! Parsers for the two line-oriented ActiveDoH source files.
//!
//! The accepted syntax mirrors config_sources.go: provider rows are
//! "id;https://host/path"; health rows are
//! "domain;qtypes;required;http_url;expected_status;verify_oidc".

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_LOCAL_HOST_ENTRIES: usize = 1_000;
pub const MAX_LOCAL_HOST_IPS_PER_FAMILY: usize = 16;
pub const MAX_SOURCE_FILE_BYTES: usize = 2 * 1024 * 1024;

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct ConfigSources {
    pub providers: Vec<DoHProvider>,
    pub checks: Vec<HealthCheck>,
    pub local_hosts: BTreeMap<String, LocalHost>,
}

pub fn initialize_files(data_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create plugin data directory: {e}"))?;
    #[cfg(unix)]
    fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("secure plugin data directory: {e}"))?;
    ensure_embedded_file(
        &data_dir.join("config.json"),
        include_str!("../../defaults/config.json"),
    )?;
    ensure_embedded_file(
        &data_dir.join("doh-servers.txt"),
        include_str!("../../defaults/doh-servers.txt"),
    )?;
    ensure_embedded_file(
        &data_dir.join("tst-domen.txt"),
        include_str!("../../defaults/tst-domen.txt"),
    )?;
    ensure_embedded_file(
        &data_dir.join("local-hosts.txt"),
        include_str!("../../defaults/local-hosts.txt"),
    )?;
    Ok(())
}

fn ensure_embedded_file(path: &Path, contents: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() as usize > MAX_SOURCE_FILE_BYTES
            {
                return Err(format!(
                    "{} must be a regular non-symlink file within the size limit",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            atomic_create(path, contents.as_bytes())
        }
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn atomic_create(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or("configuration path has no parent directory")?;
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid configuration file name")?;
    let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp: PathBuf = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|e| format!("create temporary {}: {e}", temp.display()))?;
    let write_result = file.write_all(contents).and_then(|_| file.sync_all());
    drop(file);
    if let Err(e) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(format!("write temporary {}: {e}", temp.display()));
    }
    let linked = fs::hard_link(&temp, path);
    let _ = fs::remove_file(&temp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure_existing_regular_file(path)
        }
        Err(e) => Err(format!("publish {}: {e}", path.display())),
    }
}

fn ensure_existing_regular_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() as usize > MAX_SOURCE_FILE_BYTES
    {
        return Err(format!(
            "{} must be a regular non-symlink file within the size limit",
            path.display()
        ));
    }
    Ok(())
}

/// Atomically create or replace a regular file under an existing, non-symlink
/// parent directory. The caller supplies the file-specific size limit.
pub(crate) fn atomic_write_limited(
    path: &Path,
    contents: &[u8],
    max_bytes: usize,
) -> Result<(), String> {
    if contents.len() > max_bytes {
        return Err(format!(
            "{} exceeds the {max_bytes}-byte write limit",
            path.display()
        ));
    }
    let parent = path.parent().ok_or("atomic write path has no parent")?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|error| format!("inspect parent {}: {error}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "parent {} must be a real directory, not a symlink",
            parent.display()
        ));
    }
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("atomic write path has an invalid filename")?;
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
    let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| format!("create temporary {}: {error}", temporary.display()))?;
    let write_result = file.write_all(contents).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary);
        return Err(format!("write temporary {}: {error}", temporary.display()));
    }
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("publish {}: {error}", path.display()));
    }
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync parent directory {}: {error}", parent.display()))?;
    Ok(())
}

pub fn atomic_write_regular_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => atomic_replace_regular_file(path, contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            atomic_create(path, contents)?;
            if read_regular_text(path, MAX_SOURCE_FILE_BYTES)
                .is_ok_and(|current| current.as_bytes() == contents)
            {
                Ok(())
            } else {
                atomic_replace_regular_file(path, contents)
            }
        }
        Err(error) => Err(format!("inspect {}: {error}", path.display())),
    }
}

pub fn atomic_replace_regular_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    ensure_existing_regular_file(path)?;
    if contents.len() > MAX_SOURCE_FILE_BYTES {
        return Err(format!("{} exceeds the size limit", path.display()));
    }
    if read_regular_text(path, MAX_SOURCE_FILE_BYTES)
        .is_ok_and(|current| current.as_bytes() == contents)
    {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or("configuration path has no parent directory")?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("invalid configuration file name")?;
    let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|error| format!("create temporary {}: {error}", temp.display()))?;
    let result = file.write_all(contents).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temp);
        return Err(format!("write temporary {}: {error}", temp.display()));
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("replace {}: {error}", path.display()));
    }
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync config directory {}: {error}", parent.display()))?;
    Ok(())
}

pub fn read_regular_text(path: &Path, limit: usize) -> Result<String, String> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);

    // Validate the opened descriptor, not a prior path lookup, so replacing the
    // directory entry with a symlink between check and read cannot redirect data.
    let file = options.open(path).map_err(|error| {
        format!(
            "open {} without following symlinks: {error}",
            path.display()
        )
    })?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "{} must be a regular non-symlink file",
            path.display()
        ));
    }
    if metadata.len() > limit as u64 {
        return Err(format!("{} exceeds the size limit", path.display()));
    }

    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut data)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if data.len() > limit {
        return Err(format!("{} exceeds the size limit", path.display()));
    }
    String::from_utf8(data).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

pub fn read_sources(data_dir: &Path) -> Result<ConfigSources, String> {
    let doh = read_regular_text(&data_dir.join("doh-servers.txt"), MAX_SOURCE_FILE_BYTES)?;
    let checks = read_regular_text(&data_dir.join("tst-domen.txt"), MAX_SOURCE_FILE_BYTES)?;
    let hosts = read_regular_text(&data_dir.join("local-hosts.txt"), MAX_SOURCE_FILE_BYTES)?;
    let providers = parse_doh_servers(&doh).map_err(|e| format!("doh-servers.txt: {e}"))?;
    let checks = parse_health_checks(&checks).map_err(|e| format!("tst-domen.txt: {e}"))?;
    let local_hosts = parse_local_hosts(&hosts).map_err(|e| format!("local-hosts.txt: {e}"))?;
    Ok(ConfigSources {
        providers,
        checks,
        local_hosts,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalHost {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoHProvider {
    pub id: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthCheck {
    pub domain: String,
    pub qtypes: Vec<u16>,
    pub required: bool,
    pub http_url: Option<String>,
    pub expected_status: Vec<u16>,
    pub verify_oidc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for SourceParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}
impl std::error::Error for SourceParseError {}

fn error(line: usize, message: impl Into<String>) -> SourceParseError {
    SourceParseError {
        line,
        message: message.into(),
    }
}

pub fn parse_local_hosts(data: &str) -> Result<BTreeMap<String, LocalHost>, SourceParseError> {
    if data.len() > MAX_SOURCE_FILE_BYTES {
        return Err(error(1, "file exceeds the size limit"));
    }
    let mut entries = BTreeMap::new();
    for (index, raw) in data.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split(';').collect();
        if fields.len() != 3 {
            return Err(error(
                line_no,
                "expected hostname;ipv4[,ipv4...];ipv6[,ipv6...]",
            ));
        }
        let hostname = normalize_domain(fields[0]);
        if !valid_local_hostname(&hostname) {
            return Err(error(line_no, format!("invalid hostname {:?}", fields[0])));
        }
        let ipv4 = parse_local_ip_list(fields[1], true).map_err(|e| error(line_no, e))?;
        let ipv6 = parse_local_ip_list(fields[2], false).map_err(|e| error(line_no, e))?;
        if entries.contains_key(&hostname) {
            return Err(error(line_no, format!("duplicate hostname {hostname:?}")));
        }
        entries.insert(hostname, LocalHost { ipv4, ipv6 });
        if entries.len() > MAX_LOCAL_HOST_ENTRIES {
            return Err(error(
                line_no,
                format!("more than {MAX_LOCAL_HOST_ENTRIES} host entries"),
            ));
        }
    }
    Ok(entries)
}

fn parse_local_ip_list(raw: &str, want_v4: bool) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw.split(',') {
        let value = item.trim();
        let ip = value
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid IP address {value:?}"))?;
        let normalized = match ip {
            IpAddr::V4(v4) if want_v4 => v4.to_string(),
            IpAddr::V6(v6) if want_v4 => v6
                .to_ipv4_mapped()
                .map(|v| v.to_string())
                .ok_or_else(|| format!("IP address {value:?} has the wrong address family"))?,
            IpAddr::V6(v6) if !want_v4 && v6.to_ipv4_mapped().is_none() => v6.to_string(),
            _ => return Err(format!("IP address {value:?} has the wrong address family")),
        };
        if !seen.insert(normalized.clone()) {
            return Err(format!("duplicate IP address {normalized:?}"));
        }
        out.push(normalized);
        if out.len() > MAX_LOCAL_HOST_IPS_PER_FAMILY {
            return Err(format!(
                "at most {MAX_LOCAL_HOST_IPS_PER_FAMILY} addresses are allowed per family"
            ));
        }
    }
    Ok(out)
}

fn valid_local_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.split('.').all(|label| {
        let label = label.strip_prefix('_').unwrap_or(label);
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub fn parse_doh_servers(data: &str) -> Result<Vec<DoHProvider>, SourceParseError> {
    if data.is_empty() {
        return Err(error(
            1,
            "file is empty; keep the header comment even when no providers are configured",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut providers = Vec::new();
    for (index, raw) in data.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_id, raw_url)) = line.split_once(';') else {
            return Err(error(line_no, "expected id;https://host/dns-query"));
        };
        let id = raw_id.trim().to_ascii_lowercase();
        let url = raw_url.trim();
        if !valid_provider_id(&id) {
            return Err(error(line_no, format!("invalid provider ID {id:?}")));
        }
        if id == "system-dns" {
            return Err(error(
                line_no,
                "system-dns is not an ActiveDoH candidate; delete this row",
            ));
        }
        if !seen.insert(id.clone()) {
            return Err(error(line_no, format!("duplicate provider ID {id:?}")));
        }
        if !valid_https_url(url, false) {
            return Err(error(
                line_no,
                "endpoint must be an HTTPS URL with a path and without userinfo or fragment",
            ));
        }
        providers.push(DoHProvider {
            id,
            url: url.to_owned(),
        });
    }
    Ok(providers)
}

pub fn parse_health_checks(data: &str) -> Result<Vec<HealthCheck>, SourceParseError> {
    let mut seen = BTreeSet::new();
    let mut checks = Vec::new();
    for (index, raw) in data.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.splitn(6, ';').collect();
        if fields.len() != 6 {
            return Err(error(
                line_no,
                "expected domain;qtypes;required;http_url;expected_status;verify_oidc",
            ));
        }
        let domain = normalize_domain(fields[0]);
        if !valid_hostname(&domain) {
            return Err(error(line_no, format!("invalid domain {:?}", fields[0])));
        }
        if !seen.insert(domain.clone()) {
            return Err(error(line_no, format!("duplicate domain {domain:?}")));
        }
        let qtypes = parse_qtypes(fields[1]).map_err(|e| error(line_no, e))?;
        let required =
            parse_flag(fields[2]).map_err(|e| error(line_no, format!("required: {e}")))?;
        let http_url = fields[3].trim();
        let expected_status = parse_statuses(fields[4]).map_err(|e| error(line_no, e))?;
        let verify_oidc =
            parse_flag(fields[5]).map_err(|e| error(line_no, format!("verify_oidc: {e}")))?;
        if http_url.is_empty() {
            if !expected_status.is_empty() || verify_oidc {
                return Err(error(
                    line_no,
                    "expected_status and verify_oidc require http_url",
                ));
            }
        } else if !valid_https_url(http_url, true)
            || !url_hostname(http_url).is_some_and(|h| h.eq_ignore_ascii_case(&domain))
        {
            return Err(error(
                line_no,
                "http_url must be HTTPS on the same hostname as domain",
            ));
        }
        if verify_oidc
            && (http_url.contains('?') || !http_url.ends_with("/.well-known/openid-configuration"))
        {
            return Err(error(
                line_no,
                "verify_oidc requires an exact OIDC discovery URL without query, fragment or trailing slash",
            ));
        }
        checks.push(HealthCheck {
            domain,
            qtypes,
            required,
            http_url: (!http_url.is_empty()).then(|| http_url.to_owned()),
            expected_status,
            verify_oidc,
        });
    }
    if checks.is_empty() {
        return Err(error(1, "no health checks configured"));
    }
    Ok(checks)
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '-' | '_' | '.'))
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_matches('.').to_ascii_lowercase()
}

fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn parse_flag(raw: &str) -> Result<bool, String> {
    match raw.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(format!("expected 0 or 1, got {other:?}")),
    }
}

fn parse_qtypes(raw: &str) -> Result<Vec<u16>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw.trim().split(',') {
        let name = item.trim().to_ascii_uppercase();
        let value = match name.as_str() {
            "A" => 1,
            "NS" => 2,
            "CNAME" => 5,
            "SOA" => 6,
            "PTR" => 12,
            "MX" => 15,
            "TXT" => 16,
            "AAAA" => 28,
            "SRV" => 33,
            "SVCB" => 64,
            "HTTPS" => 65,
            "CAA" => 257,
            _ => name
                .parse::<u16>()
                .ok()
                .filter(|v| *v != 0)
                .ok_or_else(|| format!("unsupported DNS qtype {item:?}"))?,
        };
        if !seen.insert(value) {
            return Err(format!("duplicate DNS qtype {name}"));
        }
        out.push(value);
    }
    if out.is_empty() {
        return Err("qtypes must contain one or more comma-separated DNS types".into());
    }
    Ok(out)
}

fn parse_statuses(raw: &str) -> Result<Vec<u16>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw.split(',') {
        let value = item
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|v| (100..=599).contains(v))
            .ok_or_else(|| format!("invalid expected HTTP status {item:?}"))?;
        if !seen.insert(value) {
            return Err(format!("duplicate expected HTTP status {value}"));
        }
        out.push(value);
    }
    Ok(out)
}

pub fn valid_https_url(raw: &str, allow_empty_path: bool) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if raw.contains('#') || rest.is_empty() {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = url_hostname(raw);
    if !host.is_some_and(|h| !h.is_empty() && !h.bytes().any(|b| b.is_ascii_whitespace())) {
        return false;
    }
    let path = rest.strip_prefix(authority).unwrap_or("");
    allow_empty_path || path.starts_with('/')
}

fn url_hostname(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':')?;
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !port.parse::<u16>().is_ok_and(|p| p > 0)
            {
                return None;
            }
        }
        host
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty()
            || host.contains(':')
            || port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|p| p > 0)
        {
            return None;
        }
        host
    } else {
        authority
    };
    Some(host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn read_regular_text_opens_the_file_without_following_symlinks() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rust-safe-read-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let original = root.join("source.txt");
        let link = root.join("link.txt");
        let directory = root.join("directory");
        fs::write(&original, "safe contents\n").unwrap();
        fs::create_dir(&directory).unwrap();
        symlink(&original, &link).unwrap();

        assert_eq!(read_regular_text(&original, 64).unwrap(), "safe contents\n");
        assert!(read_regular_text(&link, 64).is_err());
        assert!(read_regular_text(&directory, 64).is_err());
        assert!(
            read_regular_text(&original, 4)
                .unwrap_err()
                .contains("size limit")
        );
        fs::write(&original, [0xff, 0xfe]).unwrap();
        assert!(
            read_regular_text(&original, 64)
                .unwrap_err()
                .contains("UTF-8")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_limited_rejects_symlink_parent_and_target() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rust-atomic-write-{}-{nonce}", std::process::id()));
        let real_parent = root.join("real");
        fs::create_dir_all(&real_parent).unwrap();
        let parent_link = root.join("parent-link");
        symlink(&real_parent, &parent_link).unwrap();

        let regular = real_parent.join("state.txt");
        atomic_write_limited(&regular, b"safe", 64).unwrap();
        assert_eq!(fs::read(&regular).unwrap(), b"safe");
        assert!(atomic_write_limited(&regular, b"too large", 3).is_err());

        let target = root.join("target.txt");
        fs::write(&target, b"keep").unwrap();
        let target_link = real_parent.join("linked-state.txt");
        symlink(&target, &target_link).unwrap();
        assert!(atomic_write_limited(&target_link, b"replace", 64).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");

        assert!(atomic_write_limited(&parent_link.join("state.txt"), b"blocked", 64).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_local_hosts_and_preserves_empty_nodata_entries() {
        let hosts = parse_local_hosts("# hosts\nLOCAL.example.;192.0.2.1,192.0.2.2,::ffff:192.0.2.3;2001:db8::1\nforced.example;;\n_dmarc.example;192.0.2.3;\n").unwrap();
        assert_eq!(
            hosts["local.example"].ipv4,
            vec!["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        );
        assert_eq!(hosts["local.example"].ipv6, vec!["2001:db8::1"]);
        assert_eq!(hosts["forced.example"], LocalHost::default());
        assert!(hosts.contains_key("_dmarc.example"));
    }

    #[test]
    fn rejects_invalid_local_hosts_rows_and_address_families() {
        for row in [
            "bad..example;192.0.2.1;",
            "bad.example;2001:db8::1;",
            "bad.example;;192.0.2.1",
            "dup.example;192.0.2.1;\nDUP.example.;192.0.2.2;",
            "bad.example;192.0.2.1,;",
            "bad.example;192.0.2.1;2001:db8::1;extra",
            "bad.example;192.0.2.1,192.0.2.1;",
            "bad.example;;::ffff:192.0.2.1",
            "bad.example;192.0.2.1,::ffff:192.0.2.1;",
        ] {
            assert!(
                parse_local_hosts(row).is_err(),
                "accepted invalid row: {row:?}"
            );
        }
    }

    #[test]
    fn parses_and_normalizes_provider_rows() {
        let parsed =
            parse_doh_servers("# providers\nCloud;https://dns.example/dns-query\n").unwrap();
        assert_eq!(
            parsed,
            vec![DoHProvider {
                id: "cloud".into(),
                url: "https://dns.example/dns-query".into()
            }]
        );
    }

    #[test]
    fn rejects_duplicate_reserved_and_malformed_providers() {
        assert!(
            parse_doh_servers("a;https://one.example/dns\nA;https://two.example/dns\n")
                .unwrap_err()
                .message
                .contains("duplicate")
        );
        assert!(parse_doh_servers("system-dns;https://one.example/dns\n").is_err());
        assert!(parse_doh_servers("a;http://one.example/dns\n").is_err());
        assert!(parse_doh_servers("a;https://user@one.example/dns\n").is_err());
        assert!(parse_doh_servers("a;https://one.example:abc/dns\n").is_err());
        assert!(parse_doh_servers("a;https://one.example:/dns\n").is_err());
        assert!(parse_doh_servers("a;https://one.example:999999999999999999999999/dns\n").is_err());
        assert_eq!(
            url_hostname("https://[2001:db8::1]:8443/dns").as_deref(),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn parses_health_rows_with_qtypes_and_http_policy() {
        let checks =
            parse_health_checks("example.com;A,AAAA,65;1;https://example.com/health;200,204;0\n")
                .unwrap();
        assert_eq!(checks[0].domain, "example.com");
        assert_eq!(checks[0].qtypes, vec![1, 28, 65]);
        assert!(checks[0].required);
        assert_eq!(checks[0].expected_status, vec![200, 204]);
    }

    #[test]
    fn validates_required_flags_oidc_and_duplicate_domains() {
        assert!(parse_health_checks("example.com;A;2;;;0\n").is_err());
        assert!(parse_health_checks("example.com;A;1;;200;0\n").is_err());
        assert!(
            parse_health_checks(
                "example.com;A;1;https://example.com/.well-known/openid-configuration;;1\n"
            )
            .is_ok()
        );
        assert!(
            parse_health_checks("example.com;A;1;;;0\nexample.com.;AAAA;0;;;0\n")
                .unwrap_err()
                .message
                .contains("duplicate")
        );
    }
}
