//! Loopback-only daemon status API and authenticated Web UI session endpoint.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1 << 20;
const MAX_CONFIG_FILE_BYTES: usize = 2 << 20;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(5);
type HttpWorkItem = (TcpStream, Vec<u8>);
type HttpWorkReceiver = Arc<Mutex<mpsc::Receiver<HttpWorkItem>>>;
#[cfg(test)]
static NEVER_SHUTDOWN: AtomicBool = AtomicBool::new(false);
const WEB_UI_SESSION_COOKIE: &str = "doh_web_session";
const WEB_UI_SESSION_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
const WEB_UI_SESSION_MAX_AGE: u64 = 8 * 60 * 60;
const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
];

pub type StatusHandler = Arc<dyn Fn() -> String + Send + Sync>;

#[derive(Clone, Copy)]
struct HttpServerOptions {
    graceful_shutdown: bool,
    web_ui_enabled: bool,
    header_deadline: Duration,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl HttpResponse {
    fn new(
        status: u16,
        reason: &'static str,
        content_type: &'static str,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            status,
            reason,
            content_type,
            body: body.into(),
            headers: Vec::new(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

#[derive(Clone)]
struct WebUiSession {
    bootstrap_token: String,
    bootstrap_used: bool,
    session_token: Option<String>,
    expires_at: Option<Instant>,
    data_dir: Option<PathBuf>,
    web_ui_enabled: bool,
}

impl WebUiSession {
    fn new(bootstrap_token: String) -> Self {
        Self {
            bootstrap_token,
            bootstrap_used: false,
            session_token: None,
            expires_at: None,
            data_dir: None,
            web_ui_enabled: true,
        }
    }

    fn with_data_dir(bootstrap_token: String, data_dir: PathBuf) -> Self {
        let mut session = Self::new(bootstrap_token);
        session.data_dir = Some(data_dir);
        session
    }

    fn authorized(&self, cookie_token: Option<&str>) -> bool {
        let (Some(expected), Some(expires_at), Some(provided)) =
            (self.session_token.as_deref(), self.expires_at, cookie_token)
        else {
            return false;
        };
        Instant::now() < expires_at && constant_time_equal(expected.as_bytes(), provided.as_bytes())
    }

    fn exchange_bootstrap(&mut self, provided: Option<&str>) -> Result<Option<String>, String> {
        let valid = !self.bootstrap_used
            && provided.is_some_and(|token| {
                constant_time_equal(token.as_bytes(), self.bootstrap_token.as_bytes())
            });
        if !valid {
            return Ok(None);
        }
        let token = secure_random_hex_token()?;
        self.bootstrap_used = true;
        self.session_token = Some(token.clone());
        self.expires_at = Some(Instant::now() + WEB_UI_SESSION_LIFETIME);
        Ok(Some(token))
    }

    fn revoke(&mut self) {
        self.session_token = None;
        self.expires_at = None;
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn secure_random_hex_token() -> Result<String, String> {
    let mut random = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|error| format!("read secure random source: {error}"))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Create the one-time 256-bit URL-safe bootstrap token used to open the local UI.
pub fn create_webui_bootstrap_token() -> Result<String, String> {
    secure_random_hex_token()
}

/// Write a fresh 256-bit bearer token with mode 0600 into the private data directory.
pub fn write_status_token(data_dir: &Path) -> Result<String, String> {
    let token = secure_random_hex_token()?;
    let token_file = data_dir.join("status-api.token");
    crate::config_sources::atomic_write_regular_file(&token_file, format!("{token}\n").as_bytes())?;
    Ok(token)
}

fn is_loopback_host(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    let host = if value.starts_with('[') {
        let Some(end) = value.find(']') else {
            return false;
        };
        let suffix = &value[end + 1..];
        if !valid_host_port_suffix(suffix) {
            return false;
        }
        &value[1..end]
    } else if value.matches(':').count() == 1 {
        let Some((host, port)) = value.split_once(':') else {
            return false;
        };
        if host.is_empty() || port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
        host
    } else {
        value
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn valid_host_port_suffix(suffix: &str) -> bool {
    suffix.is_empty()
        || suffix
            .strip_prefix(':')
            .is_some_and(|port| !port.is_empty() && port.parse::<u16>().is_ok())
}

fn valid_origin(origin: Option<&str>, host: &str) -> bool {
    let Some(origin) = origin.map(str::trim).filter(|origin| !origin.is_empty()) else {
        return true;
    };
    let Some(authority_and_path) = origin.strip_prefix("http://") else {
        return false;
    };
    let authority = authority_and_path.split('/').next().unwrap_or_default();
    let path = &authority_and_path[authority.len()..];
    (path.is_empty() || path == "/")
        && !authority
            .bytes()
            .any(|byte| matches!(byte, b'?' | b'#' | b'@'))
        && is_loopback_host(authority)
        && authority.eq_ignore_ascii_case(host)
}

fn session_cookie_value(header: Option<&str>) -> Result<Option<&str>, ()> {
    let Some(header) = header else {
        return Ok(None);
    };
    let mut found = None;
    for cookie in header.split(';') {
        let Some((name, value)) = cookie.trim().split_once('=') else {
            continue;
        };
        if name.trim() == WEB_UI_SESSION_COOKIE {
            if found.is_some() {
                return Err(());
            }
            found = Some(value.trim());
        }
    }
    Ok(found)
}

fn bootstrap_query_token(target: &str) -> Option<&str> {
    let query = target.split_once('?')?.1;
    let mut found = None;
    for parameter in query.split('&') {
        let (key, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if key == "token" {
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
    }
    found
}

fn editable_config_json(config: &crate::config::Config) -> String {
    use crate::config::json_quote;

    let health = format!(
        "{{\"interval_seconds\":{},\"timeout_seconds\":{},\"failure_threshold\":{},\"success_threshold\":{}}}",
        config.health.interval_seconds,
        config.health.timeout_seconds,
        config.health.failure_threshold,
        config.health.success_threshold,
    );
    let cache = format!(
        "{{\"enabled\":{},\"min_ttl_seconds\":{},\"max_ttl_seconds\":{},\"negative_ttl_seconds\":{},\"stale_ttl_seconds\":{},\"max_entries\":{},\"max_bytes\":{}}}",
        config.cache.enabled,
        config.cache.min_ttl_seconds,
        config.cache.max_ttl_seconds,
        config.cache.negative_ttl_seconds,
        config.cache.stale_ttl_seconds,
        config.cache.max_entries,
        config.cache.max_bytes,
    );
    let bootstrap_resolvers = config
        .bootstrap_resolvers
        .iter()
        .map(|address| json_quote(&address.to_string()))
        .collect::<Vec<_>>()
        .join(",");
    let quad_doh_bootstrap_resolvers = config
        .quad_doh_bootstrap_resolvers
        .iter()
        .map(|address| json_quote(&address.to_string()))
        .collect::<Vec<_>>()
        .join(",");
    let gemini = format!(
        "{{\"enabled\":{},\"required_for_group\":{},\"group_id\":{},\"model\":{},\"interval_seconds\":{},\"key_file\":{},\"prompt\":{},\"max_output_tokens\":{}}}",
        config.gemini_api.enabled,
        config.gemini_api.required_for_group,
        json_quote(&config.gemini_api.group_id),
        json_quote(&config.gemini_api.model),
        config.gemini_api.interval_seconds,
        json_quote(&config.gemini_api.key_file),
        json_quote(&config.gemini_api.prompt),
        config.gemini_api.max_output_tokens,
    );
    let dns_udp = config
        .dns_listen_udp
        .map(|address| json_quote(&address.to_string()))
        .unwrap_or_else(|| "null".into());
    let dns_tcp = config
        .dns_listen_tcp
        .map(|address| json_quote(&address.to_string()))
        .unwrap_or_else(|| "null".into());
    format!(
        concat!(
            "{{\"initialized\":{},\"dns_listen_udp\":{},\"dns_listen_tcp\":{},\"http_listen\":{},",
            "\"reload_interval_seconds\":{},\"dns_query_timeout_seconds\":{},",
            "\"doh_timeout_seconds\":{},\"dns_max_concurrent\":{},",
            "\"quad_doh_url\":{},\"quad_doh_timeout_seconds\":{},",
            "\"quad_doh_bootstrap_resolvers\":[{}],",
            "\"health\":{},\"cache\":{},\"bootstrap_resolvers\":[{}],\"gemini_api\":{},",
            "\"smart_hosts_enabled\":{},\"smart_hosts_source_mode\":{},",
            "\"smart_hosts_source_poll_interval_minutes\":{},\"ipv6_enabled\":{}}}"
        ),
        config.initialized,
        dns_udp,
        dns_tcp,
        json_quote(&config.http_listen.to_string()),
        config.reload_interval_seconds,
        config.dns_query_timeout_seconds,
        config.doh_timeout_seconds,
        config.dns_max_concurrent,
        json_quote(&config.quad_doh_url),
        config.quad_doh_timeout_seconds,
        quad_doh_bootstrap_resolvers,
        health,
        cache,
        bootstrap_resolvers,
        gemini,
        config.smart_hosts_enabled,
        json_quote(&config.smart_hosts_source_mode),
        config.smart_hosts_source_poll_interval_minutes,
        config.ipv6_enabled,
    )
}

fn safe_config_data_root(data_dir: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(data_dir)
        .map_err(|_| "configuration directory is unavailable".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("configuration directory must be a real directory".into());
    }
    std::fs::canonicalize(data_dir)
        .map_err(|_| "configuration directory is unavailable".to_string())
}

fn read_config_nofollow(path: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|_| "config.json is unavailable or is a symlink".to_string())?;
    let metadata = file
        .metadata()
        .map_err(|_| "config.json metadata is unavailable".to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_CONFIG_FILE_BYTES as u64 {
        return Err("config.json must be a regular file within the size limit".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_CONFIG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "config.json could not be read".to_string())?;
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err("config.json exceeds the size limit".into());
    }
    Ok(bytes)
}

fn acquire_config_file_lock(root: &Path) -> Result<File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let lock_path = root.join("config.json.lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(&lock_path)
        .map_err(|_| "could not open config lock file".to_string())?;
    let metadata = file
        .metadata()
        .map_err(|_| "config lock metadata is unavailable".to_string())?;
    if !metadata.is_file() {
        return Err("config lock path must be a regular file".into());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "could not secure config lock file".to_string())?;
    // SAFETY: flock only operates on this live file descriptor; ownership stays in
    // the returned File for the complete critical section.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if result != 0 {
        return Err(format!(
            "could not lock config file: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

fn serialize_config_json(value: &crate::config::Json) -> String {
    use crate::config::{Json, json_quote};
    match value {
        Json::Null => "null".into(),
        Json::Bool(value) => value.to_string(),
        Json::Number(value) => value.to_string(),
        Json::String(value) => json_quote(value),
        Json::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(serialize_config_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Json::Object(values) => format!(
            "{{{}}}",
            values
                .iter()
                .map(|(key, value)| {
                    format!("{}:{}", json_quote(key), serialize_config_json(value))
                })
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn merge_editable_config(
    current: &str,
    request_body: &[u8],
) -> Result<crate::config::Config, String> {
    use crate::config::{Config, Json, parse_json_value};
    use std::collections::BTreeSet;

    if request_body.is_empty() || request_body.len() > MAX_HTTP_BODY_BYTES {
        return Err("request body is empty or exceeds 1 MiB".into());
    }
    let mut existing = parse_json_value(current)?;
    let update = parse_json_value(
        std::str::from_utf8(request_body)
            .map_err(|_| "request body must be UTF-8 JSON".to_string())?,
    )?;
    let Json::Object(existing_fields) = &mut existing else {
        return Err("existing config.json must be a JSON object".into());
    };
    let Json::Object(update_fields) = update else {
        return Err("request body must be a JSON object".into());
    };
    let allowed = BTreeSet::from([
        "http_listen",
        "reload_interval_seconds",
        "dns_query_timeout_seconds",
        "doh_timeout_seconds",
        "dns_max_concurrent",
        "quad_doh_url",
        "quad_doh_timeout_seconds",
        "quad_doh_bootstrap_resolvers",
        "health",
        "cache",
        "bootstrap_resolvers",
        "gemini_api",
        "smart_hosts_enabled",
        "smart_hosts_source_mode",
        "smart_hosts_source_poll_interval_minutes",
        "ipv6_enabled",
    ]);
    for (key, value) in update_fields {
        if !allowed.contains(key.as_str()) {
            return Err(format!("unknown editable configuration field {key:?}"));
        }
        // Go uses *bool for these fields so an omitted or null value must not
        // silently disable an existing feature.
        if matches!(key.as_str(), "smart_hosts_enabled" | "ipv6_enabled")
            && matches!(value, Json::Null)
        {
            continue;
        }
        existing_fields.insert(key, value);
    }
    Config::from_json(&serialize_config_json(&existing))
}

fn validate_changed_listener_binds(
    requested: &crate::config::Config,
    current: &crate::config::Config,
) -> Result<(), String> {
    use std::net::TcpListener;

    if requested.initialized != current.initialized
        || requested.dns_listen_udp != current.dns_listen_udp
        || requested.dns_listen_tcp != current.dns_listen_tcp
    {
        return Err("DNS listener initialization and port are managed only through DHM".into());
    }
    if requested.dns_listen_tcp == Some(requested.http_listen) {
        return Err("DNS TCP and HTTP listeners cannot use the same address and port".into());
    }
    if requested.http_listen != current.http_listen {
        TcpListener::bind(requested.http_listen).map_err(|error| {
            format!(
                "HTTP listener address {} cannot be bound: {error}",
                requested.http_listen
            )
        })?;
    }
    Ok(())
}

fn apply_source_files(
    config: crate::config::Config,
    data_dir: &Path,
) -> Result<crate::config::Config, String> {
    let sources = crate::config_sources::read_sources(data_dir)
        .map_err(|error| format!("configuration sources are invalid: {error}"))?;
    let (config, _) =
        config.apply_sources(&sources.providers, sources.checks, sources.local_hosts)?;
    config.validate()?;
    Ok(config)
}

fn write_config_backup_and_replace(
    root: &Path,
    original: &[u8],
    updated: &crate::config::Config,
) -> Result<(), String> {
    let config_path = root.join("config.json");
    let backup_path = root.join("config.json.bak");
    if let Ok(metadata) = std::fs::symlink_metadata(&backup_path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err("refusing to replace a symlink or non-regular config.json.bak".into());
    }
    crate::config_sources::atomic_write_regular_file(&backup_path, original)
        .map_err(|error| format!("create config.json.bak: {error}"))?;
    crate::config_sources::atomic_replace_regular_file(
        &config_path,
        updated.to_json_pretty().as_bytes(),
    )
    .map_err(|error| format!("atomic config.json replacement failed (backup retained): {error}"))?;
    Ok(())
}

pub(crate) fn read_managed_feature_config(
    data_dir: &Path,
) -> Result<crate::config::Config, String> {
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let raw = read_config_nofollow(&root.join("config.json"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| "config.json must be UTF-8".to_string())?;
    crate::config::Config::from_json(text)
}

pub(crate) fn update_managed_feature_config(
    data_dir: &Path,
    feature: &str,
    enabled: bool,
) -> Result<(bool, crate::config::Config), String> {
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let config_path = root.join("config.json");
    let original = read_config_nofollow(&config_path)?;
    let original_text =
        std::str::from_utf8(&original).map_err(|_| "config.json must be UTF-8".to_string())?;
    let mut config = crate::config::Config::from_json(original_text)
        .map_err(|error| format!("config.json is invalid: {error}"))?;

    let current = match feature {
        "smart-hosts" => config.smart_hosts_enabled,
        _ => {
            return Err(format!("unknown feature {feature:?} (use smart-hosts)"));
        }
    };
    if current == enabled {
        return Ok((false, config));
    }

    match feature {
        "smart-hosts" => config.smart_hosts_enabled = enabled,
        _ => unreachable!(),
    }
    let validated = crate::config::Config::from_json(&config.to_json_pretty())
        .map_err(|error| format!("configuration validation failed: {error}"))?;
    write_config_backup_and_replace(&root, &original, &validated)?;
    Ok((true, validated))
}

fn read_webui_config(data_dir: &Path) -> Result<String, String> {
    let root = safe_config_data_root(data_dir)?;
    let raw = read_config_nofollow(&root.join("config.json"))?;
    let raw = std::str::from_utf8(&raw).map_err(|_| "config.json must be UTF-8".to_string())?;
    let config = crate::config::Config::from_json(raw)?;
    Ok(editable_config_json(&config))
}

fn save_webui_config(data_dir: &Path, request_body: &[u8]) -> Result<String, String> {
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let config_path = root.join("config.json");
    let original = read_config_nofollow(&config_path)?;
    let original_text =
        std::str::from_utf8(&original).map_err(|_| "config.json must be UTF-8".to_string())?;
    let current = crate::config::Config::from_json(original_text)
        .map_err(|error| format!("existing config.json is invalid: {error}"))?;
    let requested = merge_editable_config(original_text, request_body)?;
    let restart_required = requested.http_listen != current.http_listen
        || requested.dns_max_concurrent != current.dns_max_concurrent;
    validate_changed_listener_binds(&requested, &current)?;
    let prepared = apply_source_files(requested, &root)?;
    write_config_backup_and_replace(&root, &original, &prepared)?;
    let view = editable_config_json(&prepared);
    Ok(format!(
        "{{\"ok\":true,\"restart_required\":{restart_required},\"config\":{view},\"reload_interval_seconds\":{}}}",
        prepared.reload_interval_seconds,
    ))
}

fn reset_webui_config_section(data_dir: &Path, request_body: &[u8]) -> Result<String, String> {
    use crate::config::{Config, Json, parse_json_value};

    let body = std::str::from_utf8(request_body)
        .map_err(|_| "request body must be UTF-8 JSON".to_string())?;
    let Json::Object(mut fields) = parse_json_value(body)? else {
        return Err("request body must be a JSON object".into());
    };
    let Some(Json::String(section)) = fields.remove("section") else {
        return Err("section must be a string".into());
    };
    if !fields.is_empty() {
        return Err("unknown fields in config defaults request".into());
    }

    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let config_path = root.join("config.json");
    let original = read_config_nofollow(&config_path)?;
    let original_text =
        std::str::from_utf8(&original).map_err(|_| "config.json must be UTF-8".to_string())?;
    let mut config = Config::from_json(original_text)?;
    let defaults = Config::default_config();
    match section.as_str() {
        "health" => config.health = defaults.health,
        "cache" => config.cache = defaults.cache,
        "bootstrap_resolvers" => config.bootstrap_resolvers = defaults.bootstrap_resolvers,
        "quad_doh" => {
            config.quad_doh_url = defaults.quad_doh_url;
            config.quad_doh_timeout_seconds = defaults.quad_doh_timeout_seconds;
            config.quad_doh_bootstrap_resolvers = defaults.quad_doh_bootstrap_resolvers;
        }
        _ => {
            return Err(
                "default section must be health, cache, bootstrap_resolvers or quad_doh".into(),
            );
        }
    }
    let prepared = apply_source_files(config, &root)?;
    write_config_backup_and_replace(&root, &original, &prepared)?;
    let view = editable_config_json(&prepared);
    Ok(format!(
        "{{\"ok\":true,\"restart_required\":false,\"config\":{view},\"reload_interval_seconds\":{}}}",
        prepared.reload_interval_seconds,
    ))
}

fn source_rows_json(data: &str, field_count: usize, header: &str) -> String {
    use crate::config::json_quote;

    let rows = data
        .lines()
        .filter_map(|original| {
            let trimmed = original.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut active = true;
            let mut value = trimmed;
            if let Some(comment) = value.strip_prefix('#') {
                active = false;
                value = comment.trim();
                if value.is_empty()
                    || value
                        .to_ascii_lowercase()
                        .starts_with(&header.to_ascii_lowercase())
                    || !value.contains(';')
                {
                    return Some(format!(
                        "{{\"active\":false,\"editable\":false,\"raw\":{}}}",
                        json_quote(trimmed),
                    ));
                }
            }
            let mut fields = value
                .splitn(field_count, ';')
                .map(str::trim)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            fields.resize(field_count, String::new());
            let fields_json = fields
                .iter()
                .map(|field| json_quote(field))
                .collect::<Vec<_>>()
                .join(",");
            Some(format!(
                "{{\"active\":{active},\"editable\":true,\"fields\":[{fields_json}]}}",
            ))
        })
        .collect::<Vec<_>>();
    format!("[{}]", rows.join(","))
}

fn read_source_nofollow(path: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path).map_err(|_| {
        format!(
            "{} is unavailable or is a symlink",
            path.file_name().unwrap_or_default().to_string_lossy()
        )
    })?;
    let metadata = file
        .metadata()
        .map_err(|_| "source file metadata is unavailable".to_string())?;
    if !metadata.is_file() || metadata.len() > 2 * 1024 * 1024 {
        return Err("source file must be regular and within the 2 MiB size limit".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((2 * 1024 * 1024 + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "source file could not be read".to_string())?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("source file exceeds the 2 MiB size limit".into());
    }
    Ok(bytes)
}

fn read_webui_sources(data_dir: &Path) -> Result<String, String> {
    let root = safe_config_data_root(data_dir)?;
    let doh = String::from_utf8(read_source_nofollow(&root.join("doh-servers.txt"))?)
        .map_err(|_| "doh-servers.txt must be UTF-8".to_string())?;
    let checks = String::from_utf8(read_source_nofollow(&root.join("tst-domen.txt"))?)
        .map_err(|_| "tst-domen.txt must be UTF-8".to_string())?;
    let hosts = String::from_utf8(read_source_nofollow(&root.join("local-hosts.txt"))?)
        .map_err(|_| "local-hosts.txt must be UTF-8".to_string())?;
    crate::config_sources::parse_local_hosts(&hosts)
        .map_err(|_| "local-hosts.txt validation failed".to_string())?;

    Ok(format!(
        "{{\"doh\":{},\"checks\":{},\"hosts\":{}}}",
        source_rows_json(&doh, 2, "id;url"),
        source_rows_json(&checks, 6, "domain;qtypes"),
        source_rows_json(&hosts, 3, "hostname;ipv4"),
    ))
}

fn parse_source_update(body: &[u8]) -> Result<(String, Vec<SourceRow>), String> {
    use crate::config::{Json, parse_json_value};

    if body.is_empty() || body.len() > MAX_HTTP_BODY_BYTES {
        return Err("request body is empty or exceeds 1 MiB".into());
    }
    let text =
        std::str::from_utf8(body).map_err(|_| "request body must be UTF-8 JSON".to_string())?;
    let Json::Object(mut root) = parse_json_value(text)? else {
        return Err("source update must be a JSON object".into());
    };
    let kind = match root.remove("kind") {
        Some(Json::String(value)) => value,
        _ => return Err("kind must be a string".into()),
    };
    let rows = match root.remove("rows") {
        Some(Json::Array(values)) => values,
        _ => return Err("rows must be an array".into()),
    };
    if !root.is_empty() {
        return Err(format!(
            "unknown source update field {:?}",
            root.keys().next().unwrap()
        ));
    }
    let mut parsed = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let Json::Object(mut fields) = row else {
            return Err(format!("row {} must be an object", index + 1));
        };
        let active = match fields.remove("active") {
            None => false,
            Some(Json::Bool(value)) => value,
            _ => return Err(format!("row {} active must be a boolean", index + 1)),
        };
        let editable = match fields.remove("editable") {
            None => false,
            Some(Json::Bool(value)) => value,
            _ => return Err(format!("row {} editable must be a boolean", index + 1)),
        };
        let raw = match fields.remove("raw") {
            None => String::new(),
            Some(Json::String(value)) => value,
            _ => return Err(format!("row {} raw must be a string", index + 1)),
        };
        let values = match fields.remove("fields") {
            None => Vec::new(),
            Some(Json::Array(values)) => values
                .into_iter()
                .map(|value| {
                    if let Json::String(value) = value {
                        Ok(value)
                    } else {
                        Err("row fields must be strings".to_string())
                    }
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(format!("row {} fields must be an array", index + 1)),
        };
        if !fields.is_empty() {
            return Err(format!(
                "row {} has unknown field {:?}",
                index + 1,
                fields.keys().next().unwrap()
            ));
        }
        parsed.push(SourceRow {
            active,
            editable,
            raw,
            fields: values,
        });
    }
    Ok((kind, parsed))
}

#[derive(Debug)]
struct SourceRow {
    active: bool,
    editable: bool,
    raw: String,
    fields: Vec<String>,
}

fn validate_and_serialize_source_rows(
    kind: &str,
    rows: &[SourceRow],
) -> Result<(String, String), String> {
    use crate::config_sources::{LocalHost, parse_local_hosts};

    let (field_count, file_name, max_rows) = match kind {
        "doh" => (2, "doh-servers.txt", 1000),
        "checks" => (6, "tst-domen.txt", 1000),
        "hosts" => (3, "local-hosts.txt", 1010),
        _ => return Err("kind must be doh, checks or hosts".into()),
    };
    if rows.len() > max_rows {
        return Err(format!("too many rows; maximum is {max_rows}"));
    }

    let mut output = String::new();
    for (index, row) in rows.iter().enumerate() {
        if !row.editable {
            let raw = row.raw.trim();
            if row.active || !raw.starts_with('#') || raw.contains(['\r', '\n']) || raw.len() > 512
            {
                return Err(format!(
                    "row {}: only read-only comment rows may use raw text",
                    index + 1
                ));
            }
            output.push_str(raw);
            output.push('\n');
            continue;
        }
        if row.fields.len() != field_count {
            return Err(format!("row {}: expected {field_count} fields", index + 1));
        }
        let mut fields = row
            .fields
            .iter()
            .map(|field| field.trim().to_owned())
            .collect::<Vec<_>>();
        for (field_index, field) in fields.iter().enumerate() {
            if field.contains(['\r', '\n', ';']) || field.len() > 2048 {
                return Err(format!(
                    "row {} field {} contains an invalid delimiter or is too long",
                    index + 1,
                    field_index + 1,
                ));
            }
        }
        if kind == "hosts" {
            let one = format!("{};{};{}\n", fields[0], fields[1], fields[2]);
            let parsed =
                parse_local_hosts(&one).map_err(|error| format!("row {}: {error}", index + 1))?;
            let Some((host, LocalHost { ipv4, ipv6 })) = parsed.into_iter().next() else {
                return Err(format!("row {}: invalid hostname", index + 1));
            };
            fields[0] = host;
            fields[1] = ipv4.join(",");
            fields[2] = ipv6.join(",");
        }
        let mut line = fields.join(";");
        if !row.active {
            line = format!("# {line}");
        }
        output.push_str(&line);
        output.push('\n');
    }

    if output.trim().is_empty() {
        match kind {
            "doh" => output = "# id;url — provider ID; HTTPS endpoint\n".into(),
            "checks" => {
                return Err("tst-domen.txt must keep at least one valid health check".into());
            }
            "hosts" => output = "# hostname;ipv4;ipv6\n".into(),
            _ => unreachable!(),
        }
    }
    if output.len() > 2 * 1024 * 1024 {
        return Err(format!("{file_name} exceeds the 2 MiB size limit"));
    }
    Ok((file_name.into(), output))
}

fn validate_source_set(
    root: &Path,
    changed_kind: &str,
    changed_data: &str,
) -> Result<crate::config::Config, String> {
    use crate::config::Config;
    use crate::config_sources::{parse_doh_servers, parse_health_checks, parse_local_hosts};

    let read = |name: &str| -> Result<String, String> {
        String::from_utf8(read_source_nofollow(&root.join(name))?)
            .map_err(|_| format!("{name} must be UTF-8"))
    };
    let doh_text = if changed_kind == "doh" {
        changed_data.to_owned()
    } else {
        read("doh-servers.txt")?
    };
    let checks_text = if changed_kind == "checks" {
        changed_data.to_owned()
    } else {
        read("tst-domen.txt")?
    };
    let hosts_text = if changed_kind == "hosts" {
        changed_data.to_owned()
    } else {
        read("local-hosts.txt")?
    };

    let providers = parse_doh_servers(&doh_text)
        .map_err(|error| format!("doh-servers.txt validation failed: {error}"))?;
    if providers.is_empty() {
        return Err("at least one upstream must remain enabled in doh-servers.txt".into());
    }
    let checks = parse_health_checks(&checks_text)
        .map_err(|error| format!("tst-domen.txt validation failed: {error}"))?;
    let hosts = parse_local_hosts(&hosts_text)
        .map_err(|error| format!("local-hosts.txt validation failed: {error}"))?;
    let config_bytes = read_config_nofollow(&root.join("config.json"))?;
    let config_text =
        std::str::from_utf8(&config_bytes).map_err(|_| "config.json must be UTF-8".to_string())?;
    let config = Config::from_json(config_text)
        .map_err(|error| format!("existing config.json is invalid: {error}"))?;
    let (config, _) = config
        .apply_sources(&providers, checks, hosts)
        .map_err(|error| format!("generated config validation failed: {error}"))?;
    config.validate()?;
    Ok(config)
}

fn save_managed_source_with_backup(
    path: &Path,
    original: &[u8],
    updated: &[u8],
) -> Result<(), String> {
    let backup_path = PathBuf::from(format!("{}.bak", path.display()));
    if let Ok(metadata) = std::fs::symlink_metadata(&backup_path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err("refusing to replace a non-regular or symlink backup path".into());
    }
    crate::config_sources::atomic_write_regular_file(&backup_path, original)
        .map_err(|error| format!("create managed source backup: {error}"))?;
    crate::config_sources::atomic_replace_regular_file(path, updated)
        .map_err(|error| format!("atomic source replacement failed (backup retained): {error}"))?;
    Ok(())
}

fn save_webui_sources(data_dir: &Path, request_body: &[u8]) -> Result<String, String> {
    let (kind, rows) = parse_source_update(request_body)?;
    let (file_name, content) = validate_and_serialize_source_rows(&kind, &rows)?;
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let path = root.join(&file_name);
    let original = read_source_nofollow(&path)?;
    let config = validate_source_set(&root, &kind, &content)?;
    if kind == "hosts" {
        save_managed_source_with_backup(&path, &original, content.as_bytes())?;
    } else {
        crate::config_sources::atomic_replace_regular_file(&path, content.as_bytes())
            .map_err(|error| format!("save {file_name}: {error}"))?;
    }
    let sources = read_webui_sources(&root)?;
    Ok(format!(
        "{{\"ok\":true,\"sources\":{sources},\"reload_interval_seconds\":{}}}",
        config.reload_interval_seconds,
    ))
}

fn read_builder_sources(data_dir: &Path) -> Result<String, String> {
    use crate::config::json_quote;
    let initial_mode = crate::config::Config::load_directory_unpersisted(data_dir)
        .map(|(config, _)| config.smart_hosts_source_mode)
        .unwrap_or_else(|_| crate::smart_hosts_builder::MODE_MULTI_SOURCE.to_owned());
    let specs = crate::smart_hosts_builder::load_source_specs(data_dir, &initial_mode)?;
    let rows = specs
        .iter()
        .map(|source| {
            format!(
                "{{\"id\":{},\"repository\":{},\"path\":{},\"format\":{},\"default_branch\":{},\"enabled\":{},\"match_mode\":{},\"allow_large_shrink\":{}}}",
                json_quote(&source.id),
                json_quote(&source.repository),
                json_quote(&source.path),
                json_quote(&source.format),
                json_quote(&source.default_branch),
                source.enabled,
                json_quote(&source.match_mode),
                source.allow_large_shrink
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("{{\"version\":1,\"sources\":[{}]}}", rows))
}

fn save_builder_sources(data_dir: &Path, body: &[u8]) -> Result<String, String> {
    use crate::config::{Json, parse_json_value};
    if body.is_empty() || body.len() > MAX_HTTP_BODY_BYTES {
        return Err("request body is empty or exceeds 1 MiB".into());
    }
    let text = std::str::from_utf8(body).map_err(|_| "request body must be UTF-8 JSON")?;
    let Json::Object(mut root) = parse_json_value(text)? else {
        return Err("builder source update must be a JSON object".into());
    };
    let Some(Json::Array(rows)) = root.remove("sources") else {
        return Err("sources must be an array".into());
    };
    if !root.is_empty() {
        return Err("unknown builder source update fields".into());
    }
    let mut specs = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let Json::Object(mut fields) = row else {
            return Err(format!("source {} must be an object", index + 1));
        };
        let string = |fields: &mut std::collections::BTreeMap<String, Json>,
                      key: &str|
         -> Result<String, String> {
            match fields.remove(key) {
                Some(Json::String(value)) => Ok(value),
                _ => Err(format!("source {}: {key} must be a string", index + 1)),
            }
        };
        let boolean = |fields: &mut std::collections::BTreeMap<String, Json>,
                       key: &str|
         -> Result<bool, String> {
            match fields.remove(key) {
                Some(Json::Bool(value)) => Ok(value),
                _ => Err(format!("source {}: {key} must be boolean", index + 1)),
            }
        };
        let allow_large_shrink = match fields.remove("allow_large_shrink") {
            None => false,
            Some(Json::Bool(value)) => value,
            _ => {
                return Err(format!(
                    "source {}: allow_large_shrink must be boolean",
                    index + 1
                ));
            }
        };
        let spec = crate::smart_hosts_builder::SourceSpec {
            id: string(&mut fields, "id")?,
            repository: string(&mut fields, "repository")?,
            path: string(&mut fields, "path")?,
            format: string(&mut fields, "format")?,
            default_branch: string(&mut fields, "default_branch")?,
            enabled: boolean(&mut fields, "enabled")?,
            match_mode: string(&mut fields, "match_mode")?,
            allow_large_shrink,
        };
        if !fields.is_empty() {
            return Err(format!("source {} has unknown fields", index + 1));
        }
        specs.push(spec);
    }
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    crate::smart_hosts_builder::save_source_specs(&root, &specs)?;
    read_builder_sources(&root)
}

fn parse_gemini_key_request(body: &[u8]) -> Result<String, String> {
    use crate::config::{Json, parse_json_value};

    if body.is_empty() || body.len() > MAX_HTTP_BODY_BYTES {
        return Err("request body is empty or exceeds 1 MiB".into());
    }
    let text =
        std::str::from_utf8(body).map_err(|_| "request body must be UTF-8 JSON".to_string())?;
    let Json::Object(mut fields) = parse_json_value(text)? else {
        return Err("Gemini key request must be a JSON object".into());
    };
    let key = match fields.remove("key") {
        Some(Json::String(value)) => value.trim().to_owned(),
        _ => return Err("key must be a string".into()),
    };
    if !fields.is_empty() {
        return Err(format!(
            "unknown Gemini key request field {:?}",
            fields.keys().next().unwrap()
        ));
    }
    if key.is_empty()
        || key.len() > 8192
        || key
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | b'\t' | b' '))
    {
        return Err(
            "gemini API key must be a non-empty single-line value of at most 8192 bytes".into(),
        );
    }
    if !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err("gemini API key contains unsupported characters".into());
    }
    Ok(key)
}

fn save_webui_gemini_key(data_dir: &Path, body: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    let key = parse_gemini_key_request(body)?;
    let root = safe_config_data_root(data_dir)?;
    let _lock = acquire_config_file_lock(&root)?;
    let config_bytes = read_config_nofollow(&root.join("config.json"))?;
    let config_text =
        std::str::from_utf8(&config_bytes).map_err(|_| "config.json must be UTF-8".to_string())?;
    let config = crate::config::Config::from_json(config_text)
        .map_err(|error| format!("config.json is invalid: {error}"))?;

    let configured = Path::new(&config.gemini_api.key_file);
    if configured.as_os_str().is_empty() || configured.is_absolute() {
        return Err("gemini_api.key_file must stay inside the plugin data directory".into());
    }
    let mut components = Vec::new();
    for component in configured.components() {
        match component {
            std::path::Component::Normal(value) => components.push(value.to_os_string()),
            std::path::Component::CurDir => {}
            _ => {
                return Err(
                    "gemini_api.key_file must stay inside the plugin data directory".into(),
                );
            }
        }
    }
    if components.is_empty() {
        return Err("gemini_api.key_file must name a file inside the plugin data directory".into());
    }

    let mut relative = PathBuf::new();
    for component in &components {
        relative.push(component);
    }
    const RESERVED: &[&str] = &[
        "config.json",
        "config.json.bak",
        "config.json.lock",
        "doh-servers.txt",
        "doh-servers.txt.bak",
        "tst-domen.txt",
        "tst-domen.txt.bak",
        "local-hosts.txt",
        "local-hosts.txt.bak",
        "smart-hosts-cache.txt",
        "status-api.token",
        "webui-admin-check.log",
        "plugin.log",
    ];
    if RESERVED.iter().any(|name| relative == Path::new(name)) {
        return Err("gemini_api.key_file must not target a managed plugin file".into());
    }

    let mut parent = root.clone();
    for component in &components[..components.len() - 1] {
        parent.push(component);
        match std::fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err("Gemini key parent path must contain only real directories".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&parent) {
                    Ok(()) => {
                        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
                            .map_err(|_| "could not secure Gemini key directory".to_string())?
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        let metadata = std::fs::symlink_metadata(&parent)
                            .map_err(|_| "Gemini key parent path is unavailable".to_string())?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(
                                "Gemini key parent path must contain only real directories".into(),
                            );
                        }
                    }
                    Err(_) => return Err("could not create Gemini key directory".into()),
                }
            }
            Err(_) => return Err("could not inspect Gemini key directory".into()),
        }
    }

    let target = root.join(&relative);
    match std::fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err("Gemini key target must be a regular non-symlink file".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("could not inspect Gemini key target".into()),
    }

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".gemini-key-{}-{sequence}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut temp = options
        .open(&temp_path)
        .map_err(|_| "could not create temporary Gemini key file".to_string())?;
    let write_result = temp
        .write_all(key.as_bytes())
        .and_then(|_| temp.write_all(b"\n"))
        .and_then(|_| temp.sync_all());
    drop(temp);
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
        return Err("could not write or sync Gemini key file".into());
    }
    if std::fs::rename(&temp_path, &target).is_err() {
        let _ = std::fs::remove_file(&temp_path);
        return Err("could not atomically install Gemini key file".into());
    }
    std::fs::File::open(&parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "could not sync Gemini key directory".to_string())?;
    Ok(())
}

fn read_webui_smart_hosts_cache(data_dir: &Path) -> Result<String, String> {
    use crate::config::json_quote;
    use std::io::ErrorKind;

    let metadata = std::fs::symlink_metadata(data_dir)
        .map_err(|_| "configuration directory is unavailable".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("configuration directory must be a real directory".into());
    }
    let path = data_dir.join("smart-hosts-cache.txt");
    let content = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(_) => return Err("cache file is unavailable".into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > 16 * 1024 * 1024
            {
                return Err("cache file is not a regular file within the size limit".into());
            }
            crate::config_sources::read_regular_text(&path, 16 * 1024 * 1024)?
        }
    };
    let available = path.exists();
    let entries = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    Ok(format!(
        "{{\"available\":{available},\"content\":{},\"bytes\":{},\"entries\":{entries}}}",
        json_quote(&content),
        content.len(),
    ))
}

#[derive(Clone, Debug)]
struct AdminTestResult {
    name: String,
    status: String,
    reason: String,
    domain: String,
    qtype: String,
    answer: String,
    duration_ms: u64,
    transport: String,
}

fn admin_test(
    name: impl Into<String>,
    status: impl Into<String>,
    reason: impl Into<String>,
) -> AdminTestResult {
    AdminTestResult {
        name: name.into(),
        status: status.into(),
        reason: reason.into(),
        domain: String::new(),
        qtype: String::new(),
        answer: String::new(),
        duration_ms: 0,
        transport: String::new(),
    }
}

fn admin_dns_test_result(
    domain: &str,
    qtype: u16,
    transport: &str,
    status: &str,
    reason: &str,
    answer: &str,
    duration_ms: u64,
) -> AdminTestResult {
    AdminTestResult {
        name: format!("dig {domain} {}", dns_qtype_name(qtype)),
        status: status.into(),
        reason: reason.into(),
        domain: domain.into(),
        qtype: dns_qtype_name(qtype),
        answer: answer.into(),
        duration_ms,
        transport: transport.into(),
    }
}

fn dns_qtype_name(value: u16) -> String {
    let name = match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        257 => "CAA",
        _ => return format!("TYPE{value}"),
    };
    name.into()
}

fn build_admin_dns_query(domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut packet = vec![
        0x6a, 0x31, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("invalid DNS query label".into());
        }
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    // OPT record with the loopback-only LUCX diagnostic marker.
    packet.extend_from_slice(&[
        0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 12, 0xfd, 0xe9, 0, 8, b'L', b'U', b'C', b'X', b'D',
        b'N', b'S', b'1',
    ]);
    Ok(packet)
}

fn admin_dns_response_status(packet: &[u8], expected_id: u16) -> Result<(String, String), String> {
    if packet.len() < 12 {
        return Err("DNS response is shorter than the header".into());
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if id != expected_id || flags & 0x8000 == 0 || flags & 0x7800 != 0 {
        return Err("DNS response ID, QR bit or opcode is invalid".into());
    }
    let rcode = flags & 0x000f;
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let answer = format!(
        "rcode={} answers={answers}",
        match rcode {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            _ => "OTHER",
        }
    );
    let status = match rcode {
        0 if answers == 0 => "NODATA",
        0 => "OK",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        5 => "REFUSED",
        _ => "OTHER_RCODE",
    };
    let reason = match status {
        "NODATA" => "NOERROR response received; the Answer section is empty",
        "SERVFAIL" => "DNS server returned SERVFAIL",
        "NXDOMAIN" => "DNS server returned NXDOMAIN",
        "REFUSED" => "DNS server returned REFUSED",
        "OTHER_RCODE" => "DNS server returned another RCODE",
        _ => "",
    };
    Ok((status.into(), format!("{reason}|{answer}")))
}

fn run_admin_dns_query(
    address: std::net::SocketAddr,
    domain: &str,
    qtype: u16,
    transport: &str,
) -> AdminTestResult {
    use std::io::{Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::time::Instant;

    let start = Instant::now();
    let packet = match build_admin_dns_query(domain, qtype) {
        Ok(packet) => packet,
        Err(error) => {
            return admin_dns_test_result(domain, qtype, transport, "INVALID_QUERY", &error, "", 0);
        }
    };
    let timeout = Duration::from_millis(700);
    let response = if transport == "udp" {
        let bind: std::net::SocketAddr = if address.is_ipv4() {
            "127.0.0.1:0".parse().unwrap()
        } else {
            "[::1]:0".parse().unwrap()
        };
        match UdpSocket::bind(bind).and_then(|socket| {
            socket.set_read_timeout(Some(timeout))?;
            socket.connect(address)?;
            socket.send(&packet)?;
            let mut buffer = [0u8; 4096];
            let size = socket.recv(&mut buffer)?;
            Ok(buffer[..size].to_vec())
        }) {
            Ok(response) => Ok(response),
            Err(error) => Err(error.to_string()),
        }
    } else {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let size = packet.len() as u16;
                let result = stream
                    .write_all(&size.to_be_bytes())
                    .and_then(|_| stream.write_all(&packet))
                    .and_then(|_| {
                        let mut prefix = [0u8; 2];
                        stream.read_exact(&mut prefix)?;
                        let length = u16::from_be_bytes(prefix) as usize;
                        if !(12..=4096).contains(&length) {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "DNS TCP response length is invalid",
                            ));
                        }
                        let mut response = vec![0u8; length];
                        stream.read_exact(&mut response)?;
                        Ok(response)
                    });
                match result {
                    Ok(response) => Ok(response),
                    Err(error) => Err(error.to_string()),
                }
            }
            Err(error) => Err(error.to_string()),
        }
    };
    let duration = start.elapsed().as_millis() as u64;
    match response {
        Ok(response) => match admin_dns_response_status(&response, 0x6a31) {
            Ok((status, detail)) => {
                let (reason, answer) = detail.split_once('|').unwrap_or(("", detail.as_str()));
                admin_dns_test_result(domain, qtype, transport, &status, reason, answer, duration)
            }
            Err(error) => admin_dns_test_result(
                domain,
                qtype,
                transport,
                "INVALID_RESPONSE",
                &error,
                "",
                duration,
            ),
        },
        Err(error) => admin_dns_test_result(
            domain,
            qtype,
            transport,
            "TRANSPORT_ERROR",
            &format!("DNS {transport} request failed: {error}"),
            "",
            duration,
        ),
    }
}

fn run_admin_dns_checks(
    address: std::net::SocketAddr,
    checks: &[crate::config_sources::HealthCheck],
    transport: &str,
) -> Vec<AdminTestResult> {
    let queries = checks
        .iter()
        .flat_map(|check| {
            check
                .qtypes
                .iter()
                .map(move |qtype| (check.domain.clone(), *qtype))
        })
        .collect::<Vec<_>>();
    if queries.is_empty() {
        return vec![admin_test(
            format!("dig {}", transport.to_ascii_uppercase()),
            "NotOK",
            "No active DNS checks are configured",
        )];
    }

    let mut results = Vec::new();
    for batch in queries.chunks(5) {
        let batch_results = std::thread::scope(|scope| {
            let handles = batch
                .iter()
                .map(|(domain, qtype)| {
                    scope.spawn(move || run_admin_dns_query(address, domain, *qtype, transport))
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        admin_test(
                            format!("dig {}", transport.to_ascii_uppercase()),
                            "TRANSPORT_ERROR",
                            "DNS diagnostic worker panicked",
                        )
                    })
                })
                .collect::<Vec<_>>()
        });
        results.extend(batch_results);
    }
    results
}

fn admin_dns_listener_summary(
    transport: &str,
    address: std::net::SocketAddr,
    results: &[AdminTestResult],
) -> AdminTestResult {
    let received = results
        .iter()
        .filter(|result| {
            result.transport == transport
                && matches!(
                    result.status.as_str(),
                    "OK" | "NODATA" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "OTHER_RCODE"
                )
        })
        .count();
    if received > 0 {
        admin_test(
            format!("DNS {} listener", transport.to_ascii_uppercase()),
            "OK",
            format!("{address} returned {received} DNS response(s)"),
        )
    } else {
        admin_test(
            format!("DNS {} listener", transport.to_ascii_uppercase()),
            "NotOK",
            format!("{address} did not return a valid DNS response"),
        )
    }
}

fn admin_http_listener_test(address: std::net::SocketAddr) -> AdminTestResult {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Instant;

    let start = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&address, Duration::from_millis(1500)) {
        Ok(stream) => stream,
        Err(error) => {
            return admin_test(
                "HTTP listener",
                "NotOK",
                format!("HTTP listener connect failed: {error}"),
            );
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let host = address.to_string();
    let request = format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if let Err(error) = stream.write_all(request.as_bytes()) {
        return admin_test(
            "HTTP listener",
            "NotOK",
            format!("HTTP health request failed: {error}"),
        );
    }
    let mut response = [0u8; 256];
    let size = match stream.read(&mut response) {
        Ok(size) => size,
        Err(error) => {
            return admin_test(
                "HTTP listener",
                "NotOK",
                format!("HTTP health response failed: {error}"),
            );
        }
    };
    let first_line = String::from_utf8_lossy(&response[..size]);
    let elapsed = start.elapsed().as_millis();
    if first_line.starts_with("HTTP/1.1 200 ") || first_line.starts_with("HTTP/1.0 200 ") {
        admin_test(
            "HTTP listener",
            "OK",
            format!("{address} responds to /healthz ({elapsed} ms)"),
        )
    } else {
        admin_test(
            "HTTP listener",
            "NotOK",
            format!("{address} did not return HTTP 200 from /healthz"),
        )
    }
}

fn admin_test_json(result: &AdminTestResult) -> String {
    use crate::config::json_quote;
    let mut fields = vec![
        format!("\"name\":{}", json_quote(&result.name)),
        format!("\"status\":{}", json_quote(&result.status)),
    ];
    if !result.reason.is_empty() {
        fields.push(format!("\"reason\":{}", json_quote(&result.reason)));
    }
    if !result.domain.is_empty() {
        fields.push(format!("\"domain\":{}", json_quote(&result.domain)));
    }
    if !result.qtype.is_empty() {
        fields.push(format!("\"qtype\":{}", json_quote(&result.qtype)));
    }
    if !result.answer.is_empty() {
        fields.push(format!("\"answer\":{}", json_quote(&result.answer)));
    }
    if result.duration_ms > 0 {
        fields.push(format!("\"duration_ms\":{}", result.duration_ms));
    }
    if !result.transport.is_empty() {
        fields.push(format!("\"transport\":{}", json_quote(&result.transport)));
    }
    format!("{{{}}}", fields.join(","))
}

fn finalize_admin_tests(results: &[AdminTestResult]) -> String {
    use crate::config::json_quote;

    let passed = results
        .iter()
        .filter(|result| result.status == "OK")
        .count();
    let warnings = results
        .iter()
        .filter(|result| matches!(result.status.as_str(), "NODATA" | "NXDOMAIN" | "WARN"))
        .count();
    let failed = results.len().saturating_sub(passed + warnings);
    let status = if failed > 0 {
        "NotOK"
    } else if warnings > 0 {
        "Warning"
    } else {
        "OK"
    };
    let run_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let tests = results
        .iter()
        .map(admin_test_json)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"status\":{},\"run_at\":{},\"tests\":[{}],\"passed\":{},\"failed\":{},\"warnings\":{}}}",
        json_quote(status),
        run_at_ms,
        tests,
        passed,
        failed,
        warnings,
    )
}

fn read_trusted_xray_policy_script(root: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = root.parent().ok_or("plugin data directory has no parent")?;
    let scripts_dir = parent.join("scripts");
    let dir_meta = std::fs::symlink_metadata(&scripts_dir)
        .map_err(|error| format!("trusted scripts directory is unavailable: {error}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("trusted scripts directory must be a real non-symlink directory".into());
    }

    let script_path = scripts_dir.join("check-dns-integration.sh");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options.open(&script_path).map_err(|error| {
        format!("could not safely open trusted scripts/check-dns-integration.sh: {error}")
    })?;
    let metadata = file
        .metadata()
        .map_err(|_| "trusted Xray policy script metadata is unavailable".to_string())?;
    if !metadata.is_file() {
        return Err("trusted Xray policy script must be a regular file".into());
    }
    if metadata.mode() & 0o022 != 0 {
        return Err("trusted Xray policy script must not be group/world writable".into());
    }
    // SAFETY: getuid/geteuid have no preconditions and only return process IDs.
    let uid = unsafe { libc::getuid() };
    if metadata.uid() != uid && metadata.uid() != 0 {
        return Err("trusted Xray policy script must be owned by the plugin user or root".into());
    }
    if metadata.len() > 1 << 20 {
        return Err("trusted Xray policy script exceeds 1 MiB".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((1 << 20) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read trusted Xray policy script".to_string())?;
    if bytes.len() > 1 << 20 {
        return Err("trusted Xray policy script exceeds 1 MiB".into());
    }
    Ok(bytes)
}

fn spawn_in_own_process_group(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;

    // Every preflight child owns a process group, so shutdown can terminate the
    // entire command tree instead of orphaning a shell-launched helper process.
    command.process_group(0);
    command.spawn()
}

fn terminate_child_process_group(child: &mut std::process::Child) {
    let process_group = child.id() as libc::pid_t;
    if process_group > 1 {
        // SAFETY: a negative PID targets only the process group assigned to this child.
        unsafe {
            libc::kill(-process_group, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_for_child_or_shutdown(
    child: &mut std::process::Child,
    timeout: Duration,
    shutdown: &AtomicBool,
    timeout_error: &str,
    shutdown_error: &str,
    wait_error: &str,
) -> Result<std::process::ExitStatus, String> {
    let started = Instant::now();
    loop {
        if shutdown.load(Ordering::Acquire) {
            terminate_child_process_group(child);
            return Err(shutdown_error.to_owned());
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() < timeout => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                terminate_child_process_group(child);
                return Err(timeout_error.to_owned());
            }
            Err(_) => {
                terminate_child_process_group(child);
                return Err(wait_error.to_owned());
            }
        }
    }
}

fn run_trusted_xray_policy_script(
    script: &[u8],
    root: &Path,
    config: &crate::config::Config,
    shutdown: &AtomicBool,
) -> Result<(bool, String), String> {
    use std::process::{Command, Stdio};
    use std::thread;

    if shutdown.load(Ordering::Acquire) {
        return Err("server shutdown requested before Xray policy check".into());
    }
    let bash = find_preflight_executable(&["/usr/bin/bash", "/bin/bash"])?;
    let mut command = Command::new(bash);
    command.env_clear();
    for key in ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = spawn_in_own_process_group(
        command
            .arg("/dev/stdin")
            .env("LUCX_PLUGIN_DATA", root)
            .env("DOH_SKIP_PLUGIN_HEALTH_CHECK", "1")
            .env(
                "DOH_PLUGIN_PORT",
                config
                    .dns_listen_udp
                    .map(|address| address.port().to_string())
                    .unwrap_or_default(),
            )
            .env(
                "DOH_STATUS_URL",
                format!("http://{}/status", config.http_listen),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .map_err(|_| "could not start trusted Xray policy script".to_string())?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or("trusted Xray policy script stdin is unavailable")?;
    stdin
        .write_all(script)
        .map_err(|_| "could not provide trusted Xray policy script to bash".to_string())?;
    drop(stdin);

    let stdout = child
        .stdout
        .take()
        .ok_or("Xray policy stdout pipe is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("Xray policy stderr pipe is unavailable")?;
    let stdout_reader = thread::spawn(move || drain_command_output(stdout));
    let stderr_reader = thread::spawn(move || drain_command_output(stderr));
    let status = wait_for_child_or_shutdown(
        &mut child,
        Duration::from_secs(35),
        shutdown,
        "Xray policy check exceeded the 35 second timeout",
        "Xray policy check cancelled because the server is shutting down",
        "could not wait for Xray policy script",
    );
    let stdout = stdout_reader
        .join()
        .map_err(|_| "Xray policy stdout reader panicked".to_string())?
        .map_err(|_| "could not read Xray policy stdout".to_string())?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "Xray policy stderr reader panicked".to_string())?
        .map_err(|_| "could not read Xray policy stderr".to_string())?;

    let mut output = String::from_utf8_lossy(&stdout).into_owned();
    if !stderr.is_empty() {
        if !output.is_empty() {
            output.push('\n');
        }
        output.push_str(&String::from_utf8_lossy(&stderr));
    }
    let output = output.trim().to_owned();
    let output = if output.len() > 4096 {
        let start = output.len() - 4096;
        let boundary = (start..output.len())
            .find(|index| output.is_char_boundary(*index))
            .unwrap_or(output.len());
        output[boundary..].to_owned()
    } else {
        output
    };
    let output = redact_webui_log_line(&output);
    let status = status?;
    Ok((
        status.success(),
        if output.is_empty() {
            if status.success() {
                "Read-only Xray policy check completed successfully".into()
            } else {
                "Read-only Xray policy check failed".into()
            }
        } else {
            output
        },
    ))
}

fn run_webui_xray_policy_check(
    root: &Path,
    config: &crate::config::Config,
    shutdown: &AtomicBool,
) -> AdminTestResult {
    let script = match read_trusted_xray_policy_script(root) {
        Ok(script) => script,
        Err(error) => return admin_test("Xray DNS policy (advisory)", "NotOK", error),
    };
    match run_trusted_xray_policy_script(&script, root, config, shutdown) {
        Ok((true, output)) if output.contains("[WARN] Xray:") => {
            admin_test("Xray DNS policy (advisory)", "WARN", output)
        }
        Ok((true, output)) => admin_test("Xray DNS policy (advisory)", "OK", output),
        Ok((false, output)) => admin_test("Xray DNS policy (advisory)", "NotOK", output),
        Err(error) => admin_test("Xray DNS policy (advisory)", "NotOK", error),
    }
}

fn daemon_process_lock_diagnostic(data_dir: &Path) -> AdminTestResult {
    match read_source_nofollow(&data_dir.join("doh-health-monitor.pid")) {
        Ok(bytes) => {
            let pid = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok());
            if pid == Some(std::process::id()) {
                admin_test(
                    "Rust daemon process lock",
                    "OK",
                    format!(
                        "data-directory PID marker belongs to this daemon (PID {})",
                        std::process::id()
                    ),
                )
            } else {
                admin_test(
                    "Rust daemon process lock",
                    "NotOK",
                    "doh-health-monitor.pid is absent or does not contain this process PID",
                )
            }
        }
        Err(error) => admin_test("Rust daemon process lock", "NotOK", error),
    }
}

fn run_webui_admin_tests(data_dir: &Path, shutdown: &AtomicBool) -> String {
    use crate::config::Config;
    use crate::config_sources::read_sources;

    let mut results = Vec::new();
    let root = match safe_config_data_root(data_dir) {
        Ok(root) => root,
        Err(error) => {
            return finalize_admin_tests(&[admin_test("Configuration directory", "NotOK", error)]);
        }
    };

    match run_webui_plugin_preflight(&root, shutdown) {
        Ok(output) => results.push(admin_test("Plugin service preflight", "OK", output.trim())),
        Err((output, error)) => {
            let reason = if output.trim().is_empty() {
                error
            } else {
                format!("{}\n{error}", output.trim())
            };
            results.push(admin_test("Plugin service preflight", "NotOK", reason));
        }
    }

    results.push(daemon_process_lock_diagnostic(&root));

    let config_bytes = match read_config_nofollow(&root.join("config.json")) {
        Ok(bytes) => bytes,
        Err(error) => {
            results.push(admin_test("Read config.json", "NotOK", error));
            return finalize_admin_tests(&results);
        }
    };
    let config_text = match std::str::from_utf8(&config_bytes) {
        Ok(value) => value,
        Err(_) => {
            results.push(admin_test(
                "Validate config.json",
                "NotOK",
                "config.json must be UTF-8",
            ));
            return finalize_admin_tests(&results);
        }
    };
    let config = match Config::from_json(config_text) {
        Ok(config) => {
            results.push(admin_test(
                "Validate config.json",
                "OK",
                "JSON structure and settings are valid",
            ));
            config
        }
        Err(error) => {
            results.push(admin_test("Validate config.json", "NotOK", error));
            return finalize_admin_tests(&results);
        }
    };

    let sources = match read_sources(&root) {
        Ok(sources) => sources,
        Err(error) => {
            results.push(admin_test("Validate source files", "NotOK", error));
            return finalize_admin_tests(&results);
        }
    };
    let (config, _) =
        match config.apply_sources(&sources.providers, sources.checks, sources.local_hosts) {
            Ok(config) => config,
            Err(error) => {
                results.push(admin_test("Validate source files", "NotOK", error));
                return finalize_admin_tests(&results);
            }
        };
    results.push(admin_test(
        "Validate source files",
        "OK",
        format!(
            "DoH providers: {}, DNS checks: {}",
            config.upstreams.len(),
            config.groups.first().map_or(0, |group| group.checks.len())
        ),
    ));

    if let (Some(udp_address), Some(tcp_address)) = (config.dns_listen_udp, config.dns_listen_tcp) {
        let udp_results = run_admin_dns_checks(udp_address, &config.groups[0].checks, "udp");
        results.extend(udp_results.iter().cloned());
        results.push(admin_dns_listener_summary("udp", udp_address, &udp_results));

        let tcp_results = run_admin_dns_checks(tcp_address, &config.groups[0].checks, "tcp");
        results.extend(tcp_results.iter().cloned());
        results.push(admin_dns_listener_summary("tcp", tcp_address, &tcp_results));
    } else {
        results.push(admin_test(
            "DNS listeners",
            "OK",
            "Not initialized; UDP/TCP listeners are intentionally inactive until DHM initialization",
        ));
    }

    results.push(admin_http_listener_test(config.http_listen));
    results.push(run_webui_xray_policy_check(&root, &config, shutdown));
    finalize_admin_tests(&results)
}

fn find_preflight_executable(candidates: &[&str]) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    for candidate in candidates {
        let path = Path::new(candidate);
        let Ok(metadata) = std::fs::metadata(path) else {
            continue;
        };
        if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
            return Ok(path.to_path_buf());
        }
    }
    Err("required read-only preflight executable was not found in standard absolute paths".into())
}

fn drain_command_output<R: Read>(mut reader: R) -> std::io::Result<Vec<u8>> {
    const MAX_CAPTURE: usize = 1024 * 1024;
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let keep = MAX_CAPTURE.saturating_sub(output.len()).min(count);
        output.extend_from_slice(&chunk[..keep]);
        // Continue draining after the cap so a verbose child cannot block on a full pipe.
    }
    Ok(output)
}

fn run_preflight_command(
    executable: &Path,
    arguments: &[&str],
    timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<String, String> {
    use std::process::{Command, Stdio};
    use std::thread;

    if shutdown.load(Ordering::Acquire) {
        return Err("server shutdown requested before preflight command".into());
    }
    let mut command = Command::new(executable);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_in_own_process_group(&mut command)
        .map_err(|_| "could not start read-only preflight command".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or("preflight stdout pipe is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("preflight stderr pipe is unavailable")?;
    let stdout_reader = thread::spawn(move || drain_command_output(stdout));
    let stderr_reader = thread::spawn(move || drain_command_output(stderr));
    let status = wait_for_child_or_shutdown(
        &mut child,
        timeout,
        shutdown,
        "read-only preflight command timed out",
        "read-only preflight command cancelled because the server is shutting down",
        "could not wait for read-only preflight command",
    );
    let stdout = stdout_reader
        .join()
        .map_err(|_| "preflight stdout reader panicked".to_string())?
        .map_err(|_| "could not read preflight stdout".to_string())?;
    let _stderr = stderr_reader
        .join()
        .map_err(|_| "preflight stderr reader panicked".to_string())?
        .map_err(|_| "could not read preflight stderr".to_string())?;
    let status = status?;
    if !status.success() {
        return Err("read-only preflight command returned a non-zero exit status".into());
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn listener_owned_by_pid(output: &str, port: u16, pid: u32) -> bool {
    if port == 0 || pid <= 1 {
        return false;
    }
    for line in output.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        // ss -H -ltnp/-lunp: state, queues, local address, peer, then users.
        if fields.len() < 6 {
            continue;
        }
        let Some((raw_host, raw_port)) = fields[3].rsplit_once(':') else {
            continue;
        };
        if raw_port.parse::<u16>().ok() != Some(port) {
            continue;
        }
        let host = raw_host.trim_start_matches('[').trim_end_matches(']');
        if !host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
        {
            continue;
        }

        let mut rest = line;
        while let Some(position) = rest.find("pid=") {
            rest = &rest[position + 4..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && rest[..digits].parse::<u32>().ok() == Some(pid) {
                return true;
            }
            if digits == 0 {
                if rest.is_empty() {
                    break;
                }
                rest = &rest[1..];
            } else {
                rest = &rest[digits..];
            }
        }
    }
    false
}

fn check_minimal_http_health(address: std::net::SocketAddr) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3))
        .map_err(|_| "DoH Health Monitor health endpoint is unavailable".to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| "could not set health endpoint timeout".to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| "could not set health endpoint timeout".to_string())?;
    write!(
        stream,
        "GET /healthz HTTP/1.1\r\nHost: {address}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
    ).map_err(|_| "could not send health endpoint request".to_string())?;
    let mut response = Vec::new();
    stream
        .take(1024)
        .read_to_end(&mut response)
        .map_err(|_| "could not read health endpoint response".to_string())?;
    check_minimal_http_health_response(&response)
}

fn check_minimal_http_health_response(response: &[u8]) -> Result<(), String> {
    let Some(boundary) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err("health endpoint returned an invalid HTTP response".into());
    };
    let header = std::str::from_utf8(&response[..boundary])
        .map_err(|_| "health endpoint returned invalid HTTP headers".to_string())?;
    let body = &response[boundary + 4..];
    if !(header.starts_with("HTTP/1.1 200 ") || header.starts_with("HTTP/1.0 200 "))
        || body != b"ok"
    {
        return Err("health endpoint did not return HTTP 200 with the exact body 'ok'".into());
    }
    Ok(())
}

fn run_webui_plugin_preflight(
    data_dir: &Path,
    shutdown: &AtomicBool,
) -> Result<String, (String, String)> {
    use crate::config::Config;

    let mut output = String::new();
    let fail = |output: String, message: String| Err((output, message));
    if shutdown.load(Ordering::Acquire) {
        return fail(output, "server shutdown requested".into());
    }
    // SAFETY: geteuid has no preconditions and reads the effective UID.
    if unsafe { libc::geteuid() } != 0 {
        return fail(output, "plugin preflight must run as root".into());
    }
    let root = safe_config_data_root(data_dir).map_err(|error| (output.clone(), error))?;
    let config_bytes =
        read_config_nofollow(&root.join("config.json")).map_err(|error| (output.clone(), error))?;
    let config_text = std::str::from_utf8(&config_bytes)
        .map_err(|_| (output.clone(), "config.json must be UTF-8".into()))?;
    let config = Config::from_json(config_text)
        .map_err(|error| (output.clone(), format!("config.json is invalid: {error}")))?;
    if !config.initialized {
        if !config.http_listen.ip().is_loopback() {
            return fail(output, "setup-mode HTTP listener must use loopback".into());
        }
        check_minimal_http_health(config.http_listen).map_err(|error| (output.clone(), error))?;
        return Ok("Plugin is in setup mode; HTTP health is available and DNS listeners are intentionally inactive until DHM initialization".into());
    }
    let port = config
        .dns_listen_udp
        .ok_or_else(|| {
            (
                output.clone(),
                "initialized config has no DNS/UDP listener".into(),
            )
        })?
        .port();
    if !config
        .dns_listen_udp
        .is_some_and(|address| address.ip().is_loopback())
        || !config.http_listen.ip().is_loopback()
    {
        return fail(
            output,
            "configured DNS and HTTP listeners must use loopback".into(),
        );
    }

    const SERVICE: &str = "lucx-plugin-doh-health-monitor";
    let systemctl = find_preflight_executable(&["/usr/bin/systemctl", "/bin/systemctl"])
        .map_err(|error| (output.clone(), error))?;
    let ss = find_preflight_executable(&["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"])
        .map_err(|error| (output.clone(), error))?;

    output.push_str("Xray policy/plugin check started\n");
    let load_state = run_preflight_command(
        &systemctl,
        &["show", "--property=LoadState", "--value", SERVICE],
        Duration::from_secs(5),
        shutdown,
    )
    .map_err(|error| (output.clone(), error))?;
    if load_state.trim() != "loaded" {
        return fail(
            output,
            format!("DoH Health Monitor service {SERVICE:?} is not installed/loaded"),
        );
    }
    let _active = run_preflight_command(
        &systemctl,
        &["is-active", "--quiet", SERVICE],
        Duration::from_secs(5),
        shutdown,
    )
    .map_err(|_| {
        (
            output.clone(),
            format!("DoH Health Monitor service {SERVICE:?} is not active"),
        )
    })?;
    let pid_output = run_preflight_command(
        &systemctl,
        &["show", "--property=MainPID", "--value", SERVICE],
        Duration::from_secs(5),
        shutdown,
    )
    .map_err(|error| (output.clone(), error))?;
    let pid = pid_output
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or_else(|| {
            (
                output.clone(),
                format!("DoH Health Monitor service {SERVICE:?} has no valid MainPID"),
            )
        })?;
    use std::fmt::Write as _;
    let _ = writeln!(
        output,
        "PASS: DoH Health Monitor service {SERVICE:?} is active (MainPID={pid})"
    );

    for (transport, flag) in [("TCP", "-ltnp"), ("UDP", "-lunp")] {
        let sockets = run_preflight_command(&ss, &["-H", flag], Duration::from_secs(5), shutdown)
            .map_err(|error| (output.clone(), error))?;
        if !listener_owned_by_pid(&sockets, port, pid) {
            return fail(
                output,
                format!(
                    "loopback {transport} listener {port} is not owned by service MainPID {pid}"
                ),
            );
        }
        let _ = writeln!(
            output,
            "PASS: DoH Health Monitor loopback listener {port}/{transport} belongs to MainPID={pid}"
        );
    }

    check_minimal_http_health(config.http_listen).map_err(|error| (output.clone(), error))?;
    output.push_str("PASS: DoH Health Monitor minimal /healthz endpoint returns ok\n");
    output.push_str("Xray policy/plugin check completed successfully\n");
    Ok(output)
}

fn parse_integration_action(body: &[u8]) -> Result<String, String> {
    use crate::config::{Json, parse_json_value};

    let text =
        std::str::from_utf8(body).map_err(|_| "request body must be UTF-8 JSON".to_string())?;
    let Json::Object(mut fields) = parse_json_value(text)? else {
        return Err("integration request must be a JSON object".into());
    };
    let action = match fields.remove("action") {
        Some(Json::String(value)) => value.trim().to_ascii_lowercase(),
        _ => return Err("action must be a string".into()),
    };
    match fields.remove("confirmed") {
        None | Some(Json::Bool(_)) => {}
        _ => return Err("confirmed must be a boolean".into()),
    }
    if !fields.is_empty() {
        return Err(format!(
            "unknown integration request field {:?}",
            fields.keys().next().unwrap()
        ));
    }
    Ok(action)
}

fn tail_log_lines(value: &str, count: usize) -> Vec<String> {
    let trimmed = value.trim_end_matches(['\r', '\n']);
    let lines = trimmed.split('\n').collect::<Vec<_>>();
    let start = lines.len().saturating_sub(count);
    lines[start..]
        .iter()
        .map(|line| line.trim_end_matches('\r').to_owned())
        .collect()
}

fn read_safe_log_file(path: &Path, count: usize) -> Result<Vec<String>, String> {
    use std::os::unix::fs::OpenOptionsExt;

    const MAX_LOG_READ: u64 = 2 * 1024 * 1024;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(path)
        .map_err(|_| "log file is unavailable".to_string())?;
    let metadata = file
        .metadata()
        .map_err(|_| "log file metadata is unavailable".to_string())?;
    if !metadata.is_file() {
        return Err("log file is not a regular file".into());
    }
    let start = metadata.len().saturating_sub(MAX_LOG_READ);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|_| "could not seek to log tail".to_string())?;
    }
    let mut bytes = Vec::with_capacity(metadata.len().min(MAX_LOG_READ) as usize);
    file.take(MAX_LOG_READ)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read log tail".to_string())?;
    let mut value = String::from_utf8_lossy(&bytes).into_owned();
    if start > 0
        && let Some(newline) = value.find('\n')
    {
        value.drain(..=newline);
    }
    Ok(tail_log_lines(&value, count))
}

fn redact_webui_log_line(line: &str) -> String {
    let mut output = line.to_owned();
    for (needle, whitespace_after) in [
        ("Bearer ", true),
        ("apiToken:", true),
        ("XUI_API_TOKEN=", false),
    ] {
        let needle_lower = needle.to_ascii_lowercase();
        let mut offset = 0;
        loop {
            let lower = output.to_ascii_lowercase();
            let Some(relative) = lower
                .get(offset..)
                .and_then(|tail| tail.find(&needle_lower))
            else {
                break;
            };
            let marker_start = offset + relative;
            let mut value_start = marker_start + needle.len();
            if whitespace_after {
                while output
                    .as_bytes()
                    .get(value_start)
                    .is_some_and(u8::is_ascii_whitespace)
                {
                    value_start += 1;
                }
            }
            let value_end = output[value_start..]
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>'))
                .map(|relative| value_start + relative)
                .unwrap_or(output.len());
            if value_end == value_start {
                offset = (value_start + 1).min(output.len());
                continue;
            }
            output.replace_range(value_start..value_end, "[REDACTED]");
            offset = value_start + "[REDACTED]".len();
        }
    }
    output
}

fn read_webui_logs(data_dir: &Path, count: usize) -> Result<String, String> {
    use crate::config::json_quote;

    let metadata = std::fs::symlink_metadata(data_dir)
        .map_err(|_| "configuration directory is unavailable".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("configuration directory must be a real directory".into());
    }
    let root = std::fs::canonicalize(data_dir)
        .map_err(|_| "configuration directory is unavailable".to_string())?;
    let parent = root
        .parent()
        .ok_or("configuration directory has no parent")?;

    let plugin_lines = read_safe_log_file(&parent.join("plugin.log"), count).unwrap_or_default();
    let admin_lines =
        read_safe_log_file(&root.join("webui-admin-check.log"), count).unwrap_or_default();
    let mut all = Vec::new();
    let mut sources = Vec::new();

    if !plugin_lines.is_empty() && !admin_lines.is_empty() {
        let budget = count.saturating_sub(2);
        let plugin_budget = budget * 2 / 3;
        let admin_budget = budget - plugin_budget;
        let plugin_start = plugin_lines.len().saturating_sub(plugin_budget);
        let admin_start = admin_lines.len().saturating_sub(admin_budget);
        all.push("--- plugin.log ---".to_owned());
        all.extend(plugin_lines[plugin_start..].iter().cloned());
        all.push("--- webui-admin-check.log ---".to_owned());
        all.extend(admin_lines[admin_start..].iter().cloned());
        sources.push("plugin.log");
        sources.push("webui-admin-check.log");
    } else if !plugin_lines.is_empty() {
        all.push("--- plugin.log ---".to_owned());
        all.extend(plugin_lines);
        sources.push("plugin.log");
    } else if !admin_lines.is_empty() {
        all.push("--- webui-admin-check.log ---".to_owned());
        all.extend(admin_lines);
        sources.push("webui-admin-check.log");
    }

    if all.is_empty() {
        all.push(
            "Записи журнала пока недоступны. Проверьте plugin.log и webui-admin-check.log.".into(),
        );
    }
    let overflow = all.len().saturating_sub(count);
    if overflow > 0 {
        all.drain(..overflow);
    }
    let all = all
        .iter()
        .map(|line| json_quote(&redact_webui_log_line(line)))
        .collect::<Vec<_>>()
        .join(",");
    let source = if sources.is_empty() {
        "no log source".to_owned()
    } else {
        sources.join(" + ")
    };
    Ok(format!(
        "{{\"source\":{},\"lines\":[{}]}}",
        json_quote(&source),
        all
    ))
}

fn requested_log_line_count(target: &str) -> Result<usize, ()> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(250);
    };
    for parameter in query.split('&') {
        let (key, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if key == "lines" && !value.is_empty() {
            let count = value.parse::<usize>().map_err(|_| ())?;
            if !(20..=1000).contains(&count) {
                return Err(());
            }
            return Ok(count);
        }
    }
    Ok(250)
}

fn method_not_allowed(allow: &'static str) -> HttpResponse {
    HttpResponse::new(
        405,
        "Method Not Allowed",
        "text/plain; charset=utf-8",
        "method not allowed",
    )
    .header("Allow", allow)
}

fn expected_http_request_size(request: &[u8]) -> Option<usize> {
    let header_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Some(header_end + 4);
    }
    let headers = std::str::from_utf8(&request[..header_end]).ok()?;
    let mut content_length = 0usize;
    let mut saw_content_length = false;
    for line in headers.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if saw_content_length {
                return None;
            }
            saw_content_length = true;
            content_length = value.trim().parse::<usize>().ok()?;
            if content_length > MAX_HTTP_BODY_BYTES {
                return None;
            }
        }
    }
    Some(header_end + 4 + content_length)
}

/// `true` when `request` needs no further socket reads: the header block (and,
/// when `Content-Length` is present, the declared body) is fully buffered, or
/// the buffered size already exceeds every limit and must be rejected.
fn http_request_ready(request: &[u8]) -> bool {
    if request.len() > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES {
        return true;
    }
    let header_end = request.windows(4).position(|window| window == b"\r\n\r\n");
    if header_end.is_some_and(|end| end > MAX_HTTP_HEADER_BYTES)
        || (header_end.is_none() && request.len() > MAX_HTTP_HEADER_BYTES)
    {
        return true;
    }
    match expected_http_request_size(request) {
        Some(expected) => request.len() >= expected,
        None => header_end.is_some(),
    }
}

fn is_health_request_line(request: &[u8]) -> bool {
    let request_line = request
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    request_line.starts_with(b"GET /healthz ") || request_line.starts_with(b"HEAD /healthz ")
}

fn request_body(request: &[u8]) -> Option<&[u8]> {
    let header_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    request.get(header_end + 4..)
}

fn management_error(status: u16, reason: &'static str, error: &str) -> HttpResponse {
    HttpResponse::new(
        status,
        reason,
        "application/json; charset=utf-8",
        format!("{{\"error\":{}}}", crate::config::json_quote(error)),
    )
}

#[cfg(test)]
fn response_for(
    request: &[u8],
    status_token: &str,
    session: &mut WebUiSession,
    status: &dyn Fn() -> String,
) -> HttpResponse {
    response_for_with_shutdown(request, status_token, session, status, &NEVER_SHUTDOWN)
}

fn response_for_with_shutdown(
    request: &[u8],
    status_token: &str,
    session: &mut WebUiSession,
    status: &dyn Fn() -> String,
    shutdown: &AtomicBool,
) -> HttpResponse {
    let bad = || {
        HttpResponse::new(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "bad request",
        )
    };
    let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
        return bad();
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return bad();
    }
    let Ok(headers) = std::str::from_utf8(&request[..header_end]) else {
        return bad();
    };
    let mut lines = headers.split("\r\n");
    let Some(request_line) = lines.next() else {
        return bad();
    };
    let mut parts = request_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return bad();
    };
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || !target.starts_with('/')
        || target.starts_with("//")
    {
        return bad();
    }

    let mut host = None;
    let mut origin = None;
    let mut authorization = None;
    let mut duplicate_authorization = false;
    let mut cookie_header = None;
    let mut content_length = None;
    let mut duplicate_host_or_cookie = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return bad();
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return bad();
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if host.replace(value).is_some() {
                duplicate_host_or_cookie = true;
            }
        } else if name.eq_ignore_ascii_case("origin") {
            if origin.replace(value).is_some() {
                return bad();
            }
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.replace(value).is_some() {
                duplicate_authorization = true;
            }
        } else if name.eq_ignore_ascii_case("cookie") && cookie_header.replace(value).is_some() {
            duplicate_host_or_cookie = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.replace(value).is_some() {
                return bad();
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return bad();
        }
    }
    let body_length = match content_length {
        Some(value) => match value.parse::<usize>() {
            Ok(length) if length <= MAX_HTTP_BODY_BYTES => length,
            _ => return bad(),
        },
        None => 0,
    };
    let body_start = header_end + 4;
    if request.len() != body_start.saturating_add(body_length) {
        return bad();
    }
    let Some(host) = host else {
        return HttpResponse::new(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "missing host",
        );
    };
    if duplicate_host_or_cookie {
        return bad();
    }
    if !is_loopback_host(host) {
        return HttpResponse::new(
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            "invalid host",
        );
    }
    if !valid_origin(origin, host) {
        return HttpResponse::new(
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            "invalid origin",
        );
    }
    let cookie = match session_cookie_value(cookie_header) {
        Ok(value) => value,
        Err(()) => return bad(),
    };
    let authenticated = session.authorized(cookie);
    let route = target.split('?').next().unwrap_or(target);
    if !session.web_ui_enabled && !matches!(route, "/healthz" | "/status") {
        return HttpResponse::new(404, "Not Found", "text/plain; charset=utf-8", "not found");
    }

    match route {
        "/healthz" => {
            if !matches!(method, "GET" | "HEAD") {
                return method_not_allowed("GET, HEAD");
            }
            let body = if method == "HEAD" {
                Vec::new()
            } else {
                b"ok\n".to_vec()
            };
            HttpResponse::new(200, "OK", "text/plain; charset=utf-8", body)
        }
        "/status" => {
            if method != "GET" {
                return method_not_allowed("GET");
            }
            let valid_bearer = authorization.is_some_and(|value| {
                value.split_once(' ').is_some_and(|(scheme, token)| {
                    scheme.eq_ignore_ascii_case("Bearer")
                        && constant_time_equal(token.as_bytes(), status_token.as_bytes())
                })
            });
            if duplicate_authorization || !valid_bearer {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "text/plain; charset=utf-8",
                    "unauthorized",
                )
                .header("WWW-Authenticate", "Bearer");
            }
            HttpResponse::new(200, "OK", "application/json", status())
        }
        "/" => {
            if !matches!(method, "GET" | "HEAD") {
                return method_not_allowed("GET, HEAD");
            }
            if authenticated {
                let body = if method == "HEAD" {
                    Vec::new()
                } else {
                    crate::WEB_UI_INDEX.as_bytes().to_vec()
                };
                return HttpResponse::new(200, "OK", "text/html; charset=utf-8", body);
            }
            if method != "GET" {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "text/plain; charset=utf-8",
                    "authentication required",
                );
            }
            match session.exchange_bootstrap(bootstrap_query_token(target)) {
                Ok(Some(token)) => HttpResponse::new(303, "See Other", "text/plain; charset=utf-8", "")
                    .header("Location", "/")
                    .header(
                        "Set-Cookie",
                        format!("{WEB_UI_SESSION_COOKIE}={token}; Path=/; Max-Age={WEB_UI_SESSION_MAX_AGE}; HttpOnly; SameSite=Strict"),
                    ),
                Ok(None) => HttpResponse::new(401, "Unauthorized", "text/plain; charset=utf-8", "authentication required"),
                Err(_) => HttpResponse::new(500, "Internal Server Error", "text/plain; charset=utf-8", "could not create session"),
            }
        }
        "/app.js" => {
            if !matches!(method, "GET" | "HEAD") {
                return method_not_allowed("GET, HEAD");
            }
            let body = if method == "HEAD" {
                Vec::new()
            } else {
                crate::WEB_UI_APP.as_bytes().to_vec()
            };
            HttpResponse::new(200, "OK", "text/javascript; charset=utf-8", body)
        }
        "/api/v1/status" => {
            if method != "GET" {
                return method_not_allowed("GET");
            }
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            HttpResponse::new(200, "OK", "application/json; charset=utf-8", status())
        }
        "/api/v1/config" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "configuration unavailable");
            };
            match method {
                "GET" => match read_webui_config(data_dir) {
                    Ok(config) => {
                        HttpResponse::new(200, "OK", "application/json; charset=utf-8", config)
                    }
                    Err(_) => {
                        management_error(503, "Service Unavailable", "configuration unavailable")
                    }
                },
                "POST" => {
                    let Some(body) = request_body(request) else {
                        return bad();
                    };
                    match save_webui_config(data_dir, body) {
                        Ok(result) => {
                            HttpResponse::new(200, "OK", "application/json; charset=utf-8", result)
                        }
                        Err(error) => management_error(400, "Bad Request", &error),
                    }
                }
                _ => method_not_allowed("GET, POST"),
            }
        }
        "/api/v1/config/defaults" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            if method != "POST" {
                return method_not_allowed("POST");
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "configuration unavailable");
            };
            let Some(body) = request_body(request) else {
                return bad();
            };
            match reset_webui_config_section(data_dir, body) {
                Ok(result) => {
                    HttpResponse::new(200, "OK", "application/json; charset=utf-8", result)
                }
                Err(error) => management_error(400, "Bad Request", &error),
            }
        }
        "/api/v1/sources" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "sources unavailable");
            };
            match method {
                "GET" => match read_webui_sources(data_dir) {
                    Ok(sources) => {
                        HttpResponse::new(200, "OK", "application/json; charset=utf-8", sources)
                    }
                    Err(_) => management_error(503, "Service Unavailable", "sources unavailable"),
                },
                "POST" => {
                    let Some(body) = request_body(request) else {
                        return bad();
                    };
                    match save_webui_sources(data_dir, body) {
                        Ok(result) => {
                            HttpResponse::new(200, "OK", "application/json; charset=utf-8", result)
                        }
                        Err(error) => management_error(400, "Bad Request", &error),
                    }
                }
                _ => method_not_allowed("GET, POST"),
            }
        }
        "/api/v1/builder-sources" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(
                    503,
                    "Service Unavailable",
                    "source catalogue unavailable",
                );
            };
            match method {
                "GET" => match read_builder_sources(data_dir) {
                    Ok(body) => {
                        HttpResponse::new(200, "OK", "application/json; charset=utf-8", body)
                    }
                    Err(error) => management_error(503, "Service Unavailable", &error),
                },
                "POST" => {
                    let Some(body) = request_body(request) else {
                        return bad();
                    };
                    match save_builder_sources(data_dir, body) {
                        Ok(sources) => HttpResponse::new(
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            format!("{{\"ok\":true,\"sources\":{sources}}}"),
                        ),
                        Err(error) => management_error(400, "Bad Request", &error),
                    }
                }
                _ => method_not_allowed("GET, POST"),
            }
        }
        "/api/v1/gemini-key" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            if method != "POST" {
                return method_not_allowed("POST");
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "configuration unavailable");
            };
            let Some(body) = request_body(request) else {
                return bad();
            };
            match save_webui_gemini_key(data_dir, body) {
                Ok(()) => HttpResponse::new(
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    "{\"ok\":true,\"message\":\"Ключ сохранён в приватный файл с правами 0600. Содержимое не возвращается.\"}",
                ),
                Err(error) => management_error(400, "Bad Request", &error),
            }
        }
        "/api/v1/smart-hosts-cache" => {
            if method != "GET" {
                return method_not_allowed("GET");
            }
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return HttpResponse::new(
                    503,
                    "Service Unavailable",
                    "application/json; charset=utf-8",
                    "{\"error\":\"cache unavailable\"}",
                );
            };
            match read_webui_smart_hosts_cache(data_dir) {
                Ok(cache) => HttpResponse::new(200, "OK", "application/json; charset=utf-8", cache),
                Err(_) => HttpResponse::new(
                    503,
                    "Service Unavailable",
                    "application/json; charset=utf-8",
                    "{\"error\":\"cache unavailable\"}",
                ),
            }
        }
        "/api/v1/logs" => {
            if method != "GET" {
                return method_not_allowed("GET");
            }
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            let count = match requested_log_line_count(target) {
                Ok(count) => count,
                Err(()) => {
                    return HttpResponse::new(
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        "{\"error\":\"lines must be between 20 and 1000\"}",
                    );
                }
            };
            let Some(data_dir) = session.data_dir.as_deref() else {
                return HttpResponse::new(
                    503,
                    "Service Unavailable",
                    "application/json; charset=utf-8",
                    "{\"error\":\"logs unavailable\"}",
                );
            };
            match read_webui_logs(data_dir, count) {
                Ok(logs) => HttpResponse::new(200, "OK", "application/json; charset=utf-8", logs),
                Err(_) => HttpResponse::new(
                    503,
                    "Service Unavailable",
                    "application/json; charset=utf-8",
                    "{\"error\":\"logs unavailable\"}",
                ),
            }
        }
        "/api/v1/tests/run" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            if method != "POST" {
                return method_not_allowed("POST");
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "configuration unavailable");
            };
            let Some(body) = request_body(request) else {
                return bad();
            };
            match crate::config::parse_json_value(std::str::from_utf8(body).unwrap_or("")) {
                Ok(crate::config::Json::Object(fields)) if fields.is_empty() => HttpResponse::new(
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    run_webui_admin_tests(data_dir, shutdown),
                ),
                _ => management_error(
                    400,
                    "Bad Request",
                    "test request body must be an empty JSON object",
                ),
            }
        }
        "/api/v1/integration" => {
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            if method != "POST" {
                return method_not_allowed("POST");
            }
            let Some(body) = request_body(request) else {
                return bad();
            };
            let action = match parse_integration_action(body) {
                Ok(action) => action,
                Err(error) => return management_error(400, "Bad Request", &error),
            };
            if action != "check" {
                return management_error(
                    410,
                    "Gone",
                    "panel-changing Integrate/Remove are disabled; configure Xray manually using the approved Geosite DNS design",
                );
            }
            let Some(data_dir) = session.data_dir.as_deref() else {
                return management_error(503, "Service Unavailable", "configuration unavailable");
            };
            match run_webui_plugin_preflight(data_dir, shutdown) {
                Ok(output) => HttpResponse::new(
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    format!(
                        "{{\"ok\":true,\"action\":\"check\",\"output\":{}}}",
                        crate::config::json_quote(&output),
                    ),
                ),
                Err((output, error)) => HttpResponse::new(
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    format!(
                        "{{\"ok\":false,\"action\":\"check\",\"output\":{},\"error\":{}}}",
                        crate::config::json_quote(&output),
                        crate::config::json_quote(&error),
                    ),
                ),
            }
        }
        "/api/v1/logout" => {
            if method != "POST" {
                return method_not_allowed("POST");
            }
            if !authenticated {
                return HttpResponse::new(
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    "{\"error\":\"authentication required\"}",
                );
            }
            session.revoke();
            HttpResponse::new(204, "No Content", "text/plain; charset=utf-8", "")
                .header(
                    "Set-Cookie",
                    format!("{WEB_UI_SESSION_COOKIE}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict"),
                )
        }
        _ => HttpResponse::new(404, "Not Found", "text/plain; charset=utf-8", "not found"),
    }
}

fn write_response(stream: &mut TcpStream, response: HttpResponse) -> std::io::Result<()> {
    use std::fmt::Write as FmtWrite;

    let mut headers = String::with_capacity(256);
    write!(
        &mut headers,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len(),
    )
    .expect("writing an HTTP header to String cannot fail");
    for (name, value) in SECURITY_HEADERS {
        write!(&mut headers, "{name}: {value}\r\n")
            .expect("writing an HTTP header to String cannot fail");
    }
    for (name, value) in response.headers {
        write!(&mut headers, "{name}: {value}\r\n")
            .expect("writing an HTTP header to String cannot fail");
    }
    headers.push_str("\r\n");

    let mut output = Vec::with_capacity(headers.len() + response.body.len());
    output.extend_from_slice(headers.as_bytes());
    output.extend_from_slice(&response.body);
    stream.write_all(&output)
}

fn handle_connection(
    mut stream: TcpStream,
    initial_request: Vec<u8>,
    status_token: &str,
    session: &Arc<Mutex<WebUiSession>>,
    status: &dyn Fn() -> String,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    // Bytes already read by the accept front-end count toward the request.
    let mut request = initial_request;
    request.reserve(1024);
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    loop {
        if http_request_ready(&request) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(IO_TIMEOUT.min(remaining)))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        if let Some(expected) = expected_http_request_size(&request) {
            if request.len() >= expected {
                break;
            }
        } else if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if request.len() > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES {
            break;
        }
    }
    let request_line = request
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let health_request =
        request_line.starts_with(b"GET /healthz ") || request_line.starts_with(b"HEAD /healthz ");
    let long_test_request = request_line.starts_with(b"POST /api/v1/tests/run ");
    let response = if health_request {
        // Health checks must remain independent of an authenticated admin request
        // that may be running a long test or configuration operation.
        let mut isolated_session = WebUiSession::new(String::new());
        response_for_with_shutdown(
            &request,
            status_token,
            &mut isolated_session,
            status,
            shutdown,
        )
    } else if long_test_request {
        // Diagnostic execution can take tens of seconds. Snapshot auth state so
        // it does not hold the shared session mutex during the blocking work.
        let mut session_snapshot = session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        response_for_with_shutdown(
            &request,
            status_token,
            &mut session_snapshot,
            status,
            shutdown,
        )
    } else {
        let mut guard = session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        response_for_with_shutdown(&request, status_token, &mut guard, status, shutdown)
    };
    write_response(&mut stream, response)
}

pub fn serve_gracefully(
    listener: TcpListener,
    status_token: String,
    bootstrap_token: String,
    data_dir: PathBuf,
    status: StatusHandler,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    serve_inner(
        listener,
        status_token,
        bootstrap_token,
        data_dir,
        status,
        stop,
        HttpServerOptions {
            graceful_shutdown: true,
            web_ui_enabled: true,
            header_deadline: HTTP_REQUEST_DEADLINE,
        },
    )
}

/// Serve only LucX health and bearer-protected daemon status routes.
/// The temporary `web` process is the only server that enables UI routes.
pub fn serve_status_only(
    listener: TcpListener,
    status_token: String,
    data_dir: PathBuf,
    status: StatusHandler,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    serve_inner(
        listener,
        status_token,
        String::new(),
        data_dir,
        status,
        stop,
        HttpServerOptions {
            graceful_shutdown: false,
            web_ui_enabled: false,
            header_deadline: HTTP_REQUEST_DEADLINE,
        },
    )
}

/// Connections whose complete HTTP request has not arrived yet. The accept
/// loop buffers both headers and the bounded request body, so slow clients do
/// not occupy workers while sending either phase.
const MAX_PENDING_CONNECTIONS: usize = 256;
const ACCEPTS_PER_ROUND: usize = 64;

struct PendingConnection {
    stream: TcpStream,
    buffer: Vec<u8>,
    accepted: Instant,
}

enum PendingState {
    Waiting,
    Ready,
    Closed,
}

fn read_pending(connection: &mut PendingConnection) -> PendingState {
    let mut chunk = [0u8; 2048];
    loop {
        match connection.stream.read(&mut chunk) {
            Ok(0) => return PendingState::Closed,
            Ok(read) => {
                connection.buffer.extend_from_slice(&chunk[..read]);
                let header_end = connection
                    .buffer
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n");
                let header_too_large = match header_end {
                    Some(end) => end > MAX_HTTP_HEADER_BYTES,
                    None => connection.buffer.len() > MAX_HTTP_HEADER_BYTES,
                };
                if header_too_large
                    || connection.buffer.len() > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES
                    || http_request_ready(&connection.buffer)
                {
                    return PendingState::Ready;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return PendingState::Waiting;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return PendingState::Closed,
        }
    }
}

fn run_http_worker<F, P>(
    receiver: HttpWorkReceiver,
    worker_index: usize,
    shutdown: &AtomicBool,
    mut before_receive: P,
    mut handle_request: F,
) where
    F: FnMut(TcpStream, Vec<u8>),
    P: FnMut(),
{
    while !shutdown.load(Ordering::Acquire) {
        before_receive();
        let next = {
            let guard = receiver
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.recv_timeout(Duration::from_millis(100))
        };
        match next {
            Ok((stream, buffered)) => {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_request(stream, buffered);
                }))
                .is_err()
                {
                    crate::logging::emit(
                        "ERROR",
                        format_args!(
                            "HTTP worker recovered from request panic worker={worker_index}"
                        ),
                    );
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn http_worker_restart_backoff(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(5);
    Duration::from_millis(50).saturating_mul(1u32 << exponent)
}

fn run_http_worker_supervised<F, P>(
    receiver: HttpWorkReceiver,
    worker_done: mpsc::Sender<()>,
    worker_index: usize,
    shutdown: Arc<AtomicBool>,
    mut before_receive: P,
    mut handle_request: F,
) where
    F: FnMut(TcpStream, Vec<u8>),
    P: FnMut(),
{
    let mut failures = 0u32;
    while !shutdown.load(Ordering::Acquire) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_http_worker(
                Arc::clone(&receiver),
                worker_index,
                shutdown.as_ref(),
                &mut before_receive,
                &mut handle_request,
            );
        }));
        if result.is_ok() || shutdown.load(Ordering::Acquire) {
            break;
        }
        failures = failures.saturating_add(1);
        crate::logging::emit(
            "ERROR",
            format_args!(
                "HTTP worker supervisor restarting worker={worker_index} failures={failures}"
            ),
        );
        let deadline = Instant::now() + http_worker_restart_backoff(failures);
        while !shutdown.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }
    let _ = worker_done.send(());
}

fn serve_inner(
    listener: TcpListener,
    status_token: String,
    bootstrap_token: String,
    data_dir: PathBuf,
    status: StatusHandler,
    stop: Arc<AtomicBool>,
    options: HttpServerOptions,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    listener.set_nonblocking(true)?;
    const HTTP_WORKERS: usize = 16;
    const HTTP_QUEUE_CAPACITY: usize = 64;
    let (sender, receiver) = mpsc::sync_channel::<HttpWorkItem>(HTTP_QUEUE_CAPACITY);
    let receiver = Arc::new(Mutex::new(receiver));
    let mut web_ui_session = WebUiSession::with_data_dir(bootstrap_token, data_dir);
    web_ui_session.web_ui_enabled = options.web_ui_enabled;
    let session = Arc::new(Mutex::new(web_ui_session));
    let status_token = Arc::new(status_token);
    let (worker_done_tx, worker_done_rx) = mpsc::channel();
    let mut workers = Vec::with_capacity(HTTP_WORKERS);
    for index in 0..HTTP_WORKERS {
        let receiver = Arc::clone(&receiver);
        let session = Arc::clone(&session);
        let status_token = Arc::clone(&status_token);
        let status = Arc::clone(&status);
        let worker_shutdown = Arc::clone(&stop);
        let worker_done = worker_done_tx.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("plugin-http-{index}"))
                .spawn(move || {
                    let request_shutdown = Arc::clone(&worker_shutdown);
                    run_http_worker_supervised(
                        receiver,
                        worker_done,
                        index,
                        worker_shutdown,
                        || {},
                        move |stream, buffered| {
                            let _ = handle_connection(
                                stream,
                                buffered,
                                status_token.as_str(),
                                &session,
                                status.as_ref(),
                                request_shutdown.as_ref(),
                            );
                        },
                    );
                })?,
        );
    }
    drop(worker_done_tx);

    let mut pending: Vec<PendingConnection> = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let mut poll_set = Vec::with_capacity(pending.len() + 1);
        poll_set.push(libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for connection in &pending {
            poll_set.push(libc::pollfd {
                fd: connection.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SAFETY: `poll_set` is a live, initialized slice of `pollfd` and the
        // length passed is exactly its element count; every descriptor belongs
        // to a socket owned by this function for the duration of the call.
        let ready =
            unsafe { libc::poll(poll_set.as_mut_ptr(), poll_set.len() as libc::nfds_t, 20) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }

        // Serve connections that were already pending when poll() ran.
        let mut still_pending = Vec::with_capacity(pending.len());
        for (index, mut connection) in std::mem::take(&mut pending).into_iter().enumerate() {
            if poll_set[index + 1].revents != 0 {
                match read_pending(&mut connection) {
                    PendingState::Closed => continue,
                    PendingState::Ready => {
                        let PendingConnection { stream, buffer, .. } = connection;
                        if stream.set_nonblocking(false).is_err() {
                            continue;
                        }
                        if is_health_request_line(&buffer) && http_request_ready(&buffer) {
                            // Fully buffered: answering needs no further reads
                            // and the response is tiny, so do it right here,
                            // independent of worker saturation.
                            let _ = handle_connection(
                                stream,
                                buffer,
                                status_token.as_str(),
                                &session,
                                status.as_ref(),
                                stop.as_ref(),
                            );
                        } else {
                            // A full queue drops excess connections instead of
                            // allowing unbounded memory growth.
                            let _ = sender.try_send((stream, buffer));
                        }
                        continue;
                    }
                    PendingState::Waiting => {}
                }
            }
            if connection.accepted.elapsed() < options.header_deadline {
                still_pending.push(connection);
            }
        }
        pending = still_pending;

        if poll_set[0].revents != 0 {
            for _ in 0..ACCEPTS_PER_ROUND {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(true).is_err() {
                            continue;
                        }
                        if pending.len() >= MAX_PENDING_CONNECTIONS {
                            // Evict the oldest stalled connection so a fresh
                            // client (typically a health probe) is never the
                            // one turned away.
                            pending.remove(0);
                        }
                        pending.push(PendingConnection {
                            stream,
                            buffer: Vec::with_capacity(512),
                            accepted: Instant::now(),
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    let incomplete_requests = pending.len();
    drop(pending);
    if incomplete_requests > 0 {
        crate::logging::emit(
            "INFO",
            format_args!("HTTP shutdown closed incomplete_requests={incomplete_requests}"),
        );
    }
    drop(sender);
    if options.graceful_shutdown {
        // Match the temporary Go Web UI's bounded graceful shutdown. Workers
        // finish queued requests where possible, but a long diagnostic cannot
        // hold the Web UI process beyond this deadline.
        let deadline = Instant::now() + Duration::from_secs(5);
        for _ in 0..workers.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || worker_done_rx.recv_timeout(remaining).is_err() {
                break;
            }
        }
    }
    // The daemon keeps its fast-detach path; temporary Web UI workers have
    // been drained up to the graceful deadline above.
    drop(workers);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisory_xray_policy_warning_does_not_count_as_a_failed_check() {
        let report = finalize_admin_tests(&[admin_test(
            "Xray DNS policy (advisory)",
            "WARN",
            "[WARN] Xray: route is missing",
        )]);
        assert!(report.contains(r#""status":"Warning""#));
        assert!(report.contains(r#""failed":0"#));
        assert!(report.contains(r#""warnings":1"#));
    }
    use std::os::unix::fs::PermissionsExt;

    fn request(method: &str, target: &str, extra_headers: &[(&str, &str)]) -> Vec<u8> {
        let mut request =
            format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:18765\r\n").into_bytes();
        for (name, value) in extra_headers {
            request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        request
    }

    fn cookie_from(response: &HttpResponse) -> String {
        response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[test]
    fn webui_config_exposes_and_accepts_independent_quad_doh_settings() {
        let config = crate::config::Config::default_config();
        let view = editable_config_json(&config);
        assert!(view.contains("\"quad_doh_url\""));
        assert!(view.contains("\"quad_doh_bootstrap_resolvers\""));

        let request = br#"{"quad_doh_url":"https://dns.quad9.net/dns-query","quad_doh_timeout_seconds":12,"quad_doh_bootstrap_resolvers":["9.9.9.9"]}"#;
        let updated = merge_editable_config(&config.to_json_pretty(), request).unwrap();
        assert_eq!(updated.quad_doh_url, "https://dns.quad9.net/dns-query");
        assert_eq!(updated.quad_doh_timeout_seconds, 12);
        assert_eq!(
            updated.quad_doh_bootstrap_resolvers,
            vec!["9.9.9.9".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    fn cookie_value(response: &HttpResponse) -> String {
        cookie_from(response).split_once('=').unwrap().1.to_string()
    }

    #[test]
    fn daemon_status_mode_exposes_only_health_and_bearer_status_routes() {
        let mut session = WebUiSession::with_data_dir(String::new(), PathBuf::new());
        session.web_ui_enabled = false;
        let status = || "{\"ok\":true}".to_string();

        let health = response_for(
            &request("GET", "/healthz", &[]),
            "status-secret",
            &mut session,
            &status,
        );
        assert_eq!(health.status, 200);
        assert_eq!(health.body, b"ok\n");

        let daemon_status = response_for(
            &request(
                "GET",
                "/status",
                &[("Authorization", "Bearer status-secret")],
            ),
            "status-secret",
            &mut session,
            &status,
        );
        assert_eq!(daemon_status.status, 200);
        assert_eq!(daemon_status.body, br#"{"ok":true}"#);

        for (method, target) in [
            ("GET", "/"),
            ("GET", "/app.js"),
            ("GET", "/api/v1/status"),
            ("POST", "/api/v1/logout"),
        ] {
            let response = response_for(
                &request(method, target, &[]),
                "status-secret",
                &mut session,
                &status,
            );
            assert_eq!(response.status, 404, "{method} {target}");
        }
    }

    fn request_with_body(
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut request = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len(),
        ).into_bytes();
        for (name, value) in extra_headers {
            request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);
        request
    }

    fn editable_config_post_json(config: &crate::config::Config) -> String {
        let mut value: serde_json::Value =
            serde_json::from_str(&editable_config_json(config)).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("initialized");
        object.remove("dns_listen_udp");
        object.remove("dns_listen_tcp");
        serde_json::to_string(&value).unwrap()
    }

    fn fresh_config_data_dir() -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rust-webui-config-save-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        crate::config_sources::initialize_files(&path).unwrap();
        crate::config::Config::load_directory(&path).unwrap();
        path
    }

    fn exchanged_session(data_dir: &Path) -> (WebUiSession, String) {
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.to_path_buf());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(exchange.status, 303);
        let cookie = cookie_from(&exchange);
        (session, cookie)
    }

    #[test]
    fn managed_feature_update_uses_lock_backup_and_idempotent_write() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();

        let (changed, updated) =
            update_managed_feature_config(&data_dir, "smart-hosts", true).unwrap();
        assert!(changed);
        assert!(updated.smart_hosts_enabled);
        assert_eq!(
            std::fs::read(data_dir.join("config.json.bak")).unwrap(),
            original
        );

        let saved = std::fs::read(&config_path).unwrap();
        let (changed_again, unchanged) =
            update_managed_feature_config(&data_dir, "smart-hosts", true).unwrap();
        assert!(!changed_again);
        assert!(unchanged.smart_hosts_enabled);
        assert_eq!(std::fs::read(&config_path).unwrap(), saved);
        assert!(
            read_managed_feature_config(&data_dir)
                .unwrap()
                .smart_hosts_enabled
        );

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn smartdns_feature_operation_is_rejected_as_independent_toggle() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        std::fs::write(
            data_dir.join("tst-domen.txt"),
            "nonrequired.example;A;0;;;0\n",
        )
        .unwrap();

        let error = update_managed_feature_config(&data_dir, "smartdns", true).unwrap_err();
        assert!(error.contains("unknown feature"));
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert!(!data_dir.join("config.json.bak").exists());

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn status_token_is_256_bit_hex_and_written_private() {
        let nonce = Instant::now().elapsed().as_nanos();
        let dir =
            std::env::temp_dir().join(format!("rust-status-token-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = write_status_token(&dir).unwrap();
        assert_eq!(token.len(), 64);
        assert!(
            token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        let path = dir.join("status-api.token");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{token}\n")
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bootstrap_token_is_one_time_and_rotates_to_an_http_only_strict_cookie() {
        let mut session = WebUiSession::new("bootstrap-secret".into());
        let response = response_for(
            &request("GET", "/?token=bootstrap-secret", &[]),
            "status-secret",
            &mut session,
            &|| "{\"ok\":true}".into(),
        );
        assert_eq!(response.status, 303);
        assert_eq!(
            response
                .headers
                .iter()
                .find(|(name, _)| name == "Location")
                .unwrap()
                .1,
            "/"
        );
        let cookie = cookie_from(&response);
        assert!(cookie.starts_with(&format!("{WEB_UI_SESSION_COOKIE}=")));
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "Set-Cookie"
                    && value.contains("HttpOnly")
                    && value.contains("SameSite=Strict")
                    && value.contains("Max-Age=28800"))
        );
        let session_token = cookie_value(&response);
        assert_eq!(session_token.len(), 64);
        assert_ne!(session_token, "bootstrap-secret");

        let page = response_for(
            &request("GET", "/", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{\"ok\":true}".into(),
        );
        assert_eq!(page.status, 200);
        assert!(String::from_utf8_lossy(&page.body).contains("<html"));

        let replay = response_for(
            &request("GET", "/?token=bootstrap-secret", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(replay.status, 401);
    }

    #[test]
    fn session_cookie_authorizes_status_and_logout_revokes_it() {
        let mut session = WebUiSession::new("bootstrap".into());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);

        let status = response_for(
            &request("GET", "/api/v1/status", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{\"state\":\"ready\"}".into(),
        );
        assert_eq!(status.status, 200);
        assert_eq!(status.body, b"{\"state\":\"ready\"}");

        let logout = response_for(
            &request("POST", "/api/v1/logout", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(logout.status, 204);
        assert!(
            logout
                .headers
                .iter()
                .any(|(name, value)| name == "Set-Cookie"
                    && value.contains("Max-Age=0")
                    && value.contains("HttpOnly")
                    && value.contains("SameSite=Strict"))
        );

        let replay = response_for(
            &request("GET", "/api/v1/status", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(replay.status, 401);
    }

    #[test]
    fn expired_or_wrong_session_cookie_is_rejected() {
        let mut session = WebUiSession::new("bootstrap".into());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        assert!(!session.authorized(Some("wrong")));
        session.expires_at = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(
            response_for(
                &request("GET", "/api/v1/status", &[("Cookie", &cookie)]),
                "status-secret",
                &mut session,
                &|| "{}".into(),
            )
            .status,
            401
        );
    }

    #[test]
    fn loopback_host_and_same_origin_are_required() {
        let mut session = WebUiSession::new("bootstrap".into());
        let public_host = b"GET /healthz HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(
            response_for(public_host, "status", &mut session, &|| "{}".into()).status,
            403
        );

        let mismatched_origin = request("GET", "/healthz", &[("Origin", "http://localhost:18765")]);
        assert_eq!(
            response_for(&mismatched_origin, "status", &mut session, &|| "{}".into()).status,
            403
        );

        let matching_origin = request("GET", "/healthz", &[("Origin", "http://127.0.0.1:18765")]);
        assert_eq!(
            response_for(&matching_origin, "status", &mut session, &|| "{}".into()).status,
            200
        );

        let status_body = || "{}".to_string();
        for host in [
            "localhost:bad",
            "localhost:",
            "127.0.0.1:65536",
            "[::1]:not-a-port",
            "[::1]:65536",
        ] {
            let malformed_host = format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let response = response_for(
                malformed_host.as_bytes(),
                "status",
                &mut session,
                &status_body,
            );
            assert_eq!(
                response.status, 403,
                "accepted malformed loopback Host: {host}"
            );
        }
    }

    #[test]
    fn health_and_bearer_status_routes_remain_compatible() {
        let mut session = WebUiSession::new("bootstrap".into());
        let health = response_for(
            &request("GET", "/healthz", &[]),
            "secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(health.status, 200);
        assert_eq!(health.body, b"ok\n");

        let unauthorized = response_for(
            &request("GET", "/status", &[]),
            "secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthorized.status, 401);
        let accepted = response_for(
            &request("GET", "/status", &[("Authorization", "Bearer secret")]),
            "secret",
            &mut session,
            &|| "{\"ok\":true}".into(),
        );
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.body, b"{\"ok\":true}");
        assert!(
            !accepted
                .headers
                .iter()
                .any(|(name, value)| name == "WWW-Authenticate" && value == "Bearer")
        );
    }

    #[test]
    fn duplicate_authorization_and_cookie_headers_are_rejected() {
        let mut session = WebUiSession::new("bootstrap".into());
        let duplicate_auth = request(
            "GET",
            "/status",
            &[
                ("Authorization", "Bearer secret"),
                ("Authorization", "Bearer secret"),
            ],
        );
        assert_eq!(
            response_for(&duplicate_auth, "secret", &mut session, &|| "{}".into()).status,
            401
        );

        let duplicate_cookie = request(
            "GET",
            "/api/v1/status",
            &[
                ("Cookie", "doh_web_session=a"),
                ("Cookie", "doh_web_session=b"),
            ],
        );
        assert_eq!(
            response_for(&duplicate_cookie, "secret", &mut session, &|| "{}".into()).status,
            400
        );
    }

    #[test]
    fn preflight_child_process_group_is_terminated_on_server_shutdown() {
        let data_dir = fresh_config_data_dir();
        let marker = data_dir.join("child-finished-after-shutdown");
        let marker_arg = marker.to_string_lossy().into_owned();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let command = thread::spawn(move || {
            run_preflight_command(
                Path::new("/bin/sh"),
                &["-c", "sleep 30; printf done > \"$1\"", "sh", &marker_arg],
                Duration::from_secs(30),
                worker_shutdown.as_ref(),
            )
        });

        thread::sleep(Duration::from_millis(100));
        let shutdown_started = Instant::now();
        shutdown.store(true, Ordering::Release);
        let result = command.join().unwrap();

        assert!(
            result.is_err(),
            "shutdown must cancel the active child command"
        );
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(2),
            "child process group should terminate promptly on shutdown"
        );
        assert!(
            !marker.exists(),
            "a shell descendant must not survive shutdown and complete later"
        );
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn webui_process_lock_diagnostic_reads_the_daemon_pid_marker() {
        let data_dir = fresh_config_data_dir();
        let pid_path = data_dir.join("doh-health-monitor.pid");
        std::fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();

        let result = daemon_process_lock_diagnostic(&data_dir);
        assert_eq!(result.status, "OK");
        assert!(result.reason.contains(&std::process::id().to_string()));

        std::fs::remove_file(&pid_path).unwrap();
        std::fs::write(
            data_dir.join("daemon.lock"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let legacy_name_result = daemon_process_lock_diagnostic(&data_dir);
        assert_eq!(legacy_name_result.status, "NotOK");
        assert!(legacy_name_result.reason.contains("doh-health-monitor.pid"));

        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn tests_run_api_returns_authenticated_structured_diagnostics() {
        let data_dir = fresh_config_data_dir();
        std::fs::remove_file(data_dir.join("config.json")).unwrap();
        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body("POST", "/api/v1/tests/run", &[("Cookie", &cookie)], b"{}"),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.starts_with("{\"status\":\"NotOK\""));
        assert!(body.contains("\"tests\":["));
        assert!(body.contains("\"name\":\"Read config.json\""));
        assert!(body.contains("\"failed\":"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn trusted_xray_script_reader_rejects_symlinks_and_group_writable_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let parent = fresh_config_data_dir();
        let data_dir = parent.join("data");
        let scripts = parent.join("scripts");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&scripts).unwrap();
        let script = scripts.join("check-dns-integration.sh");
        std::fs::write(&script, b"printf 'safe\n'\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_trusted_xray_policy_script(&data_dir).unwrap(),
            b"printf 'safe\n'\n"
        );

        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            read_trusted_xray_policy_script(&data_dir)
                .unwrap_err()
                .contains("group/world writable")
        );

        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600)).unwrap();
        let target = parent.join("outside-script");
        std::fs::write(&target, b"echo outside\n").unwrap();
        std::fs::remove_file(&script).unwrap();
        symlink(&target, &script).unwrap();
        assert!(read_trusted_xray_policy_script(&data_dir).is_err());
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn trusted_xray_policy_script_executes_only_the_supplied_script_and_captures_output() {
        let parent = fresh_config_data_dir();
        let data_dir = parent.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config = crate::config::Config::default_config();
        let (ok, output) = run_trusted_xray_policy_script(
            b"printf 'port=%s\n' \"$DOH_PLUGIN_PORT\"; exit 0\n",
            &data_dir,
            &config,
            &NEVER_SHUTDOWN,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(output, "port=");

        let (ok, output) = run_trusted_xray_policy_script(
            b"printf 'expected failure\n'; exit 7\n",
            &data_dir,
            &config,
            &NEVER_SHUTDOWN,
        )
        .unwrap();
        assert!(!ok);
        assert!(output.contains("expected failure"));

        let unicode = "Проверка-".repeat(1000);
        let script = format!("printf '%s' '{}'; exit 0\n", unicode);
        let (ok, output) =
            run_trusted_xray_policy_script(script.as_bytes(), &data_dir, &config, &NEVER_SHUTDOWN)
                .unwrap();
        assert!(ok);
        assert!(output.len() <= 4096);
        assert!(output.is_char_boundary(output.len()));
        assert!(output.chars().all(|character| !character.is_control()));

        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn plugin_preflight_listener_check_requires_loopback_port_and_exact_systemd_pid() {
        let good_tcp = "LISTEN 0 128 127.0.0.1:5355 0.0.0.0:* users:(doh-health,pid=321,fd=7)";
        let good_udp = "UNCONN 0 0 [::1]:5355 [::]:* users:(doh-health,pid=321,fd=8)";
        let wrong_pid = "LISTEN 0 128 127.0.0.1:5355 0.0.0.0:* users:(other,pid=999,fd=7)";
        let wildcard = "LISTEN 0 128 0.0.0.0:5355 0.0.0.0:* users:(doh-health,pid=321,fd=7)";
        assert!(listener_owned_by_pid(good_tcp, 5355, 321));
        assert!(listener_owned_by_pid(good_udp, 5355, 321));
        assert!(!listener_owned_by_pid(wrong_pid, 5355, 321));
        assert!(!listener_owned_by_pid(wildcard, 5355, 321));
        assert!(!listener_owned_by_pid(good_tcp, 5356, 321));
        assert!(!listener_owned_by_pid(good_tcp, 5355, 1));
    }

    #[test]
    fn integration_api_only_allows_read_only_check_and_rejects_panel_changes() {
        let data_dir = fresh_config_data_dir();
        std::fs::remove_file(data_dir.join("config.json")).unwrap();
        let (mut session, cookie) = exchanged_session(&data_dir);

        let check = response_for(
            &request_with_body(
                "POST",
                "/api/v1/integration",
                &[("Cookie", &cookie)],
                br#"{"action":"check"}"#,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(check.status, 200);
        let check_body = String::from_utf8(check.body).unwrap();
        assert!(check_body.contains("\"action\":\"check\""));
        assert!(check_body.contains("\"ok\":false"));
        assert!(check_body.contains("\"output\":"));
        assert!(check_body.contains("\"error\":"));

        for action in ["integrate", "remove"] {
            let request_body = format!("{{\"action\":\"{action}\",\"confirmed\":true}}");
            let response = response_for(
                &request_with_body(
                    "POST",
                    "/api/v1/integration",
                    &[("Cookie", &cookie)],
                    request_body.as_bytes(),
                ),
                "status-secret",
                &mut session,
                &|| "{}".into(),
            );
            assert_eq!(response.status, 410);
            assert!(String::from_utf8_lossy(&response.body).contains("panel-changing"));
        }
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn admin_diagnostic_routes_require_session_method_and_valid_json() {
        let data_dir = fresh_config_data_dir();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let unauthorized = response_for(
            &request_with_body("POST", "/api/v1/tests/run", &[], b"{}"),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthorized.status, 401);

        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let wrong_method = response_for(
            &request("GET", "/api/v1/tests/run", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(wrong_method.status, 405);
        let invalid = response_for(
            &request_with_body("POST", "/api/v1/tests/run", &[("Cookie", &cookie)], b"{"),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(invalid.status, 400);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_api_returns_only_the_authenticated_editable_config_view() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir =
            std::env::temp_dir().join(format!("rust-webui-config-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&data_dir).unwrap();
        let config = crate::config::Config::default_config();
        std::fs::write(data_dir.join("config.json"), config.to_json_pretty()).unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/config", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("\"initialized\":false"));
        assert!(body.contains("\"dns_listen_udp\":null"));
        assert!(body.contains("\"reload_interval_seconds\":5"));
        assert!(body.contains("\"bootstrap_resolvers\":[\"1.1.1.1\",\"8.8.8.8\"]"));
        assert!(body.contains("\"gemini_api\""));
        assert!(body.contains("\"smart_hosts_source_mode\":\"multi-source\""));
        assert!(!body.contains("\"smart_hosts_source_url\""));
        assert!(!body.contains("\"api_key\""));
        assert!(!body.contains("\"upstreams\""));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_api_requires_a_session_and_rejects_empty_writes() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let unauthenticated = response_for(
            &request("GET", "/api/v1/config", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthenticated.status, 401);

        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let write = response_for(
            &request("POST", "/api/v1/config", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(write.status, 400);
        assert!(String::from_utf8_lossy(&write.body).contains("request body is empty"));
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert!(!data_dir.join("config.json.bak").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_api_rejects_symlinked_config_files() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-config-link-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        let outside = data_dir.with_extension("outside");
        std::fs::write(
            &outside,
            crate::config::Config::default_config().to_json_pretty(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, data_dir.join("config.json")).unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/config", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 503);
        std::fs::remove_file(data_dir.join("config.json")).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
        std::fs::remove_file(outside).unwrap();
    }

    #[test]
    fn sources_api_preserves_read_only_comment_rows_and_editable_fields() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir =
            std::env::temp_dir().join(format!("rust-webui-sources-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(
            data_dir.join("doh-servers.txt"),
            "# id;url\n# This is a comment\nprovider;https://dns.example/dns-query\n",
        )
        .unwrap();
        std::fs::write(data_dir.join("tst-domen.txt"), "# domain;qtypes;required;http_url;expected_status;verify_oidc\nexample.com;A,AAAA;1;;;0\n").unwrap();
        std::fs::write(
            data_dir.join("local-hosts.txt"),
            "# hostname;ipv4;ipv6\n# preserved comment\nexample.com;192.0.2.1;\n",
        )
        .unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/sources", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(
            body.contains("\"doh\":[{\"active\":false,\"editable\":false,\"raw\":\"# id;url\"}")
        );
        assert!(body.contains("\"raw\":\"# This is a comment\""));
        assert!(body.contains("\"fields\":[\"provider\",\"https://dns.example/dns-query\"]"));
        assert!(body.contains("\"checks\":[{\"active\":false,\"editable\":false"));
        assert!(body.contains("\"fields\":[\"example.com\",\"A,AAAA\",\"1\",\"\",\"\",\"0\"]"));
        assert!(body.contains("\"hosts\":[{\"active\":false,\"editable\":false"));
        assert!(body.contains("\"fields\":[\"example.com\",\"192.0.2.1\",\"\"]"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn sources_api_requires_session_and_rejects_empty_writes() {
        let data_dir = fresh_config_data_dir();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let unauthenticated = response_for(
            &request("GET", "/api/v1/sources", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthenticated.status, 401);

        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let write = response_for(
            &request("POST", "/api/v1/sources", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(write.status, 400);
        assert!(String::from_utf8_lossy(&write.body).contains("request body is empty"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn sources_api_saves_normalized_local_hosts_with_private_backup() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = fresh_config_data_dir();
        let path = data_dir.join("local-hosts.txt");
        let original = std::fs::read(&path).unwrap();
        let (mut session, cookie) = exchanged_session(&data_dir);
        let body = br##"{
            "kind":"hosts",
            "rows":[
                {"active":false,"editable":false,"raw":"# hostname;ipv4;ipv6"},
                {"active":true,"editable":true,"fields":["HOME.example.","192.0.2.40, 192.0.2.41","2001:db8::40"]},
                {"active":false,"editable":true,"fields":["disabled.example","192.0.2.42",""]}
            ]
        }"##;
        let response = response_for(
            &request_with_body("POST", "/api/v1/sources", &[("Cookie", &cookie)], body),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# hostname;ipv4;ipv6"));
        assert!(saved.contains("home.example;192.0.2.40,192.0.2.41;2001:db8::40"));
        assert!(saved.contains("# disabled.example;192.0.2.42;"));
        let backup = std::fs::read(path.with_file_name("local-hosts.txt.bak")).unwrap();
        assert_eq!(backup, original);
        assert_eq!(
            std::fs::metadata(path.with_file_name("local-hosts.txt.bak"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
        );

        let before_invalid = std::fs::read(&path).unwrap();
        let invalid = br#"{"kind":"hosts","rows":[{"active":true,"editable":true,"fields":["bad..example","192.0.2.99",""]}]}"#;
        let response = response_for(
            &request_with_body("POST", "/api/v1/sources", &[("Cookie", &cookie)], invalid),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert_eq!(std::fs::read(&path).unwrap(), before_invalid);
        assert_eq!(
            std::fs::read(path.with_file_name("local-hosts.txt.bak")).unwrap(),
            original
        );
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn sources_api_rejects_disabling_all_doh_providers_and_required_smartdns_checks() {
        let data_dir = fresh_config_data_dir();
        let doh_path = data_dir.join("doh-servers.txt");
        let doh_original = std::fs::read(&doh_path).unwrap();
        let (mut session, cookie) = exchanged_session(&data_dir);

        let disable_all = br#"{"kind":"doh","rows":[{"active":false,"editable":true,"fields":["provider","https://dns.example/dns-query"]}]}"#;
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/sources",
                &[("Cookie", &cookie)],
                disable_all,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert_eq!(std::fs::read(&doh_path).unwrap(), doh_original);

        let config = crate::config::Config::load_directory_unpersisted(&data_dir)
            .unwrap()
            .0;
        crate::config::Config::persist_snapshot(&data_dir, &config).unwrap();
        let checks_path = data_dir.join("tst-domen.txt");
        let checks_original = std::fs::read(&checks_path).unwrap();
        let no_required = br#"{"kind":"checks","rows":[{"active":true,"editable":true,"fields":["example.com","A,AAAA","0","","","0"]}]}"#;
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/sources",
                &[("Cookie", &cookie)],
                no_required,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("required health check"));
        assert_eq!(std::fs::read(&checks_path).unwrap(), checks_original);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn gemini_key_api_writes_private_file_without_echoing_the_secret() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = fresh_config_data_dir();
        let key = "AIza-test-private-gemini-secret";
        let body = format!("{{\"key\":{}}}", crate::config::json_quote(key));
        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/gemini-key",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let response_body = String::from_utf8(response.body).unwrap();
        assert!(response_body.contains("\"ok\":true"));
        assert!(!response_body.contains(key));
        let key_path = data_dir.join("gemini_api_key");
        assert_eq!(
            std::fs::read_to_string(&key_path).unwrap(),
            format!("{key}\n")
        );
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600,
        );
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn gemini_key_api_rejects_bad_keys_and_paths_that_escape_or_alias_managed_files() {
        let data_dir = fresh_config_data_dir();
        let (mut session, cookie) = exchanged_session(&data_dir);
        for bad_body in [
            br#"{"key":""}"#.as_slice(),
            br#"{"key":"has space"}"#.as_slice(),
            br#"{"key":"line\nbreak"}"#.as_slice(),
            br#"{"key":"secret","extra":true}"#.as_slice(),
        ] {
            let response = response_for(
                &request_with_body(
                    "POST",
                    "/api/v1/gemini-key",
                    &[("Cookie", &cookie)],
                    bad_body,
                ),
                "status-secret",
                &mut session,
                &|| "{}".into(),
            );
            assert_eq!(response.status, 400);
        }
        assert!(!data_dir.join("gemini_api_key").exists());

        let mut config = crate::config::Config::load_directory_unpersisted(&data_dir)
            .unwrap()
            .0;
        config.gemini_api.key_file = "../outside-secret".into();
        crate::config::Config::persist_snapshot(&data_dir, &config).unwrap();
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/gemini-key",
                &[("Cookie", &cookie)],
                br#"{"key":"secret"}"#,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert!(!data_dir.parent().unwrap().join("outside-secret").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn gemini_key_api_rejects_symlinked_parent_directories() {
        let data_dir = fresh_config_data_dir();
        let outside = data_dir.with_extension("gemini-outside");
        std::fs::create_dir_all(&outside).unwrap();
        let mut config = crate::config::Config::load_directory_unpersisted(&data_dir)
            .unwrap()
            .0;
        config.gemini_api.key_file = "nested/key".into();
        crate::config::Config::persist_snapshot(&data_dir, &config).unwrap();
        std::os::unix::fs::symlink(&outside, data_dir.join("nested")).unwrap();

        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/gemini-key",
                &[("Cookie", &cookie)],
                br#"{"key":"secret"}"#,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert!(!outside.join("key").exists());
        std::fs::remove_file(data_dir.join("nested")).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn sources_api_refuses_symlinked_local_hosts_backup() {
        let data_dir = fresh_config_data_dir();
        let path = data_dir.join("local-hosts.txt");
        let backup = data_dir.join("local-hosts.txt.bak");
        let target = data_dir.join("outside");
        std::fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, &backup).unwrap();
        let original = std::fs::read(&path).unwrap();
        let (mut session, cookie) = exchanged_session(&data_dir);
        let body = br#"{"kind":"hosts","rows":[{"active":true,"editable":true,"fields":["example.test","192.0.2.1",""]}]}"#;
        let response = response_for(
            &request_with_body("POST", "/api/v1/sources", &[("Cookie", &cookie)], body),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        std::fs::remove_file(&backup).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn sources_api_rejects_invalid_local_hosts_and_symlinked_sources() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-sources-link-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(data_dir.join("doh-servers.txt"), "# id;url\n").unwrap();
        std::fs::write(
            data_dir.join("tst-domen.txt"),
            "# domain;qtypes;required;http_url;expected_status;verify_oidc\n",
        )
        .unwrap();
        std::fs::write(data_dir.join("local-hosts.txt"), "bad host;192.0.2.1;\n").unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        assert!(read_webui_sources(&data_dir).is_err());
        std::fs::write(data_dir.join("local-hosts.txt"), "# hostname;ipv4;ipv6\n").unwrap();
        let outside = data_dir.with_extension("outside");
        std::fs::write(&outside, "# id;url\n").unwrap();
        std::fs::remove_file(data_dir.join("doh-servers.txt")).unwrap();
        std::os::unix::fs::symlink(&outside, data_dir.join("doh-servers.txt")).unwrap();

        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/sources", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 503);
        std::fs::remove_file(data_dir.join("doh-servers.txt")).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
        std::fs::remove_file(outside).unwrap();
    }

    #[test]
    fn smart_hosts_cache_api_returns_bounded_content_and_entry_count() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir =
            std::env::temp_dir().join(format!("rust-webui-cache-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(
            data_dir.join("smart-hosts-cache.txt"),
            "# generated snapshot\nexample.com;192.0.2.1\n\nother.example;192.0.2.2\n",
        )
        .unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/smart-hosts-cache", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("\"available\":true"));
        assert!(body.contains("\"bytes\":"));
        assert!(body.contains("\"entries\":2"));
        assert!(body.contains("example.com;192.0.2.1"));
        assert!(body.contains("other.example;192.0.2.2"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn smart_hosts_cache_api_reports_missing_cache_without_creating_it() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-cache-empty-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/smart-hosts-cache", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("\"available\":false"));
        assert!(body.contains("\"content\":\"\""));
        assert!(body.contains("\"bytes\":0"));
        assert!(body.contains("\"entries\":0"));
        assert!(!data_dir.join("smart-hosts-cache.txt").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn smart_hosts_cache_api_requires_session_and_rejects_symlinks() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-cache-link-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        let outside = data_dir.with_extension("outside");
        std::fs::write(&outside, "example.com;192.0.2.1\n").unwrap();
        std::os::unix::fs::symlink(&outside, data_dir.join("smart-hosts-cache.txt")).unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let unauthorized = response_for(
            &request("GET", "/api/v1/smart-hosts-cache", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthorized.status, 401);

        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/smart-hosts-cache", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 503);
        let write = response_for(
            &request("POST", "/api/v1/smart-hosts-cache", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(write.status, 405);
        std::fs::remove_file(data_dir.join("smart-hosts-cache.txt")).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
        std::fs::remove_file(outside).unwrap();
    }

    #[test]
    fn logs_api_reads_local_files_and_redacts_bearer_secrets() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rust-webui-logs-{}-{nonce}", std::process::id()));
        let data_dir = root.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(
            root.join("plugin.log"),
            "plugin startup\nAuthorization: Bearer hidden-plugin-secret\n",
        )
        .unwrap();
        std::fs::write(
            data_dir.join("webui-admin-check.log"),
            "admin check\napiToken: hidden-admin-secret\n",
        )
        .unwrap();

        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/logs?lines=20", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("\"source\":\"plugin.log + webui-admin-check.log\""));
        assert!(body.contains("plugin startup"));
        assert!(body.contains("admin check"));
        assert!(body.contains("Authorization: Bearer [REDACTED]"));
        assert!(body.contains("apiToken: [REDACTED]"));
        assert!(!body.contains("hidden-plugin-secret"));
        assert!(!body.contains("hidden-admin-secret"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn logs_api_enforces_authentication_method_and_line_bounds() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-logs-auth-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let unauthenticated = response_for(
            &request("GET", "/api/v1/logs", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(unauthenticated.status, 401);
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        for path in [
            "/api/v1/logs?lines=19",
            "/api/v1/logs?lines=1001",
            "/api/v1/logs?lines=bad",
        ] {
            assert_eq!(
                response_for(
                    &request("GET", path, &[("Cookie", &cookie)]),
                    "status-secret",
                    &mut session,
                    &|| "{}".into()
                )
                .status,
                400
            );
        }
        let write = response_for(
            &request("POST", "/api/v1/logs", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(write.status, 405);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn logs_api_reports_missing_log_sources_without_external_commands() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "rust-webui-logs-empty-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut session = WebUiSession::with_data_dir("bootstrap".into(), data_dir.clone());
        let exchange = response_for(
            &request("GET", "/?token=bootstrap", &[]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        let cookie = cookie_from(&exchange);
        let response = response_for(
            &request("GET", "/api/v1/logs", &[("Cookie", &cookie)]),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 200);
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("\"source\":\"no log source\""));
        assert!(body.contains("Записи журнала пока недоступны"));
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_api_saves_validated_values_atomically_and_creates_a_backup() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let body = editable_config_post_json(&current)
            .replace("\"timeout_seconds\":5", "\"timeout_seconds\":9");
        assert!(body.contains("\"timeout_seconds\":9"));

        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let result = String::from_utf8(response.body).unwrap();
        assert!(result.contains("\"ok\":true"));
        assert!(result.contains("\"restart_required\":false"));
        assert!(result.contains("\"timeout_seconds\":9"));

        let saved = crate::config::Config::load_directory_unpersisted(&data_dir)
            .unwrap()
            .0;
        assert_eq!(saved.health.timeout_seconds, 9);
        let backup = std::fs::read(data_dir.join("config.json.bak")).unwrap();
        assert_eq!(backup, original);
        assert_eq!(
            std::fs::metadata(config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_defaults_api_resets_only_the_requested_section() {
        let data_dir = fresh_config_data_dir();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let mut modified = current.clone();
        modified.health.timeout_seconds = 9;
        modified.cache.min_ttl_seconds = 7;
        modified.bootstrap_resolvers = vec!["9.9.9.9".parse().unwrap()];
        crate::config::Config::persist_snapshot(&data_dir, &modified).unwrap();

        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config/defaults",
                &[("Cookie", &cookie)],
                br#"{"section":"health"}"#,
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let result = String::from_utf8(response.body).unwrap();
        assert!(result.contains("\"restart_required\":false"));
        let saved = crate::config::Config::load_directory_unpersisted(&data_dir)
            .unwrap()
            .0;
        assert_eq!(saved.health, current.health);
        assert_eq!(saved.cache, modified.cache);
        assert_eq!(saved.bootstrap_resolvers, modified.bootstrap_resolvers);
        assert!(data_dir.join("config.json.bak").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn invalid_config_update_does_not_change_config_or_create_backup() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let body = editable_config_post_json(&current).replace(
            "\"smart_hosts_source_poll_interval_minutes\":60",
            "\"smart_hosts_source_poll_interval_minutes\":61",
        );
        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert!(!data_dir.join("config.json.bak").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_update_rejects_http_listener_port_conflicts_before_writing() {
        use std::net::TcpListener;

        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied = listener.local_addr().unwrap();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let body = editable_config_post_json(&current).replace(
            "\"http_listen\":\"127.0.0.1:18765\"",
            &format!("\"http_listen\":\"{occupied}\""),
        );
        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("cannot be bound"));
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert!(!data_dir.join("config.json.bak").exists());
        drop(listener);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_api_rejects_dhm_owned_dns_listener_edits() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let mut value: serde_json::Value =
            serde_json::from_str(&editable_config_post_json(&current)).unwrap();
        value["dns_listen_udp"] = serde_json::Value::String("127.0.0.1:5533".into());
        let body = serde_json::to_string(&value).unwrap();

        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        let error_body = String::from_utf8_lossy(&response.body);
        assert!(error_body.contains("unknown editable configuration field"));
        assert!(error_body.contains("dns_listen_udp"));
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert!(!data_dir.join("config.json.bak").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn config_update_refuses_symlinked_backup_without_touching_target() {
        let data_dir = fresh_config_data_dir();
        let config_path = data_dir.join("config.json");
        let original = std::fs::read(&config_path).unwrap();
        let target = data_dir.join("backup-target");
        std::fs::write(&target, b"keep me").unwrap();
        std::os::unix::fs::symlink(&target, data_dir.join("config.json.bak")).unwrap();
        let current = crate::config::Config::load_directory(&data_dir).unwrap().0;
        let body = editable_config_post_json(&current)
            .replace("\"timeout_seconds\":5", "\"timeout_seconds\":9");
        let (mut session, cookie) = exchanged_session(&data_dir);
        let response = response_for(
            &request_with_body(
                "POST",
                "/api/v1/config",
                &[("Cookie", &cookie)],
                body.as_bytes(),
            ),
            "status-secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(response.status, 400);
        assert_eq!(std::fs::read(&config_path).unwrap(), original);
        assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
        std::fs::remove_file(data_dir.join("config.json.bak")).unwrap();
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn http_request_body_parser_requires_one_bounded_content_length() {
        let body = br#"{"section":"health"}"#;
        let valid = request_with_body("POST", "/api/v1/config/defaults", &[], body);
        assert_eq!(expected_http_request_size(&valid), Some(valid.len()));
        assert_eq!(request_body(&valid), Some(body.as_slice()));

        let missing_length = b"POST /api/v1/config HTTP/1.1\r\nHost: localhost\r\n\r\n{}";
        assert_eq!(
            response_for(
                missing_length,
                "secret",
                &mut WebUiSession::new("bootstrap".into()),
                &|| "{}".into()
            )
            .status,
            400
        );
        let duplicate_length = b"POST /api/v1/config HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(expected_http_request_size(duplicate_length), None);
        let chunked = b"POST /api/v1/config HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(expected_http_request_size(chunked), None);
        let oversized = format!(
            "POST /api/v1/config HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 1,
        );
        assert_eq!(expected_http_request_size(oversized.as_bytes()), None);
    }

    #[test]
    fn static_script_is_available_without_a_session_but_unknown_paths_are_not() {
        let mut session = WebUiSession::new("bootstrap".into());
        let script = response_for(
            &request("GET", "/app.js", &[]),
            "secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(script.status, 200);
        assert!(String::from_utf8_lossy(&script.body).contains("api("));
        assert_eq!(
            response_for(
                &request("GET", "/missing", &[]),
                "secret",
                &mut session,
                &|| "{}".into()
            )
            .status,
            404
        );
        assert_eq!(
            response_for(
                &request("GET", "/api/v1/status", &[]),
                "secret",
                &mut session,
                &|| "{}".into()
            )
            .status,
            401
        );
    }

    #[test]
    fn method_and_origin_checks_reject_mutation_from_another_origin() {
        let mut session = WebUiSession::new("bootstrap".into());
        let wrong_method = response_for(
            &request("POST", "/healthz", &[]),
            "secret",
            &mut session,
            &|| "{}".into(),
        );
        assert_eq!(wrong_method.status, 405);

        let wrong_origin = request(
            "POST",
            "/api/v1/logout",
            &[
                ("Origin", "http://127.0.0.2:18765"),
                ("Cookie", "doh_web_session=any"),
            ],
        );
        assert_eq!(
            response_for(&wrong_origin, "secret", &mut session, &|| "{}".into()).status,
            403
        );
    }

    #[test]
    fn http_worker_survives_panicking_request_handler_and_processes_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let first_client = TcpStream::connect(address).unwrap();
        let (first_stream, _) = listener.accept().unwrap();
        let second_client = TcpStream::connect(address).unwrap();
        let (second_stream, _) = listener.accept().unwrap();

        let (queue_tx, queue_rx) = mpsc::sync_channel(2);
        let receiver = Arc::new(Mutex::new(queue_rx));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (worker_done_tx, worker_done_rx) = mpsc::channel();
        let (processed_tx, processed_rx) = mpsc::channel();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let worker_shutdown = Arc::clone(&shutdown);

        let worker = thread::spawn(move || {
            run_http_worker_supervised(
                receiver,
                worker_done_tx,
                7,
                worker_shutdown,
                || {},
                move |stream, _buffered| {
                    drop(stream);
                    if worker_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("injected HTTP request handler panic");
                    }
                    processed_tx.send(()).unwrap();
                },
            );
        });

        queue_tx.send((first_stream, Vec::new())).unwrap();
        queue_tx.send((second_stream, Vec::new())).unwrap();
        drop(queue_tx);

        processed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("HTTP worker did not process the request after recovering from panic");
        worker.join().unwrap();
        worker_done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("HTTP worker did not report completion after queue shutdown");

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        drop((first_client, second_client));
    }

    #[test]
    fn http_worker_supervisor_restarts_after_unexpected_worker_panic_with_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (stream, _) = listener.accept().unwrap();

        let (queue_tx, queue_rx) = mpsc::sync_channel(1);
        let receiver = Arc::new(Mutex::new(queue_rx));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (worker_done_tx, worker_done_rx) = mpsc::channel();
        let (processed_tx, processed_rx) = mpsc::channel();
        let before_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let before_calls_worker = Arc::clone(&before_calls);
        let worker_shutdown = Arc::clone(&shutdown);

        let worker = thread::spawn(move || {
            run_http_worker_supervised(
                receiver,
                worker_done_tx,
                9,
                worker_shutdown,
                move || {
                    if before_calls_worker.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("injected panic outside HTTP request handler");
                    }
                },
                move |stream, _buffered| {
                    drop(stream);
                    processed_tx.send(()).unwrap();
                },
            );
        });

        queue_tx.send((stream, Vec::new())).unwrap();
        drop(queue_tx);

        processed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("HTTP worker supervisor did not restart after an unexpected panic");
        worker.join().unwrap();
        worker_done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("HTTP supervisor did not report worker completion");
        assert!(before_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(http_worker_restart_backoff(1), Duration::from_millis(50));
        assert_eq!(http_worker_restart_backoff(2), Duration::from_millis(100));
        assert_eq!(http_worker_restart_backoff(10), Duration::from_millis(1600));
        drop(client);
    }

    #[test]
    fn healthz_remains_responsive_while_status_handler_is_blocked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let callback_release = Arc::clone(&release_rx);
        let status: StatusHandler = Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = callback_release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv_timeout(Duration::from_secs(3));
            "{}".to_owned()
        });
        let server = thread::spawn(move || {
            serve_status_only(
                listener,
                "status-secret".to_owned(),
                PathBuf::new(),
                status,
                server_stop,
            )
        });

        let status_client = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            write!(
                stream,
                "GET /status HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer status-secret\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            response
        });

        let status_handler_entered = entered_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        let health_started = Instant::now();
        let health_response = (|| -> std::io::Result<Vec<u8>> {
            let mut stream = TcpStream::connect(address)?;
            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
            write!(
                stream,
                "GET /healthz HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response)?;
            Ok(response)
        })();
        let health_elapsed = health_started.elapsed();

        let _ = release_tx.send(());
        let status_response = status_client.join().unwrap();
        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();

        assert!(
            status_handler_entered,
            "the authenticated /status handler did not block"
        );
        let health_response = health_response.expect("health check was blocked by /status");
        assert!(
            String::from_utf8_lossy(&health_response).starts_with("HTTP/1.1 200 "),
            "unexpected /healthz response: {}",
            String::from_utf8_lossy(&health_response)
        );
        assert!(
            health_elapsed < Duration::from_secs(1),
            "/healthz took {health_elapsed:?} while /status was blocked"
        );
        assert!(
            String::from_utf8_lossy(&status_response).starts_with("HTTP/1.1 200 "),
            "unexpected /status response: {}",
            String::from_utf8_lossy(&status_response)
        );
    }

    fn spawn_status_only_server(
        header_deadline: Option<Duration>,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicBool>,
        thread::JoinHandle<std::io::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let status: StatusHandler = Arc::new(|| "{}".to_owned());
        let server = thread::spawn(move || {
            serve_inner(
                listener,
                "status-secret".to_owned(),
                String::new(),
                PathBuf::new(),
                status,
                server_stop,
                HttpServerOptions {
                    graceful_shutdown: false,
                    web_ui_enabled: false,
                    header_deadline: header_deadline.unwrap_or(HTTP_REQUEST_DEADLINE),
                },
            )
        });
        (address, stop, server)
    }

    fn healthz_roundtrip(address: std::net::SocketAddr) -> (String, Duration) {
        let started = Instant::now();
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        write!(
            stream,
            "GET /healthz HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);
        (
            String::from_utf8_lossy(&response).into_owned(),
            started.elapsed(),
        )
    }

    #[test]
    fn healthz_stays_fast_while_hundreds_of_clients_stall_before_finishing_headers() {
        let (address, stop, server) = spawn_status_only_server(None);
        // More stalled connections than the pending set holds: half send a
        // partial request line, half send nothing at all.
        let mut stalled = Vec::new();
        for index in 0..300 {
            let mut stream = TcpStream::connect(address).unwrap();
            if index % 2 == 0 {
                stream
                    .write_all(b"GET /healthz HTTP/1.1\r\nHost: stalled\r\n")
                    .unwrap();
            }
            stalled.push(stream);
        }
        thread::sleep(Duration::from_millis(100));
        let (response, elapsed) = healthz_roundtrip(address);
        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "unexpected: {response}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "/healthz took {elapsed:?} behind stalled header-phase clients"
        );
        drop(stalled);
    }

    #[test]
    fn stalled_request_bodies_do_not_occupy_http_workers() {
        let (address, stop, server) = spawn_status_only_server(None);
        let mut stalled = Vec::new();
        // Twice the worker count: none of these incomplete bodies may consume
        // a worker or delay the independent /healthz fast path.
        for _ in 0..32 {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(
                format!(
                    "GET /status HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer status-secret\r\nContent-Length: 128\r\nConnection: keep-alive\r\n\r\nx"
                ).as_bytes()
            ).unwrap();
            stalled.push(stream);
        }
        // Let the accept/poll loop observe every incomplete request before
        // measuring the health probe latency.
        thread::sleep(Duration::from_millis(100));

        let (response, elapsed) = healthz_roundtrip(address);
        let mut admin = TcpStream::connect(address).unwrap();
        admin
            .set_read_timeout(Some(Duration::from_millis(750)))
            .unwrap();
        write!(
            admin,
            "GET /status HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer status-secret\r\nConnection: close\r\n\r\n"
        ).unwrap();
        let mut admin_response = Vec::new();
        admin.read_to_end(&mut admin_response).unwrap();

        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(
            String::from_utf8_lossy(&admin_response).starts_with("HTTP/1.1 200 "),
            "admin request was blocked behind an incomplete body: {}",
            String::from_utf8_lossy(&admin_response)
        );
        assert!(elapsed < Duration::from_millis(500));
        drop(stalled);
    }

    #[test]
    fn graceful_web_shutdown_closes_incomplete_header_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let status: StatusHandler = Arc::new(|| "{}".to_owned());
        let server = thread::spawn(move || {
            serve_inner(
                listener,
                "status-secret".to_owned(),
                "bootstrap-secret".to_owned(),
                PathBuf::new(),
                status,
                server_stop,
                HttpServerOptions {
                    graceful_shutdown: true,
                    web_ui_enabled: true,
                    header_deadline: HTTP_REQUEST_DEADLINE,
                },
            )
        });
        let mut stalled = TcpStream::connect(address).unwrap();
        stalled
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: incomplete\r\n")
            .unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        thread::sleep(Duration::from_millis(50));
        stop.store(true, Ordering::Release);
        let mut response = [0u8; 16];
        let read = stalled.read(&mut response);
        server.join().unwrap().unwrap();
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "incomplete request unexpectedly remained open during shutdown"
        );
    }

    #[test]
    fn stalled_header_connections_are_closed_after_the_header_deadline() {
        let (address, stop, server) = spawn_status_only_server(Some(Duration::from_millis(300)));
        let mut stalled = TcpStream::connect(address).unwrap();
        stalled
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: stalled\r\n")
            .unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let started = Instant::now();
        let mut buffer = [0u8; 16];
        let outcome = stalled.read(&mut buffer);
        let closed_after = started.elapsed();
        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        assert!(
            matches!(outcome, Ok(0) | Err(_)) && closed_after < Duration::from_secs(2),
            "stalled connection was not closed promptly: {outcome:?} after {closed_after:?}"
        );
    }

    #[test]
    fn requests_whose_headers_arrive_in_pieces_are_still_served() {
        let (address, stop, server) = spawn_status_only_server(None);
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(b"GET /status HTTP/1.1\r\nHost: ").unwrap();
        thread::sleep(Duration::from_millis(150));
        write!(
            stream,
            "{address}\r\nAuthorization: Bearer status-secret\r\nConnection: close\r\n"
        )
        .unwrap();
        thread::sleep(Duration::from_millis(150));
        stream.write_all(b"\r\n").unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "unexpected: {response}"
        );
    }
    #[test]
    fn builder_source_catalog_api_persists_edits_and_rejects_empty_active_set() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "webui-builder-sources-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&data_dir).unwrap();

        let initial = read_builder_sources(&data_dir).unwrap();
        assert!(initial.contains("\"sources\":["));
        let body = br#"{"sources":[{"id":"custom-one","repository":"owner/repo","path":"lists/domains.txt","format":"domains","default_branch":"main","enabled":true,"match_mode":"exact"},{"id":"custom-two","repository":"other/repo","path":"hosts","format":"hosts","default_branch":"master","enabled":false,"match_mode":"suffix","allow_large_shrink":true}]}"#;
        let saved = save_builder_sources(&data_dir, body).unwrap();
        assert!(saved.contains("custom-one"));
        assert!(saved.contains("custom-two"));
        let loaded = crate::smart_hosts_builder::load_source_specs(
            &data_dir,
            crate::smart_hosts_builder::MODE_MULTI_SOURCE,
        )
        .unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].enabled);
        assert!(!loaded[1].enabled);
        assert_eq!(loaded[1].match_mode, "suffix");
        assert!(!loaded[0].allow_large_shrink);
        assert!(loaded[1].allow_large_shrink);

        let invalid = br#"{"sources":[{"id":"disabled","repository":"owner/repo","path":"domains.txt","format":"domains","default_branch":"main","enabled":false,"match_mode":"exact"}]}"#;
        assert!(save_builder_sources(&data_dir, invalid).is_err());
        let after_rejection = crate::smart_hosts_builder::load_source_specs(
            &data_dir,
            crate::smart_hosts_builder::MODE_MULTI_SOURCE,
        )
        .unwrap();
        assert_eq!(after_rejection, loaded);
        std::fs::remove_dir_all(data_dir).unwrap();
    }
}
