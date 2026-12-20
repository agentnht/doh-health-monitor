//! Independent SRC updater and SmartDNS Prewarmer.
//!
//! The SRC updater refreshes and validates upstream catalogues, preserves
//! per-source last-known-good snapshots, and atomically publishes immutable
//! membership generations without consulting ActiveDoH or Smart Hosts state.
//! The SmartDNS Prewarmer is a separate consumer: it reads a published SRC
//! generation and publishes only the derived candidate list.

use crate::bootstrap_resolver::BootstrapResolver;
use crate::config::{self, Json};
use crate::doh_client;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MODE_MULTI_SOURCE: &str = "multi-source";
pub const MODE_RUSSIA_FANCY_LISTS: &str = "russiafancylists";
pub const DEFAULT_POLL_INTERVAL_MINUTES: u64 = 60;
pub const MIN_POLL_INTERVAL_MINUTES: u64 = 30;
pub const MAX_POLL_INTERVAL_MINUTES: u64 = 60;
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(9);
pub const MAX_SOURCE_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DOMAINS: usize = 20_000;
pub const MAX_RESOLVERS: usize = 8;
pub const MAX_CANDIDATES_PER_DOMAIN: usize = 16;
pub const MAX_LOOKUP_WORKERS: usize = 24;
pub const VERIFICATION_VERSION: &str = "dns-https-access-v2-domain-catalog";
pub const STATE_FILE: &str = "smart-hosts-builder-state.json";
pub const SOURCE_CATALOG_FILE: &str = "smart-hosts-sources.json";
pub const MAX_CONFIGURED_SOURCES: usize = 64;
pub const SOURCES_DIR: &str = "smart-hosts-builder-sources";
pub const PREWARM_STATE_FILE: &str = "smartdns-prewarmer-state.json";
pub const SRC_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const SRC_RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSpec {
    pub id: String,
    pub repository: String,
    pub path: String,
    pub format: String,
    pub default_branch: String,
    pub enabled: bool,
    pub match_mode: String,
    pub allow_large_shrink: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceState {
    pub source_id: String,
    pub repository: String,
    pub file_path: String,
    pub last_commit_sha: String,
    pub content_hash: String,
    pub etag: String,
    pub last_successful_fetch: String,
    pub last_checked_at: String,
    pub last_error: String,
    pub fetch_origin: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuilderState {
    pub source_commits: BTreeMap<String, String>,
    pub source_files: BTreeMap<String, SourceState>,
    pub last_build_fingerprint: String,
    pub last_build_at: String,
    pub last_build_mode: String,
    pub last_src_update_epoch_seconds: i64,
    pub last_src_update_mode: String,
    pub last_src_update_error: String,
    pub src_origin: String,
    pub src_generation_published_epoch_seconds: i64,
    pub src_generation_domain_count: usize,
    pub domain_sources: BTreeMap<String, Vec<String>>,
    pub cache_population_version: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSnapshot {
    pub spec: SourceSpec,
    pub state: SourceState,
    pub content: Vec<u8>,
    pub fetched: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuilderStatus {
    pub enabled: bool,
    pub mode: String,
    pub poll_interval_minutes: u64,
    pub last_build_at: String,
    pub last_prewarm_attempt_at: String,
    pub last_prewarm_error: String,
    pub last_prewarm_domain_count: usize,
    pub last_prewarm_candidate_domain_count: usize,
    pub last_prewarm_checked_pairs: usize,
    pub last_prewarm_resolver_count: usize,
    pub last_src_update_at: String,
    pub last_src_update_error: String,
    pub src_origin: String,
    pub src_generation_age_seconds: u64,
    pub src_domain_count: usize,
    pub source_count: usize,
    pub source_errors: usize,
    pub sources: Vec<SourceState>,
}

pub fn normalize_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | MODE_MULTI_SOURCE => MODE_MULTI_SOURCE.to_owned(),
        MODE_RUSSIA_FANCY_LISTS => MODE_RUSSIA_FANCY_LISTS.to_owned(),
        value => value.to_owned(),
    }
}

pub fn valid_mode(raw: &str) -> bool {
    matches!(
        normalize_mode(raw).as_str(),
        MODE_MULTI_SOURCE | MODE_RUSSIA_FANCY_LISTS
    )
}

pub fn normalize_poll_interval(minutes: u64) -> u64 {
    if (MIN_POLL_INTERVAL_MINUTES..=MAX_POLL_INTERVAL_MINUTES).contains(&minutes) {
        minutes
    } else {
        DEFAULT_POLL_INTERVAL_MINUTES
    }
}

pub fn default_sources(mode: &str) -> Vec<SourceSpec> {
    let make =
        |id: &str, repository: &str, path: &str, format: &str, default_branch: &str| SourceSpec {
            id: id.into(),
            repository: repository.into(),
            path: path.into(),
            format: format.into(),
            default_branch: default_branch.into(),
            enabled: true,
            match_mode: "exact".into(),
            allow_large_shrink: false,
        };
    if normalize_mode(mode) == MODE_RUSSIA_FANCY_LISTS {
        return vec![make(
            "russiafancylists-smart-hosts",
            "Noktomezo/RussiaFancyLists",
            "lists/hosts/smart.hosts",
            "hosts",
            "main",
        )];
    }
    let mut sources = vec![
        make(
            "dartraiden-hosts",
            "dartraiden/no-russia-hosts",
            "hosts.txt",
            "hosts",
            "master",
        ),
        make(
            "astracat-base-hosts",
            "ASTRACAT2022/host-DNS",
            "base_hosts.txt",
            "hosts",
            "main",
        ),
        make(
            "immalware-hosts",
            "ImMALWARE/dns.malw.link",
            "hosts",
            "hosts",
            "master",
        ),
        make(
            "immalware-domain-groups",
            "ImMALWARE/dns.malw.link",
            "hosts-generator/input_domains.json",
            "json",
            "master",
        ),
        make(
            "immalware-domains",
            "ImMALWARE/dns.malw.link",
            "lists/domains.txt",
            "domains",
            "master",
        ),
        make(
            "immalware-root-domains",
            "ImMALWARE/dns.malw.link",
            "lists/domains_with_subdomains.txt",
            "domains",
            "master",
        ),
        make(
            "geohidedns-hosts",
            "Internet-Helper/GeoHideDNS",
            "hosts/hosts",
            "hosts",
            "main",
        ),
        make(
            "geohidedns-domains",
            "Internet-Helper/GeoHideDNS",
            "lists/domains.txt",
            "domains",
            "main",
        ),
    ];
    if let Some(source) = sources
        .iter_mut()
        .find(|source| source.id == "immalware-root-domains")
    {
        source.match_mode = "suffix".into();
    }
    sources
}

/// Returns the persisted, user-editable source catalogue. Defaults are written
/// only on first run; changing the legacy mode afterwards never overwrites it.
fn source_catalog_fingerprint(data_dir: &Path, mode: &str) -> Result<String, String> {
    let specs = load_source_specs(data_dir, mode)?;
    let canonical = specs
        .iter()
        .map(|spec| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                spec.id,
                spec.repository,
                spec.path,
                spec.format,
                spec.default_branch,
                spec.enabled,
                spec.match_mode,
                spec.allow_large_shrink
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(sha256_hex(canonical.as_bytes()))
}

pub fn load_source_specs(data_dir: &Path, initial_mode: &str) -> Result<Vec<SourceSpec>, String> {
    let path = data_dir.join(SOURCE_CATALOG_FILE);
    let bytes = match read_regular_file(&path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.contains("No such file or directory") => {
            let defaults = default_sources(initial_mode);
            save_source_specs(data_dir, &defaults)?;
            return Ok(defaults);
        }
        Err(error) => return Err(format!("read source catalogue: {error}")),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "source catalogue is not UTF-8")?;
    let Json::Object(mut root) = config::parse_json_value(text)? else {
        return Err("source catalogue root must be an object".into());
    };
    let version = match root.remove("version") {
        Some(Json::Number(1)) => 1,
        _ => return Err("unsupported source catalogue version".into()),
    };
    let _ = version;
    let Some(Json::Array(items)) = root.remove("sources") else {
        return Err("source catalogue sources must be an array".into());
    };
    if !root.is_empty() {
        return Err("source catalogue has unknown fields".into());
    }
    if items.len() > MAX_CONFIGURED_SOURCES {
        return Err(format!(
            "source catalogue exceeds {MAX_CONFIGURED_SOURCES} entries"
        ));
    }
    let mut specs = Vec::with_capacity(items.len());
    for item in items {
        let Json::Object(mut row) = item else {
            return Err("source entry must be an object".into());
        };
        let take_string = |row: &mut BTreeMap<String, Json>, key: &str| -> Result<String, String> {
            match row.remove(key) {
                Some(Json::String(value)) => Ok(value),
                _ => Err(format!("source {key} must be a string")),
            }
        };
        let id = take_string(&mut row, "id")?;
        let repository = take_string(&mut row, "repository")?;
        let path_value = take_string(&mut row, "path")?;
        let format = take_string(&mut row, "format")?;
        let default_branch = take_string(&mut row, "default_branch")?;
        let enabled = match row.remove("enabled") {
            Some(Json::Bool(value)) => value,
            _ => return Err("source enabled must be boolean".into()),
        };
        let match_mode = take_string(&mut row, "match_mode")?;
        let allow_large_shrink = match row.remove("allow_large_shrink") {
            None => false,
            Some(Json::Bool(value)) => value,
            _ => return Err(format!("source {id} allow_large_shrink must be boolean")),
        };
        if !row.is_empty() {
            return Err(format!("source {id} has unknown fields"));
        }
        specs.push(SourceSpec {
            id,
            repository,
            path: path_value,
            format,
            default_branch,
            enabled,
            match_mode,
            allow_large_shrink,
        });
    }
    validate_source_specs(&specs)?;
    // Migrate an untouched v1 built-in catalogue to the reviewed feed semantics.
    // Any user-edited catalogue is preserved byte-for-byte at the semantic level.
    let mut legacy_defaults = default_sources(initial_mode);
    if let Some(root_feed) = legacy_defaults
        .iter_mut()
        .find(|source| source.id == "immalware-root-domains")
    {
        root_feed.match_mode = "exact".into();
    }
    if specs == legacy_defaults {
        let mut migrated = specs;
        if let Some(root_feed) = migrated
            .iter_mut()
            .find(|source| source.id == "immalware-root-domains")
        {
            root_feed.match_mode = "suffix".into();
        }
        save_source_specs(data_dir, &migrated)?;
        return Ok(migrated);
    }
    Ok(specs)
}

pub fn save_source_specs(data_dir: &Path, specs: &[SourceSpec]) -> Result<(), String> {
    validate_source_specs(specs)?;
    let rows = specs.iter().map(|spec| format!(
        "{{\"id\":{},\"repository\":{},\"path\":{},\"format\":{},\"default_branch\":{},\"enabled\":{},\"match_mode\":{},\"allow_large_shrink\":{}}}",
        config::json_quote(&spec.id), config::json_quote(&spec.repository),
        config::json_quote(&spec.path), config::json_quote(&spec.format),
        config::json_quote(&spec.default_branch), spec.enabled,
        config::json_quote(&spec.match_mode), spec.allow_large_shrink
    )).collect::<Vec<_>>().join(",\n");
    let json = format!("{{\n\"version\":1,\n\"sources\":[\n{}\n]\n}}\n", rows);
    atomic_write(
        &data_dir.join(SOURCE_CATALOG_FILE),
        json.as_bytes(),
        MAX_STATE_BYTES,
    )
}

fn validate_source_specs(specs: &[SourceSpec]) -> Result<(), String> {
    if specs.len() > MAX_CONFIGURED_SOURCES {
        return Err(format!(
            "source catalogue exceeds {MAX_CONFIGURED_SOURCES} entries"
        ));
    }
    if specs.is_empty() || !specs.iter().any(|source| source.enabled) {
        return Err("source catalogue must contain at least one enabled source".into());
    }
    let mut ids = BTreeSet::new();
    for spec in specs {
        if spec.id.is_empty()
            || spec.id.len() > 64
            || !spec
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid source ID {:?}", spec.id));
        }
        if !ids.insert(spec.id.clone()) {
            return Err(format!("duplicate source ID {:?}", spec.id));
        }
        if spec.repository.split('/').count() != 2
            || spec.repository.bytes().any(|b| {
                !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/')
            })
        {
            return Err(format!("invalid GitHub repository for source {}", spec.id));
        }
        if spec.path.is_empty()
            || spec.path.starts_with('/')
            || spec
                .path
                .split('/')
                .any(|part| part == ".." || part.is_empty())
        {
            return Err(format!("invalid repository path for source {}", spec.id));
        }
        if spec.default_branch.is_empty()
            || spec.default_branch.len() > 128
            || spec.default_branch.contains("..")
        {
            return Err(format!("invalid default branch for source {}", spec.id));
        }
        if !matches!(spec.format.as_str(), "hosts" | "domains" | "json") {
            return Err(format!("unsupported format for source {}", spec.id));
        }
        if !matches!(spec.match_mode.as_str(), "exact" | "suffix") {
            return Err(format!(
                "source {} match_mode must be exact or suffix",
                spec.id
            ));
        }
    }
    Ok(())
}

pub fn parse_imported_domains(data: &[u8], format: &str) -> Result<Vec<String>, String> {
    if data.is_empty() || data.len() > MAX_SOURCE_FILE_BYTES {
        return Err("invalid source size".into());
    }
    let text = std::str::from_utf8(data).map_err(|_| "source is not UTF-8")?;
    let mut domains = BTreeSet::new();
    let mut add = |raw: &str| {
        let mut value = raw.trim().trim_end_matches('.');
        value = value.strip_prefix("+.").unwrap_or(value);
        value = value.strip_prefix("*.").unwrap_or(value);
        value = value.strip_prefix('.').unwrap_or(value);
        let value = normalize_domain(value);
        if valid_domain(&value) {
            domains.insert(value);
        }
    };

    match format {
        "json" => {
            let root = config::parse_json_value(text)?;
            let Json::Array(groups) = root else {
                return Err("domain-group JSON root must be an array".into());
            };
            for group in groups {
                let Json::Object(mut object) = group else {
                    continue;
                };
                match object.remove("domains") {
                    Some(Json::Array(values)) => {
                        for value in values {
                            if let Json::String(value) = value {
                                add(&value);
                            }
                        }
                    }
                    Some(Json::String(value)) => add(&value),
                    _ => {}
                }
            }
        }
        "domains" | "hosts" => {
            for (index, raw_line) in text.lines().enumerate() {
                if raw_line.len() > (64 << 10) {
                    return Err(format!("source line {} exceeds 64 KiB", index + 1));
                }
                let mut line = raw_line.trim();
                if index == 0 {
                    line = line.trim_start_matches('\u{feff}');
                }
                if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                    continue;
                }
                if let Some((before, _)) = line.split_once('#') {
                    line = before.trim();
                }
                let fields = line.split_whitespace().collect::<Vec<_>>();
                if fields.is_empty() {
                    continue;
                }
                if format == "domains" {
                    for field in fields {
                        add(field);
                    }
                    continue;
                }
                let first = fields[0].trim_matches(['[', ']']);
                if first.parse::<IpAddr>().is_ok() {
                    for field in fields.iter().skip(1) {
                        add(field);
                    }
                } else {
                    for field in fields {
                        add(field);
                    }
                }
            }
        }
        _ => return Err(format!("unsupported source format {format:?}")),
    }

    if domains.is_empty() {
        return Err("source contains no valid domains".into());
    }
    if domains.len() > MAX_DOMAINS {
        return Err(format!("source exceeds {MAX_DOMAINS} domains"));
    }
    Ok(domains.into_iter().collect())
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.parse::<IpAddr>().is_ok()
        || domain == "localhost"
        || domain.ends_with(".localhost")
        || domain == "broadcasthost"
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub fn restore_unavailable_domains(
    current: &mut BTreeMap<String, BTreeSet<String>>,
    previous: &BTreeMap<String, Vec<String>>,
    specs: &[SourceSpec],
    parsed: &BTreeSet<String>,
) -> BTreeMap<String, usize> {
    let mut restored = BTreeMap::new();
    for spec in specs {
        if parsed.contains(&spec.id) {
            continue;
        }
        for (domain, source_ids) in previous {
            if source_ids.iter().any(|id| id == &spec.id) {
                current
                    .entry(domain.clone())
                    .or_default()
                    .insert(spec.id.clone());
                *restored.entry(spec.id.clone()).or_insert(0) += 1;
            }
        }
    }
    restored
}

pub fn catalog_candidates(
    domains: &[String],
    candidates: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    domains
        .iter()
        .map(|domain| {
            // discover_candidates has already ranked candidates by successful
            // DNS+HTTPS latency. Preserve that order while filtering and
            // deduplicating; a lexical sort here would silently discard ranking.
            let mut seen = BTreeSet::new();
            let mut ips = candidates.get(domain).cloned().unwrap_or_default();
            ips.retain(|raw| {
                raw.parse::<Ipv4Addr>()
                    .is_ok_and(|ip| crate::smart_hosts::is_public_ipv4(&ip))
                    && seen.insert(raw.clone())
            });
            ips.truncate(MAX_CANDIDATES_PER_DOMAIN);
            (domain.clone(), ips)
        })
        .collect()
}

fn publish_catalog(
    data_dir: &Path,
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    source_hash: &str,
    domains: &[String],
    verified: &BTreeMap<String, Vec<String>>,
) -> Result<(bool, BTreeMap<String, Vec<String>>), String> {
    let catalog = catalog_candidates(domains, verified);
    let raw_list = serialize_smartdns_list(&catalog);
    if raw_list.len() > MAX_SOURCE_FILE_BYTES {
        return Err(format!(
            "generated SmartDNS list size invalid: {}",
            raw_list.len()
        ));
    }
    let list_changed = manager.publish_smartdns_list(data_dir, source_hash, &raw_list)?;
    Ok((list_changed, catalog))
}

struct PrewarmPublication {
    list_changed: bool,
    catalog: BTreeMap<String, Vec<String>>,
    checked_pairs: usize,
}

#[allow(clippy::too_many_arguments)]
fn prewarm_and_publish_with<F, V>(
    data_dir: &Path,
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    domains: &[String],
    source_hash: &str,
    resolvers: &[crate::active_doh_selector::Candidate],
    started: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
    verify_before_publish: V,
    lookup: F,
) -> Result<PrewarmPublication, String>
where
    F: Fn(
            &str,
            &crate::active_doh_selector::Candidate,
            std::time::Instant,
            &std::sync::atomic::AtomicBool,
        ) -> Option<(String, Duration)>
        + Sync,
    V: Fn() -> Result<(), String>,
{
    let (verified, checked_pairs) =
        discover_candidates_with(domains, resolvers, started, stop, lookup)?;
    if stop.load(std::sync::atomic::Ordering::Acquire)
        || started.elapsed() >= Duration::from_secs(2 * 60 * 60)
    {
        return Err("Builder prewarm cancelled or timed out".into());
    }
    verify_before_publish()?;
    let (list_changed, catalog) =
        publish_catalog(data_dir, manager, source_hash, domains, &verified)?;
    Ok(PrewarmPublication {
        list_changed,
        catalog,
        checked_pairs,
    })
}

pub fn serialize_src(domains: &[String]) -> Vec<u8> {
    domains
        .iter()
        .map(|domain| normalize_domain(domain))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|domain| format!("{domain}\n"))
        .collect::<String>()
        .into_bytes()
}

pub fn serialize_smartdns_list(catalog: &BTreeMap<String, Vec<String>>) -> Vec<u8> {
    let mut output = String::new();
    for (domain, addresses) in catalog {
        if addresses.is_empty() {
            output.push_str(&format!("0.0.0.0 {domain}\n"));
        } else {
            for ip in addresses {
                output.push_str(&format!("{ip} {domain}\n"));
            }
        }
    }
    output.into_bytes()
}

pub fn prewarm_fingerprint(
    src_generation: &str,
    resolver_ips: &BTreeMap<String, String>,
) -> String {
    let mut canonical =
        format!("verification-version={VERIFICATION_VERSION}\nsrc-generation={src_generation}\n");
    for (id, ip) in resolver_ips {
        canonical.push_str(&format!("resolver:{id}={ip}\n"));
    }
    sha256_hex(canonical.as_bytes())
}

pub fn resolver_ipv4(candidate: &crate::active_doh_selector::Candidate) -> Option<String> {
    let ip = candidate
        .selected_endpoint_ip
        .as_ref()?
        .parse::<Ipv4Addr>()
        .ok()?;
    if !crate::smart_hosts::is_public_ipv4(&ip) {
        return None;
    }
    candidate
        .endpoint_probes
        .iter()
        .any(|probe| {
            probe.success
                && probe
                    .ip
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|tested| tested == ip)
        })
        .then(|| ip.to_string())
}

pub fn source_snapshot_path(data_dir: &Path, source_id: &str) -> Result<PathBuf, String> {
    if source_id.is_empty()
        || !source_id
            .bytes()
            .all(|value| value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-')
    {
        return Err("invalid Builder source ID".into());
    }
    Ok(data_dir.join(SOURCES_DIR).join(format!("{source_id}.txt")))
}

pub fn ensure_seed_src(
    data_dir: &Path,
    mode: &str,
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
) -> Result<bool, String> {
    if !manager.source_hash().is_empty() || data_dir.join(SOURCE_CATALOG_FILE).exists() {
        return Ok(false);
    }
    let specs = default_sources(mode)
        .into_iter()
        .filter(|source| source.enabled)
        .collect::<Vec<_>>();
    let mut state = load_state(data_dir);
    let mut domain_sources = BTreeMap::<String, BTreeSet<String>>::new();
    fs::create_dir_all(data_dir.join(SOURCES_DIR))
        .map_err(|error| format!("create SRC seed directory: {error}"))?;
    let mut seeded = 0usize;
    for spec in &specs {
        let seed: &[u8] = match spec.id.as_str() {
            "dartraiden-hosts" => include_bytes!("seed-src-dartraiden-hosts.txt"),
            "astracat-base-hosts" => include_bytes!("seed-src-astracat-base-hosts.txt"),
            "immalware-hosts" => include_bytes!("seed-src-immalware-hosts.txt"),
            "immalware-domain-groups" => include_bytes!("seed-src-immalware-domain-groups.json"),
            "immalware-domains" => include_bytes!("seed-src-immalware-domains.txt"),
            "immalware-root-domains" => include_bytes!("seed-src-immalware-root-domains.txt"),
            "geohidedns-hosts" => include_bytes!("seed-src-geohidedns-hosts.txt"),
            "geohidedns-domains" => include_bytes!("seed-src-geohidedns-domains.txt"),
            "russiafancylists-smart-hosts" => include_bytes!("seed-src-russiafancylists-hosts.txt"),
            _ => {
                return Err(format!(
                    "no reviewed embedded SRC seed for enabled source {}",
                    spec.id
                ));
            }
        };
        if seed.is_empty() || seed.len() > MAX_SOURCE_FILE_BYTES {
            return Err(format!(
                "embedded SRC seed has invalid size for {}",
                spec.id
            ));
        }
        let domains = parse_imported_domains(seed, &spec.format)
            .map_err(|error| format!("embedded SRC seed {} is invalid: {error}", spec.id))?;
        if domains.is_empty() {
            return Err(format!("embedded SRC seed {} contains no domains", spec.id));
        }
        atomic_write(
            &source_snapshot_path(data_dir, &spec.id)?,
            seed,
            MAX_SOURCE_FILE_BYTES,
        )
        .map_err(|error| format!("persist embedded SRC seed {}: {error}", spec.id))?;
        state.source_commits.remove(&spec.id);
        state.source_files.insert(
            spec.id.clone(),
            SourceState {
                source_id: spec.id.clone(),
                repository: spec.repository.clone(),
                file_path: spec.path.clone(),
                content_hash: content_hash(seed),
                fetch_origin: "seed".into(),
                ..SourceState::default()
            },
        );
        for domain in domains {
            domain_sources
                .entry(domain)
                .or_default()
                .insert(spec.id.clone());
        }
        seeded += 1;
    }
    if seeded != specs.len() || domain_sources.is_empty() || domain_sources.len() > MAX_DOMAINS {
        return Err(format!(
            "embedded SRC seed manifest incomplete or invalid: sources={seeded}/{} domains={}",
            specs.len(),
            domain_sources.len()
        ));
    }
    let provenance = domain_sources
        .iter()
        .map(|(domain, ids)| (domain.clone(), ids.iter().cloned().collect::<Vec<_>>()))
        .collect::<BTreeMap<_, _>>();
    let raw_src = serialize_src(&domain_sources.keys().cloned().collect::<Vec<_>>());
    if raw_src.is_empty() || raw_src.len() > MAX_SOURCE_FILE_BYTES {
        return Err("embedded SRC seed aggregate has invalid size".into());
    }
    state.domain_sources = provenance.clone();
    state.last_src_update_epoch_seconds = 0;
    state.last_src_update_mode = normalize_mode(mode);
    state.last_src_update_error.clear();
    state.src_origin = "seed".into();
    state.src_generation_published_epoch_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64;
    state.src_generation_domain_count = domain_sources.len();
    save_state(data_dir, &state)
        .map_err(|error| format!("persist embedded SRC seed state: {error}"))?;
    let suffix_source_ids = specs
        .iter()
        .filter(|spec| spec.match_mode == "suffix")
        .map(|spec| spec.id.as_str())
        .collect::<BTreeSet<_>>();
    let suffixes = domain_sources
        .iter()
        .filter(|(_, ids)| ids.iter().any(|id| suffix_source_ids.contains(id.as_str())))
        .map(|(domain, _)| domain.clone())
        .collect::<BTreeSet<_>>();
    manager.publish_src_snapshot_with_suffixes(data_dir, &raw_src, &provenance, &suffixes)?;
    crate::logging::emit(
        "WARN",
        format_args!(
            "SRC_UPDATER published embedded first-boot seed mode={} sources={} domains={} network_refresh_pending=true origin=seed",
            normalize_mode(mode),
            seeded,
            domain_sources.len()
        ),
    );
    Ok(true)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrewarmState {
    pub last_build_fingerprint: String,
    pub last_build_at: String,
    pub last_attempt_at: String,
    pub last_error: String,
    pub last_domain_count: usize,
    pub last_candidate_domain_count: usize,
    pub last_checked_pairs: usize,
    pub last_resolver_count: usize,
}

pub fn load_prewarm_state(data_dir: &Path) -> PrewarmState {
    let path = data_dir.join(PREWARM_STATE_FILE);
    let bytes = match read_regular_file(&path, 16 * 1024) {
        Ok(bytes) => bytes,
        Err(error) if error.contains("No such file or directory") => {
            let legacy = load_state(data_dir);
            return PrewarmState {
                last_build_fingerprint: legacy.last_build_fingerprint,
                last_build_at: legacy.last_build_at,
                ..PrewarmState::default()
            };
        }
        Err(_) => return PrewarmState::default(),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return PrewarmState::default();
    };
    let Ok(Json::Object(mut root)) = config::parse_json_value(text) else {
        return PrewarmState::default();
    };
    let take = |root: &mut BTreeMap<String, Json>, key: &str| match root.remove(key) {
        Some(Json::String(value)) => value,
        _ => String::new(),
    };
    let take_count = |root: &mut BTreeMap<String, Json>, key: &str| match root.remove(key) {
        Some(Json::Number(value)) if value >= 0 => usize::try_from(value).unwrap_or(usize::MAX),
        _ => 0,
    };
    PrewarmState {
        last_build_fingerprint: take(&mut root, "last_build_fingerprint"),
        last_build_at: take(&mut root, "last_build_at"),
        last_attempt_at: take(&mut root, "last_attempt_at"),
        last_error: take(&mut root, "last_error"),
        last_domain_count: take_count(&mut root, "last_domain_count"),
        last_candidate_domain_count: take_count(&mut root, "last_candidate_domain_count"),
        last_checked_pairs: take_count(&mut root, "last_checked_pairs"),
        last_resolver_count: take_count(&mut root, "last_resolver_count"),
    }
}

pub fn save_prewarm_state(data_dir: &Path, state: &PrewarmState) -> Result<(), String> {
    let json = format!(
        concat!(
            "{{\n\"last_build_fingerprint\":{},\n\"last_build_at\":{},",
            "\n\"last_attempt_at\":{},\n\"last_error\":{},",
            "\n\"last_domain_count\":{},\n\"last_candidate_domain_count\":{},",
            "\n\"last_checked_pairs\":{},\n\"last_resolver_count\":{}\n}}\n"
        ),
        config::json_quote(&state.last_build_fingerprint),
        config::json_quote(&state.last_build_at),
        config::json_quote(&state.last_attempt_at),
        config::json_quote(&state.last_error),
        state.last_domain_count,
        state.last_candidate_domain_count,
        state.last_checked_pairs,
        state.last_resolver_count,
    );
    atomic_write(
        &data_dir.join(PREWARM_STATE_FILE),
        json.as_bytes(),
        16 * 1024,
    )
}

pub fn needs_build(
    state: &PrewarmState,
    periodic_due: bool,
    incomplete: bool,
    current_fingerprint: &str,
) -> bool {
    periodic_due
        || incomplete
        || state.last_build_at.is_empty()
        || current_fingerprint != state.last_build_fingerprint
}

pub fn status(
    data_dir: &Path,
    enabled: bool,
    mode: &str,
    poll_interval_minutes: u64,
) -> BuilderStatus {
    let state = load_state(data_dir);
    let mode = normalize_mode(mode);
    let (specs, catalogue_error) = match load_source_specs(data_dir, &mode) {
        Ok(specs) => (specs, String::new()),
        Err(error) => (Vec::new(), error),
    };
    let source_count = specs.iter().filter(|spec| spec.enabled).count();
    let source_errors = specs
        .iter()
        .filter(|spec| spec.enabled)
        .filter(|spec| {
            state
                .source_files
                .get(&spec.id)
                .is_some_and(|source| !source.last_error.is_empty())
        })
        .count();
    let sources = specs
        .into_iter()
        .map(|spec| {
            let mut source = state
                .source_files
                .get(&spec.id)
                .cloned()
                .unwrap_or_default();
            if source.source_id.is_empty() {
                source.source_id = spec.id.clone();
            }
            if source.repository.is_empty() {
                source.repository = spec.repository;
            }
            if source.file_path.is_empty() {
                source.file_path = spec.path;
            }
            if source.last_commit_sha.is_empty() {
                source.last_commit_sha = state
                    .source_commits
                    .get(&spec.id)
                    .cloned()
                    .unwrap_or_default();
            }
            source
        })
        .collect();
    let last_src_update_at = if state.last_src_update_epoch_seconds > 0 {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(
                state.last_src_update_epoch_seconds as u64,
            ))
            .map(rfc3339_utc)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let prewarm = load_prewarm_state(data_dir);
    BuilderStatus {
        enabled,
        mode,
        poll_interval_minutes: normalize_poll_interval(poll_interval_minutes),
        last_build_at: prewarm.last_build_at,
        last_prewarm_attempt_at: prewarm.last_attempt_at,
        last_prewarm_error: prewarm.last_error,
        last_prewarm_domain_count: prewarm.last_domain_count,
        last_prewarm_candidate_domain_count: prewarm.last_candidate_domain_count,
        last_prewarm_checked_pairs: prewarm.last_checked_pairs,
        last_prewarm_resolver_count: prewarm.last_resolver_count,
        last_src_update_at,
        last_src_update_error: if catalogue_error.is_empty() {
            state.last_src_update_error
        } else {
            catalogue_error
        },
        src_origin: if state.src_origin.is_empty() {
            if state.last_src_update_epoch_seconds > 0 {
                "network".into()
            } else {
                "unknown".into()
            }
        } else {
            state.src_origin
        },
        src_generation_age_seconds: if state.src_generation_published_epoch_seconds > 0 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .saturating_sub(state.src_generation_published_epoch_seconds as u64)
        } else {
            0
        },
        src_domain_count: if state.src_generation_domain_count > 0 {
            state.src_generation_domain_count
        } else {
            state.domain_sources.len()
        },
        source_count,
        source_errors,
        sources,
    }
}

pub fn load_state(data_dir: &Path) -> BuilderState {
    load_state_detailed(data_dir).0
}

fn load_state_detailed(data_dir: &Path) -> (BuilderState, &'static str) {
    let path = data_dir.join(STATE_FILE);
    let bytes = match read_regular_file(&path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.contains("No such file or directory") => {
            return (BuilderState::default(), "missing");
        }
        Err(_) => return (BuilderState::default(), "unreadable"),
    };
    match parse_state(&bytes) {
        Ok(state) => {
            let text = std::str::from_utf8(&bytes).unwrap_or_default();
            let legacy = !text.contains("\"last_build_mode\"")
                || !text.contains("\"cache_population_version\"");
            (
                state,
                if legacy {
                    "legacy_compatible"
                } else {
                    "current"
                },
            )
        }
        Err(_) => (BuilderState::default(), "invalid"),
    }
}

fn parse_state(bytes: &[u8]) -> Result<BuilderState, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Builder state is not UTF-8")?;
    let Json::Object(mut root) = config::parse_json_value(text)? else {
        return Err("Builder state root must be an object".into());
    };
    let source_commits = take_string_map(root.remove("source_commits"))?;
    let source_files = match root.remove("source_files") {
        None | Some(Json::Null) => BTreeMap::new(),
        Some(Json::Object(values)) => values
            .into_iter()
            .map(|(id, value)| Ok((id, parse_source_state(value)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?,
        _ => return Err("source_files must be an object".into()),
    };
    let last_build_fingerprint = take_optional_string(root.remove("last_build_fingerprint"))?;
    let last_build_at = take_optional_string(root.remove("last_build_at"))?;
    let last_build_mode = take_optional_string(root.remove("last_build_mode"))?;
    let last_src_update_epoch_seconds = match root.remove("last_src_update_epoch_seconds") {
        None | Some(Json::Null) => 0,
        Some(Json::Number(value)) if value >= 0 => value,
        _ => return Err("last_src_update_epoch_seconds must be non-negative".into()),
    };
    let last_src_update_mode = take_optional_string(root.remove("last_src_update_mode"))?;
    let last_src_update_error = take_optional_string(root.remove("last_src_update_error"))?;
    let src_origin = take_optional_string(root.remove("src_origin"))?;
    let src_generation_published_epoch_seconds =
        match root.remove("src_generation_published_epoch_seconds") {
            None | Some(Json::Null) => 0,
            Some(Json::Number(value)) if value >= 0 => value,
            _ => return Err("src_generation_published_epoch_seconds must be non-negative".into()),
        };
    let src_generation_domain_count = match root.remove("src_generation_domain_count") {
        None | Some(Json::Null) => 0,
        Some(Json::Number(value)) if value >= 0 => usize::try_from(value).unwrap_or(usize::MAX),
        _ => return Err("src_generation_domain_count must be non-negative".into()),
    };
    let domain_sources = match root.remove("domain_sources") {
        None | Some(Json::Null) => BTreeMap::new(),
        Some(Json::Object(values)) => values
            .into_iter()
            .map(|(domain, ids)| {
                let Json::Array(ids) = ids else {
                    return Err("domain_sources entries must be arrays".into());
                };
                let ids = ids
                    .into_iter()
                    .map(|value| match value {
                        Json::String(value) => Ok::<String, String>(value),
                        _ => Err("domain_sources values must be strings".into()),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((domain, ids))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?,
        _ => return Err("domain_sources must be an object".into()),
    };
    let cache_population_version = match root.remove("cache_population_version") {
        None | Some(Json::Null) => 0,
        Some(Json::Number(value)) if value >= 0 => value,
        _ => return Err("cache_population_version must be non-negative".into()),
    };
    // Unknown fields are rejected to avoid silently corrupting a future state schema.
    if !root.is_empty() {
        return Err("Builder state has unknown fields".into());
    }
    Ok(BuilderState {
        source_commits,
        source_files,
        last_build_fingerprint,
        last_build_at,
        last_build_mode,
        last_src_update_epoch_seconds,
        last_src_update_mode,
        last_src_update_error,
        src_origin,
        src_generation_published_epoch_seconds,
        src_generation_domain_count,
        domain_sources,
        cache_population_version,
    })
}

fn take_string_map(value: Option<Json>) -> Result<BTreeMap<String, String>, String> {
    match value {
        None | Some(Json::Null) => Ok(BTreeMap::new()),
        Some(Json::Object(values)) => values
            .into_iter()
            .map(|(key, value)| match value {
                Json::String(value) => Ok((key, value)),
                _ => Err("source_commits values must be strings".into()),
            })
            .collect(),
        _ => Err("source_commits must be an object".into()),
    }
}

fn take_optional_string(value: Option<Json>) -> Result<String, String> {
    match value {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(value)) => Ok(value),
        _ => Err("Builder state field must be a string".into()),
    }
}

fn parse_source_state(value: Json) -> Result<SourceState, String> {
    let Json::Object(mut item) = value else {
        return Err("source state must be an object".into());
    };
    let state = SourceState {
        source_id: take_optional_string(item.remove("source_id"))?,
        repository: take_optional_string(item.remove("repository"))?,
        file_path: take_optional_string(item.remove("file_path"))?,
        last_commit_sha: take_optional_string(item.remove("last_commit_sha"))?,
        content_hash: take_optional_string(item.remove("content_hash"))?,
        etag: take_optional_string(item.remove("etag"))?,
        last_successful_fetch: take_optional_string(item.remove("last_successful_fetch"))?,
        last_checked_at: take_optional_string(item.remove("last_checked_at"))?,
        last_error: take_optional_string(item.remove("last_error"))?,
        fetch_origin: take_optional_string(item.remove("fetch_origin"))?,
    };
    if !item.is_empty() {
        return Err("source state has unknown fields".into());
    }
    Ok(state)
}

pub fn save_state(data_dir: &Path, state: &BuilderState) -> Result<(), String> {
    let source_commits = state
        .source_commits
        .iter()
        .map(|(key, value)| format!("{}:{}", config::json_quote(key), config::json_quote(value)))
        .collect::<Vec<_>>()
        .join(",");
    let mut source_files = Vec::new();
    for (id, source) in &state.source_files {
        let fields = [
            ("source_id", &source.source_id),
            ("repository", &source.repository),
            ("file_path", &source.file_path),
            ("last_commit_sha", &source.last_commit_sha),
            ("content_hash", &source.content_hash),
            ("etag", &source.etag),
            ("last_successful_fetch", &source.last_successful_fetch),
            ("last_checked_at", &source.last_checked_at),
            ("last_error", &source.last_error),
            ("fetch_origin", &source.fetch_origin),
        ];
        let body = fields
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| {
                format!("{}:{}", config::json_quote(key), config::json_quote(value))
            })
            .collect::<Vec<_>>()
            .join(",");
        source_files.push(format!("{}:{{{body}}}", config::json_quote(id)));
    }
    let domain_sources = state
        .domain_sources
        .iter()
        .map(|(domain, ids)| {
            format!(
                "{}:[{}]",
                config::json_quote(domain),
                ids.iter()
                    .map(|id| config::json_quote(id))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let json = format!(
        "{{\n\"source_commits\":{{{source_commits}}},\n\"source_files\":{{{}}},\n\"last_build_fingerprint\":{},\n\"last_build_at\":{},\n\"last_build_mode\":{},\n\"last_src_update_epoch_seconds\":{},\n\"last_src_update_mode\":{},\n\"last_src_update_error\":{},\n\"src_origin\":{},\n\"src_generation_published_epoch_seconds\":{},\n\"src_generation_domain_count\":{},\n\"domain_sources\":{{{domain_sources}}},\n\"cache_population_version\":{}\n}}\n",
        source_files.join(","),
        config::json_quote(&state.last_build_fingerprint),
        config::json_quote(&state.last_build_at),
        config::json_quote(&state.last_build_mode),
        state.last_src_update_epoch_seconds.max(0),
        config::json_quote(&state.last_src_update_mode),
        config::json_quote(&state.last_src_update_error),
        config::json_quote(&state.src_origin),
        state.src_generation_published_epoch_seconds.max(0),
        state.src_generation_domain_count,
        state.cache_population_version.max(0),
    );
    if json.len() > MAX_STATE_BYTES {
        return Err("Builder state exceeds 2 MiB".into());
    }
    atomic_write(&data_dir.join(STATE_FILE), json.as_bytes(), MAX_STATE_BYTES)
}

fn read_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    ensure_safe_parent(path.parent().ok_or("Builder file has no parent")?)?;
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > max_bytes as u64
    {
        return Err("Builder file must be a regular non-symlink within its size limit".into());
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > max_bytes {
        return Err("Builder file exceeds size limit".into());
    }
    Ok(bytes)
}

fn ensure_safe_parent(parent: &Path) -> Result<(), String> {
    match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err("Builder parent must be a real directory, not a symlink".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(parent).map_err(|create_error| create_error.to_string())?;
            let metadata =
                fs::symlink_metadata(parent).map_err(|meta_error| meta_error.to_string())?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("Builder parent changed while being created".into());
            }
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], max_bytes: usize) -> Result<(), String> {
    if bytes.len() > max_bytes {
        return Err("Builder atomic write exceeds size limit".into());
    }
    let parent = path.parent().ok_or("Builder path has no parent")?;
    ensure_safe_parent(parent)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err("refusing to replace a non-regular Builder file".into());
        }
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.to_string()),
    };
    let _ = metadata;
    let sequence = TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("invalid Builder filename")?;
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(&temporary)
        .map_err(|error| error.to_string())?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temporary);
        return Err(error.to_string());
    }
    drop(file);
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error.to_string());
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn content_hash(data: &[u8]) -> String {
    sha256_hex(data)
}

fn sha256_hex(data: &[u8]) -> String {
    // Reuse the dependency-free SHA-256 implementation owned by Runtime.
    crate::smart_hosts::sha256_hex(data)
}

fn snapshot_matches(data: &[u8], expected_hash: &str, format: &str) -> bool {
    !data.is_empty()
        && !expected_hash.is_empty()
        && content_hash(data) == expected_hash
        && parse_imported_domains(data, format).is_ok()
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn public_bootstrap_ips(resolved: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut ips = resolved
        .into_iter()
        .filter(|ip| match ip {
            IpAddr::V4(ip) => crate::smart_hosts::is_public_ipv4(ip),
            IpAddr::V6(ip) => {
                let octets = ip.octets();
                // Only global-unicast space is eligible for pinned public HTTPS.
                // Exclude IANA special-purpose, documentation, and transition ranges.
                (octets[0] & 0xe0) == 0x20
                    && !(octets[0] == 0x20 && octets[1] == 0x01 && octets[2] <= 0x01)
                    && !(octets[0] == 0x20
                        && octets[1] == 0x01
                        && octets[2] == 0x0d
                        && octets[3] == 0xb8)
                    && !(octets[0] == 0x20 && octets[1] == 0x02)
                    && octets[0] != 0x3f
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ips.sort();
    ips
}

fn github_get_with_headers(
    hostname: &str,
    path_and_query: &str,
    headers: &[(&str, &str)],
    bootstrap_resolvers: &[std::net::SocketAddr],
    timeout: Duration,
    max_response_bytes: usize,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(u16, Vec<u8>, Option<String>), String> {
    if shutdown.load(std::sync::atomic::Ordering::Acquire) {
        return Err("Builder source fetch cancelled".into());
    }
    let resolver = BootstrapResolver::new(bootstrap_resolvers.to_vec(), timeout)
        .map_err(|error| format!("bootstrap resolver: {error:?}"))?;
    let resolution = resolver
        .resolve_detailed_until(hostname, shutdown)
        .map_err(|error| {
            if error == crate::bootstrap_resolver::BootstrapError::Cancelled {
                "Builder source fetch cancelled".to_string()
            } else {
                format!("resolve {hostname}: {error:?}")
            }
        })?;
    let ips = public_bootstrap_ips(resolution.addresses);
    if ips.is_empty() {
        return Err(format!("no public bootstrap IP for {hostname}"));
    }
    let url = format!("https://{hostname}{path_and_query}");
    let mut last_error = String::new();
    for ip in ips {
        if shutdown.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Builder source fetch cancelled".into());
        }
        match doh_client::send_pinned_https_get_with_headers_cancellable(
            &url,
            hostname,
            ip,
            timeout,
            headers,
            max_response_bytes,
            shutdown,
        ) {
            Ok((status, body, etag)) => return Ok((status, body, etag)),
            Err(doh_client::DohError::Cancelled) => {
                return Err("Builder source fetch cancelled".into());
            }
            Err(error) => last_error = format!("{error:?}"),
        }
    }
    Err(format!(
        "pinned HTTPS request to {hostname} failed: {last_error}"
    ))
}

fn read_optional_github_token(data_dir: &Path) -> Option<String> {
    let path = data_dir.join("github-token.txt");
    let bytes = read_regular_file(&path, 4096).ok()?;
    let token = std::str::from_utf8(&bytes).ok()?.trim();
    if token.len() < 20
        || token.len() > 4096
        || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return None;
    }
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.permissions().mode() & 0o077 != 0 {
        crate::logging::emit(
            "WARN",
            format_args!("SRC_UPDATER github-token.txt permissions are too broad; token ignored"),
        );
        return None;
    }
    Some(token.to_owned())
}

pub fn refresh_source(
    data_dir: &Path,
    spec: &SourceSpec,
    previous: &SourceState,
    bootstrap_resolvers: &[std::net::SocketAddr],
    timeout: Duration,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<SourceSnapshot, String> {
    refresh_source_with(
        data_dir,
        spec,
        previous,
        timeout,
        shutdown,
        |host, path, headers, limit| {
            github_get_with_headers(
                host,
                path,
                headers,
                bootstrap_resolvers,
                timeout.min(HTTP_TIMEOUT),
                limit,
                shutdown,
            )
        },
    )
}

fn refresh_source_with<F>(
    data_dir: &Path,
    spec: &SourceSpec,
    previous: &SourceState,
    timeout: Duration,
    shutdown: &std::sync::atomic::AtomicBool,
    mut get: F,
) -> Result<SourceSnapshot, String>
where
    F: FnMut(&str, &str, &[(&str, &str)], usize) -> Result<(u16, Vec<u8>, Option<String>), String>,
{
    if shutdown.load(std::sync::atomic::Ordering::Acquire) {
        return Err("Builder source refresh cancelled".into());
    }
    if timeout.is_zero() {
        return Err("Builder HTTP timeout must be positive".into());
    }
    let token = read_optional_github_token(data_dir);
    let authorization = token.as_ref().map(|token| format!("Bearer {token}"));
    let api_headers = authorization
        .as_deref()
        .map(|value| vec![("Authorization", value)])
        .unwrap_or_default();
    let api_path = format!(
        "/repos/{}/commits?path={}&per_page=1",
        spec.repository,
        percent_encode(&spec.path)
    );
    let api_result = get("api.github.com", &api_path, &api_headers, 1 << 20);
    let commit = match api_result {
        Ok((200, body, _)) if body.len() <= (1 << 20) => {
            let parsed = std::str::from_utf8(&body)
                .ok()
                .and_then(|text| config::parse_json_value(text).ok());
            match parsed {
                Some(Json::Array(commits)) => commits.first().and_then(|value| match value {
                    Json::Object(object) => match object.get("sha") {
                        Some(Json::String(sha)) if !sha.trim().is_empty() => Some(sha.clone()),
                        _ => None,
                    },
                    _ => None,
                }),
                _ => None,
            }
        }
        Ok((status, _, _)) => {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SRC_UPDATER GitHub API unavailable repository={} status={status}; falling back to raw branch",
                    spec.repository
                ),
            );
            None
        }
        Err(error) if error == "Builder source fetch cancelled" => return Err(error),
        Err(error) => {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SRC_UPDATER GitHub API unavailable repository={} error={error}; falling back to raw branch",
                    spec.repository
                ),
            );
            None
        }
    };
    if commit.is_none() {
        crate::logging::emit(
            "WARN",
            format_args!(
                "SRC_UPDATER using raw branch fallback repository={} branch={}",
                spec.repository, spec.default_branch
            ),
        );
    }
    let snapshot_path = source_snapshot_path(data_dir, &spec.id)?;
    let cached = read_regular_file(&snapshot_path, MAX_SOURCE_FILE_BYTES).ok();
    let cached_valid = cached
        .as_ref()
        .is_some_and(|bytes| snapshot_matches(bytes, &previous.content_hash, &spec.format));
    let fetch_origin = if commit.is_some() {
        "github-commit"
    } else {
        "raw-branch"
    };
    if let Some(commit) = commit.as_ref()
        && commit == &previous.last_commit_sha
        && cached_valid
    {
        return Ok(SourceSnapshot {
            spec: spec.clone(),
            state: SourceState {
                source_id: spec.id.clone(),
                repository: spec.repository.clone(),
                file_path: spec.path.clone(),
                last_commit_sha: commit.clone(),
                content_hash: previous.content_hash.clone(),
                fetch_origin: fetch_origin.into(),
                etag: previous.etag.clone(),
                last_successful_fetch: previous.last_successful_fetch.clone(),
                last_checked_at: rfc3339_utc(SystemTime::now()),
                last_error: String::new(),
            },
            content: cached.expect("validated cached source"),
            fetched: false,
        });
    }
    let version = commit.as_deref().unwrap_or(&spec.default_branch);
    let raw_path = format!("/{}/{}/{}", spec.repository, version, spec.path);
    let mut raw_headers = Vec::new();
    let etag_matches_url = if commit.is_some() {
        previous.last_commit_sha == commit.as_deref().unwrap_or_default()
    } else {
        previous.last_commit_sha.is_empty()
    };
    if cached_valid && etag_matches_url && !previous.etag.is_empty() {
        raw_headers.push(("If-None-Match", previous.etag.as_str()));
    }
    let mut response = get(
        "raw.githubusercontent.com",
        &raw_path,
        &raw_headers,
        MAX_SOURCE_FILE_BYTES,
    )?;
    if response.0 == 304 {
        if cached_valid {
            return Ok(SourceSnapshot {
                spec: spec.clone(),
                state: SourceState {
                    source_id: spec.id.clone(),
                    repository: spec.repository.clone(),
                    file_path: spec.path.clone(),
                    last_commit_sha: commit.unwrap_or_default(),
                    content_hash: previous.content_hash.clone(),
                    fetch_origin: fetch_origin.into(),
                    etag: response.2.unwrap_or_else(|| previous.etag.clone()),
                    last_successful_fetch: previous.last_successful_fetch.clone(),
                    last_checked_at: rfc3339_utc(SystemTime::now()),
                    last_error: String::new(),
                },
                content: cached.expect("validated cached source"),
                fetched: false,
            });
        }
        response = get(
            "raw.githubusercontent.com",
            &raw_path,
            &[],
            MAX_SOURCE_FILE_BYTES,
        )?;
    }
    let (raw_status, content, etag) = response;
    if raw_status != 200 {
        return Err(format!("GitHub source download returned HTTP {raw_status}"));
    }
    if content.is_empty() || content.len() > MAX_SOURCE_FILE_BYTES {
        return Err(format!(
            "source size must be 1..{MAX_SOURCE_FILE_BYTES} bytes"
        ));
    }
    if shutdown.load(std::sync::atomic::Ordering::Acquire) {
        return Err("Builder source refresh cancelled".into());
    }
    parse_imported_domains(&content, &spec.format)
        .map_err(|_| "source format validation failed")?;
    let now = rfc3339_utc(SystemTime::now());
    Ok(SourceSnapshot {
        spec: spec.clone(),
        state: SourceState {
            source_id: spec.id.clone(),
            repository: spec.repository.clone(),
            file_path: spec.path.clone(),
            last_commit_sha: commit.unwrap_or_default(),
            content_hash: content_hash(&content),
            fetch_origin: fetch_origin.into(),
            etag: etag.unwrap_or_default(),
            last_successful_fetch: now.clone(),
            last_checked_at: now,
            last_error: String::new(),
        },
        content,
        fetched: true,
    })
}

#[derive(Clone, Debug, Default)]
pub struct ResolverPool {
    pub selected: Option<crate::active_doh_selector::Candidate>,
    pub candidates: Vec<crate::active_doh_selector::Candidate>,
    pub probe_results: Vec<crate::active_doh_selector::ProbeResult>,
    pub selection_generation: u64,
}

impl ResolverPool {
    pub fn admitted_resolvers(&self) -> Vec<crate::active_doh_selector::Candidate> {
        let Some(selected) = self.selected.as_ref() else {
            return Vec::new();
        };
        let mut admitted = vec![selected.clone()];
        let mut others = self
            .candidates
            .iter()
            .filter(|candidate| {
                if candidate.server_id == selected.server_id
                    || candidate.config_generation != selected.config_generation
                {
                    return false;
                }
                let mut required = 0usize;
                let mut passed = 0usize;
                for result in self
                    .probe_results
                    .iter()
                    .filter(|result| result.server_id == candidate.server_id)
                {
                    if result.required {
                        required += 1;
                        if result.success {
                            passed += 1;
                        }
                    }
                }
                required > 0 && passed == required
            })
            .cloned()
            .collect::<Vec<_>>();
        others.sort_by(|left, right| left.server_id.cmp(&right.server_id));
        admitted.extend(others);
        admitted.retain(|candidate| resolver_ipv4(candidate).is_some());
        admitted.truncate(MAX_RESOLVERS);
        admitted
    }

    pub fn resolver_ips(&self) -> BTreeMap<String, String> {
        self.admitted_resolvers()
            .into_iter()
            .filter_map(|candidate| resolver_ipv4(&candidate).map(|ip| (candidate.server_id, ip)))
            .collect()
    }

    pub fn same_ready_pool(&self, other: &Self) -> bool {
        let signature = |pool: &Self| {
            pool.admitted_resolvers()
                .into_iter()
                .map(|candidate| {
                    let endpoint_ip = resolver_ipv4(&candidate).unwrap_or_default();
                    (
                        candidate.server_id,
                        candidate.config_generation,
                        candidate.url,
                        endpoint_ip,
                    )
                })
                .collect::<Vec<_>>()
        };
        self.selection_generation == other.selection_generation
            && self
                .selected
                .as_ref()
                .map(|candidate| (&candidate.server_id, candidate.config_generation))
                == other
                    .selected
                    .as_ref()
                    .map(|candidate| (&candidate.server_id, candidate.config_generation))
            && signature(self) == signature(other)
    }
}

#[derive(Clone, Debug, Default)]
pub struct BuildCycleResult {
    pub published: bool,
    pub domain_count: usize,
    pub candidate_domain_count: usize,
    pub checked_pairs: usize,
    pub resolver_count: usize,
}

pub fn src_updater_worker(
    data_dir: PathBuf,
    manager: std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    crate::logging::emit(
        "INFO",
        format_args!(
            "SRC_UPDATER started schedule_hours=24 smart_hosts_independent=true active_doh_independent=true"
        ),
    );
    let persisted = load_state(&data_dir);
    let mut last_mode = persisted.last_src_update_mode;
    // Defer first catalogue creation until the live config supplies its initial preset.
    let mut last_catalog_fingerprint = String::new();
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let elapsed = now_epoch.saturating_sub(persisted.last_src_update_epoch_seconds.max(0) as u64);
    let source_retry_pending = !persisted.last_src_update_error.is_empty();
    let initial_delay = if source_retry_pending {
        SRC_RETRY_INTERVAL
    } else if persisted.last_src_update_epoch_seconds > 0 && elapsed < SRC_UPDATE_INTERVAL.as_secs()
    {
        Duration::from_secs(SRC_UPDATE_INTERVAL.as_secs() - elapsed)
    } else {
        Duration::ZERO
    };
    let mut next_run = std::time::Instant::now() + initial_delay;
    while !shutdown.load(std::sync::atomic::Ordering::Acquire) {
        match crate::config::Config::load_directory_unpersisted(&data_dir) {
            Ok((config, _)) => {
                let mode = normalize_mode(&config.smart_hosts_source_mode);
                let catalog_fingerprint = match source_catalog_fingerprint(&data_dir, &mode) {
                    Ok(value) => value,
                    Err(error) => {
                        crate::logging::emit(
                            "WARN",
                            format_args!(
                                "SRC_UPDATER source catalogue invalid; retaining last-known-good error={error}"
                            ),
                        );
                        next_run = std::time::Instant::now() + SRC_RETRY_INTERVAL;
                        String::new()
                    }
                };
                let catalog_changed = !catalog_fingerprint.is_empty()
                    && catalog_fingerprint != last_catalog_fingerprint;
                let due =
                    std::time::Instant::now() >= next_run || mode != last_mode || catalog_changed;
                if due && !catalog_fingerprint.is_empty() {
                    last_mode = mode.clone();
                    last_catalog_fingerprint = catalog_fingerprint;
                    match run_src_update_cycle(
                        &data_dir,
                        &mode,
                        &config.bootstrap_sockets(),
                        &manager,
                        &shutdown,
                    ) {
                        Ok(result) => {
                            crate::logging::emit(
                                "INFO",
                                format_args!(
                                    "SRC_UPDATER cycle complete published={} domains={} sources={} source_errors={}",
                                    result.published,
                                    result.domain_count,
                                    result.source_count,
                                    result.source_errors
                                ),
                            );
                            let delay = if result.source_errors > 0 {
                                SRC_RETRY_INTERVAL
                            } else {
                                SRC_UPDATE_INTERVAL
                            };
                            next_run = std::time::Instant::now() + delay;
                        }
                        Err(error) => {
                            let mut failed_state = load_state(&data_dir);
                            failed_state.last_src_update_error = error.clone();
                            if let Err(persist_error) = save_state(&data_dir, &failed_state) {
                                crate::logging::emit(
                                    "WARN",
                                    format_args!(
                                        "SRC_UPDATER retry state persistence failed: {persist_error}"
                                    ),
                                );
                            }
                            crate::logging::emit(
                                "WARN",
                                format_args!(
                                    "SRC_UPDATER cycle failed; last-known-good retained=true retry_minutes=15 error={error}"
                                ),
                            );
                            next_run = std::time::Instant::now() + SRC_RETRY_INTERVAL;
                        }
                    }
                }
            }
            Err(error) => {
                crate::logging::emit(
                    "WARN",
                    format_args!("SRC_UPDATER config unavailable; retry_seconds=30 error={error}"),
                );
                next_run = std::time::Instant::now() + Duration::from_secs(30);
            }
        }
        let wait_until = next_run.min(std::time::Instant::now() + Duration::from_secs(30));
        while std::time::Instant::now() < wait_until
            && !shutdown.load(std::sync::atomic::Ordering::Acquire)
        {
            thread::sleep(Duration::from_millis(250));
        }
    }
    crate::logging::emit("INFO", format_args!("SRC_UPDATER stopped"));
}

fn record_published_src_generation(
    state: &mut BuilderState,
    mode: &str,
    domain_count: usize,
    source_errors: usize,
    published_epoch_seconds: i64,
) {
    state.last_src_update_epoch_seconds = published_epoch_seconds;
    state.last_src_update_mode = normalize_mode(mode);
    state.src_origin = if source_errors > 0 {
        "lkg".into()
    } else {
        "network".into()
    };
    state.src_generation_published_epoch_seconds = published_epoch_seconds;
    state.src_generation_domain_count = domain_count;
    state.last_src_update_error = if source_errors > 0 {
        format!(
            "{source_errors} source(s) failed validation or refresh; last-known-good data was used where available"
        )
    } else {
        String::new()
    };
}

fn src_shrink_rejection_reasons(
    previous: &BuilderState,
    candidate: &BTreeMap<String, BTreeSet<String>>,
    specs: &[SourceSpec],
    changed_ids: &BTreeSet<String>,
) -> Vec<String> {
    let comparable_source_ids = specs
        .iter()
        .filter(|spec| match previous.source_files.get(&spec.id) {
            Some(source) => source.repository == spec.repository && source.file_path == spec.path,
            None => {
                previous.source_commits.contains_key(&spec.id)
                    || previous
                        .domain_sources
                        .values()
                        .any(|ids| ids.iter().any(|id| id == &spec.id))
            }
        })
        .map(|spec| spec.id.clone())
        .collect::<BTreeSet<_>>();
    let baseline_source_counts = comparable_source_ids
        .iter()
        .map(|id| {
            let count = previous
                .domain_sources
                .values()
                .filter(|ids| ids.iter().any(|source_id| source_id == id))
                .count();
            (id.clone(), count)
        })
        .collect::<BTreeMap<_, _>>();
    let previous_source_ids = previous
        .source_files
        .keys()
        .chain(previous.source_commits.keys())
        .chain(previous.domain_sources.values().flatten())
        .cloned()
        .collect::<BTreeSet<_>>();
    let baseline_aggregate_count = if previous.domain_sources.is_empty()
        && !previous_source_ids.is_empty()
        && previous_source_ids == comparable_source_ids
        && previous_source_ids.len() == specs.len()
    {
        previous.src_generation_domain_count
    } else {
        previous
            .domain_sources
            .iter()
            .filter(|(_, ids)| ids.iter().any(|id| comparable_source_ids.contains(id)))
            .count()
    };
    let mut reasons = Vec::new();
    for spec in specs {
        let Some(previous_count) = baseline_source_counts.get(&spec.id).copied() else {
            continue;
        };
        let current_count = candidate
            .values()
            .filter(|ids| ids.contains(&spec.id))
            .count();
        if previous_count > 0
            && current_count.saturating_mul(2) < previous_count
            && !spec.allow_large_shrink
        {
            reasons.push(format!(
                "source {} shrank from {} to {} domains (>50%)",
                spec.id, previous_count, current_count
            ));
        }
    }
    let aggregate_shrink = baseline_aggregate_count > 0
        && candidate.len().saturating_mul(100) < baseline_aggregate_count.saturating_mul(70);
    let aggregate_shrink_approved = !changed_ids.is_empty()
        && changed_ids.iter().all(|id| {
            specs
                .iter()
                .any(|spec| spec.id == *id && spec.allow_large_shrink)
        });
    if aggregate_shrink && !aggregate_shrink_approved {
        reasons.push(format!(
            "aggregate SRC shrank from {} to {} domains (>30%)",
            baseline_aggregate_count,
            candidate.len()
        ));
    }
    reasons
}

fn rollback_source_snapshots(
    data_dir: &Path,
    backups: &BTreeMap<String, Option<Vec<u8>>>,
    written_ids: &[String],
) {
    for id in written_ids {
        let Ok(path) = source_snapshot_path(data_dir, id) else {
            continue;
        };
        match backups.get(id) {
            Some(Some(bytes)) => {
                if let Err(error) = atomic_write(&path, bytes, MAX_SOURCE_FILE_BYTES) {
                    crate::logging::emit(
                        "ERROR",
                        format_args!("SRC_UPDATER failed to restore LKG snapshot id={id}: {error}"),
                    );
                }
            }
            Some(None) => {
                if let Err(error) = fs::remove_file(&path)
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    crate::logging::emit(
                        "ERROR",
                        format_args!(
                            "SRC_UPDATER failed to remove uncommitted snapshot id={id}: {error}"
                        ),
                    );
                }
            }
            None => {}
        }
    }
}

pub fn run_src_update_cycle(
    data_dir: &Path,
    mode: &str,
    bootstrap_resolvers: &[std::net::SocketAddr],
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<SrcUpdateResult, String> {
    if stop.load(std::sync::atomic::Ordering::Acquire) {
        return Err("SRC update cancelled".into());
    }
    let specs = load_source_specs(data_dir, mode)?
        .into_iter()
        .filter(|spec| spec.enabled)
        .collect::<Vec<_>>();
    let started = std::time::Instant::now();
    const CYCLE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
    let (mut state, checkpoint_format) = load_state_detailed(data_dir);
    let original_state = state.clone();
    if matches!(checkpoint_format, "invalid" | "unreadable") {
        crate::logging::emit(
            "WARN",
            format_args!(
                "SRC updater checkpoint unavailable reason={checkpoint_format}; defaults_used=true"
            ),
        );
    }
    fs::create_dir_all(data_dir.join(SOURCES_DIR))
        .map_err(|error| format!("create SRC source directory: {error}"))?;

    let mut raw_by_id = BTreeMap::<String, Vec<u8>>::new();
    let mut fetched_ids = BTreeSet::<String>::new();
    let mut changed_ids = BTreeSet::<String>::new();
    let mut previous_snapshots = BTreeMap::<String, Option<Vec<u8>>>::new();
    for spec in &specs {
        if stop.load(std::sync::atomic::Ordering::Acquire) || started.elapsed() >= CYCLE_TIMEOUT {
            return Err("SRC update cancelled or timed out".into());
        }
        let previous = state
            .source_files
            .get(&spec.id)
            .cloned()
            .unwrap_or_else(|| SourceState {
                source_id: spec.id.clone(),
                repository: spec.repository.clone(),
                file_path: spec.path.clone(),
                last_commit_sha: state
                    .source_commits
                    .get(&spec.id)
                    .cloned()
                    .unwrap_or_default(),
                ..SourceState::default()
            });
        let previous_snapshot = source_snapshot_path(data_dir, &spec.id)
            .ok()
            .and_then(|path| read_regular_file(&path, MAX_SOURCE_FILE_BYTES).ok())
            .filter(|bytes| snapshot_matches(bytes, &previous.content_hash, &spec.format));
        previous_snapshots.insert(spec.id.clone(), previous_snapshot);
        match refresh_source(
            data_dir,
            spec,
            &previous,
            bootstrap_resolvers,
            HTTP_TIMEOUT,
            stop,
        ) {
            Ok(snapshot) => {
                if snapshot.fetched {
                    fetched_ids.insert(spec.id.clone());
                    if snapshot.state.content_hash != previous.content_hash {
                        changed_ids.insert(spec.id.clone());
                    }
                }
                if !snapshot.state.last_commit_sha.is_empty()
                    && snapshot.state.last_commit_sha != previous.last_commit_sha
                {
                    crate::logging::emit(
                        "INFO",
                        format_args!(
                            "SRC_UPDATER source updated id={} commit={}",
                            spec.id,
                            snapshot
                                .state
                                .last_commit_sha
                                .chars()
                                .take(12)
                                .collect::<String>()
                        ),
                    );
                }
                state
                    .source_commits
                    .insert(spec.id.clone(), snapshot.state.last_commit_sha.clone());
                state
                    .source_files
                    .insert(spec.id.clone(), snapshot.state.clone());
                raw_by_id.insert(spec.id.clone(), snapshot.content);
            }
            Err(error) => {
                crate::logging::emit(
                    "WARN",
                    format_args!(
                        "SRC_UPDATER source refresh failed id={} error={error}",
                        spec.id
                    ),
                );
                let mut failed = previous;
                failed.source_id = spec.id.clone();
                failed.repository = spec.repository.clone();
                failed.file_path = spec.path.clone();
                failed.last_checked_at = rfc3339_utc(SystemTime::now());
                failed.last_error = error;
                state.source_files.insert(spec.id.clone(), failed.clone());

                let cached_path = source_snapshot_path(data_dir, &spec.id)?;
                if let Ok(cached) = read_regular_file(&cached_path, MAX_SOURCE_FILE_BYTES) {
                    if snapshot_matches(&cached, &failed.content_hash, &spec.format) {
                        raw_by_id.insert(spec.id.clone(), cached);
                    } else if let Some(source) = state.source_files.get_mut(&spec.id) {
                        source.last_error = "source snapshot integrity check failed".into();
                    }
                }
            }
        }
    }

    let mut domain_sources = BTreeMap::<String, BTreeSet<String>>::new();
    let mut parsed_sources = BTreeSet::new();
    for spec in &specs {
        let Some(raw) = raw_by_id.get(&spec.id) else {
            continue;
        };
        match parse_imported_domains(raw, &spec.format) {
            Ok(domains) => {
                parsed_sources.insert(spec.id.clone());
                for domain in domains {
                    domain_sources
                        .entry(domain)
                        .or_default()
                        .insert(spec.id.clone());
                }
            }
            Err(_) => {
                if let Some(source) = state.source_files.get_mut(&spec.id) {
                    source.last_error = "source format validation failed".into();
                }
            }
        }
    }
    restore_unavailable_domains(
        &mut domain_sources,
        &state.domain_sources,
        &specs,
        &parsed_sources,
    );
    let shrink_reasons =
        src_shrink_rejection_reasons(&original_state, &domain_sources, &specs, &changed_ids);
    if !shrink_reasons.is_empty() {
        let error = format!(
            "SRC shrink protection rejected candidate generation: {}. Set allow_large_shrink=true only for an intentional upstream change.",
            shrink_reasons.join("; ")
        );
        let mut rejected_state = original_state.clone();
        rejected_state.last_src_update_mode = normalize_mode(mode);
        rejected_state.last_src_update_error = error.clone();
        let checked_at = rfc3339_utc(SystemTime::now());
        for id in &changed_ids {
            if let Some(source) = rejected_state.source_files.get_mut(id) {
                source.last_checked_at = checked_at.clone();
                source.last_error = error.clone();
            }
        }
        if let Err(save_error) = save_state(data_dir, &rejected_state) {
            crate::logging::emit(
                "ERROR",
                format_args!("SRC_UPDATER could not persist shrink rejection status: {save_error}"),
            );
        }
        crate::logging::emit(
            "WARN",
            format_args!("{error}; previous SRC generation and LKG snapshots retained"),
        );
        return Err(error);
    }
    if stop.load(std::sync::atomic::Ordering::Acquire) {
        return Err("SRC update cancelled".into());
    }
    if raw_by_id.is_empty() {
        return Err("no source snapshots are currently available; previous SRC retained".into());
    }
    if domain_sources.is_empty() || domain_sources.len() > MAX_DOMAINS {
        return Err(format!(
            "SRC aggregate invalid: domains={}",
            domain_sources.len()
        ));
    }

    let domains = domain_sources.keys().cloned().collect::<Vec<_>>();
    // Suffix roots are retained as matcher metadata, never expanded into
    // synthetic subdomains in the candidate/prewarm catalogue.
    let suffix_source_ids = specs
        .iter()
        .filter(|spec| spec.enabled && spec.match_mode == "suffix")
        .map(|spec| spec.id.as_str())
        .collect::<BTreeSet<_>>();
    let suffixes = domain_sources
        .iter()
        .filter(|(_, source_ids)| {
            source_ids
                .iter()
                .any(|id| suffix_source_ids.contains(id.as_str()))
        })
        .map(|(domain, _)| domain.clone())
        .collect::<BTreeSet<_>>();
    let provenance = domain_sources
        .iter()
        .map(|(domain, sources)| (domain.clone(), sources.iter().cloned().collect::<Vec<_>>()))
        .collect::<BTreeMap<_, _>>();
    let raw_src = serialize_src(&domains);
    if raw_src.is_empty() || raw_src.len() > MAX_SOURCE_FILE_BYTES {
        return Err("generated SRC snapshot size invalid".into());
    }
    state.domain_sources = provenance.clone();
    let mut written_snapshot_ids = Vec::new();
    for id in &fetched_ids {
        let Some(content) = raw_by_id.get(id) else {
            continue;
        };
        let path = source_snapshot_path(data_dir, id)?;
        if let Err(error) = atomic_write(&path, content, MAX_SOURCE_FILE_BYTES) {
            rollback_source_snapshots(data_dir, &previous_snapshots, &written_snapshot_ids);
            return Err(format!("persist accepted source snapshot {id}: {error}"));
        }
        written_snapshot_ids.push(id.clone());
    }
    if let Err(error) = save_state(data_dir, &state) {
        rollback_source_snapshots(data_dir, &previous_snapshots, &written_snapshot_ids);
        return Err(format!("persist SRC updater checkpoint: {error}"));
    }
    if stop.load(std::sync::atomic::Ordering::Acquire) {
        rollback_source_snapshots(data_dir, &previous_snapshots, &written_snapshot_ids);
        let _ = save_state(data_dir, &original_state);
        return Err("SRC update cancelled before publication".into());
    }
    let published = match manager.publish_src_snapshot_with_suffixes(
        data_dir,
        &raw_src,
        &provenance,
        &suffixes,
    ) {
        Ok(published) => published,
        Err(error) => {
            rollback_source_snapshots(data_dir, &previous_snapshots, &written_snapshot_ids);
            let _ = save_state(data_dir, &original_state);
            return Err(error);
        }
    };
    let source_errors = specs
        .iter()
        .filter(|spec| {
            matches!(
                state.source_files.get(&spec.id),
                Some(source) if !source.last_error.is_empty()
            )
        })
        .count();
    let published_epoch_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64;
    record_published_src_generation(
        &mut state,
        mode,
        domains.len(),
        source_errors,
        published_epoch_seconds,
    );
    if let Err(error) = save_state(data_dir, &state) {
        crate::logging::emit(
            "WARN",
            format_args!(
                "SRC generation published but update timestamp checkpoint failed; restart may refresh early: {error}"
            ),
        );
    }
    Ok(SrcUpdateResult {
        published,
        domain_count: domains.len(),
        source_count: parsed_sources.len(),
        source_errors,
    })
}

#[derive(Clone, Debug, Default)]
pub struct SrcUpdateResult {
    pub published: bool,
    pub domain_count: usize,
    pub source_count: usize,
    pub source_errors: usize,
}

pub fn run_cycle<F>(
    data_dir: &Path,
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    initial_pool: ResolverPool,
    current_pool: F,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<BuildCycleResult, String>
where
    F: Fn() -> ResolverPool,
{
    let result = run_cycle_inner(data_dir, manager, initial_pool, current_pool, stop);
    let mut status = load_prewarm_state(data_dir);
    status.last_attempt_at = rfc3339_utc(SystemTime::now());
    match &result {
        Ok(cycle) => {
            status.last_error.clear();
            status.last_domain_count = cycle.domain_count;
            status.last_candidate_domain_count = cycle.candidate_domain_count;
            status.last_checked_pairs = cycle.checked_pairs;
            status.last_resolver_count = cycle.resolver_count;
            crate::logging::emit(
                "INFO",
                format_args!(
                    "SMARTDNS_PREWARM cycle complete published={} domains={} candidate_domains={} checked_pairs={} resolvers={}",
                    cycle.published,
                    cycle.domain_count,
                    cycle.candidate_domain_count,
                    cycle.checked_pairs,
                    cycle.resolver_count
                ),
            );
        }
        Err(error) => {
            status.last_error = error.clone();
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SMARTDNS_PREWARM cycle deferred: {error}; existing SRC retained=true"
                ),
            );
        }
    }
    if let Err(error) = save_prewarm_state(data_dir, &status) {
        crate::logging::emit(
            "WARN",
            format_args!("SMARTDNS_PREWARM status checkpoint failed: {error}"),
        );
    }
    result
}

fn run_cycle_inner<F>(
    data_dir: &Path,
    manager: &std::sync::Arc<crate::smart_hosts::SmartHostsRuntime>,
    initial_pool: ResolverPool,
    current_pool: F,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<BuildCycleResult, String>
where
    F: Fn() -> ResolverPool,
{
    if stop.load(std::sync::atomic::Ordering::Acquire) {
        return Err("SmartDNS Prewarmer cancelled".into());
    }
    if !manager.status().enabled {
        return Err("Smart Hosts is disabled".into());
    }
    let domains = manager.source_domains_snapshot();
    let source_hash = manager.source_hash();
    if domains.is_empty() || source_hash.is_empty() {
        return Err("no published SRC generation is available".into());
    }
    let admitted = initial_pool.admitted_resolvers();
    if admitted.is_empty() {
        return Err(
            "waiting for a current ActiveDoH pool with verified public IPv4 endpoints".into(),
        );
    }
    let started = std::time::Instant::now();
    let before_preheat = current_pool();
    if !initial_pool.same_ready_pool(&before_preheat) {
        return Err("ActiveDoH pool changed before SmartDNS prewarm".into());
    }
    if manager.source_hash() != source_hash {
        return Err("SRC generation changed before SmartDNS prewarm".into());
    }

    let fingerprint = prewarm_fingerprint(&source_hash, &initial_pool.resolver_ips());
    let prewarm_state = load_prewarm_state(data_dir);
    let incomplete = manager.domains_without_candidates() > 0;
    if !needs_build(&prewarm_state, false, incomplete, &fingerprint) {
        let status = manager.status();
        return Ok(BuildCycleResult {
            published: false,
            domain_count: domains.len(),
            candidate_domain_count: status.source_ipv4_candidates,
            checked_pairs: 0,
            resolver_count: admitted.len(),
        });
    }

    let PrewarmPublication {
        list_changed,
        catalog,
        checked_pairs,
    } = prewarm_and_publish_with(
        data_dir,
        manager,
        &domains,
        &source_hash,
        &admitted,
        started,
        stop,
        || {
            if manager.source_hash() != source_hash {
                return Err("SRC generation changed during SmartDNS prewarm".into());
            }
            let after = current_pool();
            if initial_pool.same_ready_pool(&after) {
                Ok(())
            } else {
                Err(
                    "ActiveDoH pool changed during SmartDNS prewarm; generated list discarded"
                        .into(),
                )
            }
        },
        |domain, resolver, cycle_started, stop| {
            lookup_domain_via_resolver(domain, resolver, cycle_started, stop)
        },
    )?;
    let mut prewarm_state = load_prewarm_state(data_dir);
    prewarm_state.last_build_fingerprint = fingerprint;
    prewarm_state.last_build_at = rfc3339_utc(SystemTime::now());
    save_prewarm_state(data_dir, &prewarm_state)
        .map_err(|_| "could not persist SmartDNS Prewarmer checkpoint".to_string())?;
    Ok(BuildCycleResult {
        published: list_changed,
        domain_count: domains.len(),
        candidate_domain_count: catalog.values().filter(|ips| !ips.is_empty()).count(),
        checked_pairs,
        resolver_count: admitted.len(),
    })
}

fn discover_candidates_with<F>(
    domains: &[String],
    resolvers: &[crate::active_doh_selector::Candidate],
    started: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
    lookup: F,
) -> Result<(BTreeMap<String, Vec<String>>, usize), String>
where
    F: Fn(
            &str,
            &crate::active_doh_selector::Candidate,
            std::time::Instant,
            &std::sync::atomic::AtomicBool,
        ) -> Option<(String, Duration)>
        + Sync,
{
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let total = domains.len().saturating_mul(resolvers.len());
    if total == 0 {
        return Err("no Builder domain/resolver lookup jobs".into());
    }
    let next = AtomicUsize::new(0);
    let checked = AtomicUsize::new(0);
    let found = Mutex::new(BTreeMap::<String, BTreeMap<String, Duration>>::new());
    let workers = MAX_LOOKUP_WORKERS.min(total);
    let cycle_timeout = Duration::from_secs(2 * 60 * 60);
    thread::scope(|scope| {
        let next_ref = &next;
        let checked_ref = &checked;
        let found_ref = &found;
        let domains_ref = domains;
        let resolvers_ref = resolvers;
        let stop_ref = stop;
        for _ in 0..workers {
            let lookup = &lookup;
            scope.spawn(move || {
                loop {
                    if stop_ref.load(Ordering::Acquire) || started.elapsed() >= cycle_timeout {
                        break;
                    }
                    let index = next_ref.fetch_add(1, Ordering::Relaxed);
                    if index >= total {
                        break;
                    }
                    let domain_index = index / resolvers_ref.len();
                    let resolver_index = index % resolvers_ref.len();
                    let domain = &domains_ref[domain_index];
                    let resolver = &resolvers_ref[resolver_index];
                    checked_ref.fetch_add(1, Ordering::Relaxed);
                    if let Some((endpoint_ip, latency)) =
                        lookup(domain, resolver, started, stop_ref)
                    {
                        let mut guard = found_ref.lock().unwrap_or_else(|p| p.into_inner());
                        let by_ip = guard.entry(domain.clone()).or_default();
                        by_ip
                            .entry(endpoint_ip)
                            .and_modify(|existing| {
                                if latency < *existing {
                                    *existing = latency;
                                }
                            })
                            .or_insert(latency);
                    }
                }
            });
        }
    });
    if stop.load(Ordering::Acquire) || started.elapsed() >= cycle_timeout {
        return Err("Builder domain discovery cancelled or timed out".into());
    }
    let found = found.into_inner().unwrap_or_else(|p| p.into_inner());
    let mut verified = BTreeMap::new();
    for (domain, endpoints) in found {
        let mut values = endpoints.into_iter().collect::<Vec<_>>();
        values.sort_by(|(left_ip, left_latency), (right_ip, right_latency)| {
            left_latency
                .cmp(right_latency)
                .then_with(|| left_ip.cmp(right_ip))
        });
        values.truncate(MAX_CANDIDATES_PER_DOMAIN);
        verified.insert(domain, values.into_iter().map(|(ip, _)| ip).collect());
    }
    Ok((verified, checked.load(Ordering::Relaxed)))
}

fn lookup_domain_via_resolver(
    domain: &str,
    candidate: &crate::active_doh_selector::Candidate,
    cycle_started: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
) -> Option<(String, Duration)> {
    use std::net::IpAddr;
    lookup_domain_via_resolver_with(
        domain,
        candidate,
        cycle_started,
        stop,
        |candidate, endpoint_ip, query, timeout| {
            let exchange = doh_client::send_dns_query_observed(
                &candidate.url,
                IpAddr::V4(endpoint_ip),
                query,
                timeout,
            )
            .ok()?;
            Some((exchange.response, exchange.peer.ip().to_canonical()))
        },
        |url, domain, target_ip, timeout| {
            let response = doh_client::send_pinned_https_get_detailed(
                url,
                domain,
                IpAddr::V4(target_ip),
                timeout,
                doh_client::MAX_HTTPS_RESPONSE,
            )
            .ok()?;
            Some((response.status, response.body, response.location))
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn lookup_domain_via_resolver_with<D, H>(
    domain: &str,
    candidate: &crate::active_doh_selector::Candidate,
    cycle_started: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
    doh_query: D,
    https_probe: H,
) -> Option<(String, Duration)>
where
    D: Fn(
        &crate::active_doh_selector::Candidate,
        Ipv4Addr,
        &[u8],
        Duration,
    ) -> Option<(Vec<u8>, std::net::IpAddr)>,
    H: Fn(&str, &str, Ipv4Addr, Duration) -> Option<(u16, Vec<u8>, Option<String>)>,
{
    if stop.load(std::sync::atomic::Ordering::Acquire)
        || cycle_started.elapsed() >= Duration::from_secs(2 * 60 * 60)
    {
        return None;
    }
    let endpoint_ip = resolver_ipv4(candidate)?.parse::<Ipv4Addr>().ok()?;
    let query = crate::bootstrap_resolver::build_query(domain, 1).ok()?;
    let pair_started = std::time::Instant::now();
    let dns_budget = LOOKUP_TIMEOUT.saturating_sub(pair_started.elapsed());
    if dns_budget.is_zero() {
        return None;
    }
    let (response, peer_ip) = doh_query(candidate, endpoint_ip, &query, dns_budget)?;
    if peer_ip != std::net::IpAddr::V4(endpoint_ip)
        || response.len() < 12
        || response[2] & 0x02 != 0
        || response[3] & 0x0f != 0
        || u16::from_be_bytes([response[6], response[7]]) == 0
    {
        return None;
    }
    let records = crate::bootstrap_resolver::parse_response(&query, &response, 1).ok()?;
    let has_public_a = records.iter().any(
        |ip| matches!(ip, std::net::IpAddr::V4(value) if crate::smart_hosts::is_public_ipv4(value)),
    );
    if !has_public_a
        || !crate::smart_hosts::is_public_ipv4(&endpoint_ip)
        || stop.load(std::sync::atomic::Ordering::Acquire)
        || cycle_started.elapsed() >= Duration::from_secs(2 * 60 * 60)
    {
        return None;
    }

    // The returned SmartDNS address is peer_ip, so validate that exact IP
    // with the requested site's SNI, certificate identity, and HTTP Host.
    // A successful HTTPS probe to a separate website A record cannot prove
    // that the candidate IP is safe to return to the client.
    let url = format!("https://{domain}/");
    let https_budget = LOOKUP_TIMEOUT.saturating_sub(pair_started.elapsed());
    if https_budget.is_zero() {
        return None;
    }
    let (status, body, location) = https_probe(&url, domain, endpoint_ip, https_budget)?;
    let is_gemini = domain.eq_ignore_ascii_case("gemini.google.com");
    if !is_gemini && (200..400).contains(&status) {
        return Some((peer_ip.to_string(), pair_started.elapsed()));
    }
    if is_gemini
        && !gemini_region_blocked(&body)
        && ((200..300).contains(&status) || gemini_redirect_allowed(status, location.as_deref()))
    {
        return Some((peer_ip.to_string(), pair_started.elapsed()));
    }
    None
}

pub(crate) fn gemini_region_blocked(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    [
        "not available in your country",
        "not available in your region",
        "not available in your location",
        "not supported in your country",
        "not supported in your region",
        "not supported in your location",
        "isn't available in your country",
        "is not available where you are",
        "error code 1060",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

pub(crate) fn gemini_redirect_allowed(status: u16, location: Option<&str>) -> bool {
    if !(300..400).contains(&status) {
        return false;
    }
    let Some(location) = location else {
        return false;
    };
    let Some(remainder) = location.trim().strip_prefix("https://") else {
        return false;
    };
    if remainder.contains('@') {
        return false;
    }
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
        host
    } else {
        authority
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();
    if !matches!(
        host.as_str(),
        "gemini.google.com"
            | "accounts.google.com"
            | "consent.google.com"
            | "google.com"
            | "www.google.com"
    ) {
        return false;
    }
    let path = remainder
        .find('/')
        .map(|index| &remainder[index..])
        .unwrap_or("");
    let path = path.to_ascii_lowercase();
    !path.contains("sorry") && !path.contains("unsupported")
}

fn rfc3339_utc(value: SystemTime) -> String {
    let seconds = value
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3_600,
        day_seconds % 3_600 / 60,
        day_seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_bootstrap_filter_rejects_non_global_ipv6_ranges() {
        let input = [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:db8::1",
            "2002::1",
            "3f00::1",
            "fc00::1",
            "fe80::1",
            "::1",
        ];
        let resolved = input
            .into_iter()
            .map(|value| value.parse::<IpAddr>().unwrap())
            .collect();
        assert_eq!(
            public_bootstrap_ips(resolved),
            vec![
                "2001:4860:4860::8888".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn gemini_access_requires_allowed_https_redirect_or_success_without_region_block() {
        assert!(gemini_redirect_allowed(
            302,
            Some("https://accounts.google.com/signin")
        ));
        assert!(gemini_redirect_allowed(
            307,
            Some("https://consent.google.com/m")
        ));
        assert!(!gemini_redirect_allowed(
            302,
            Some("http://accounts.google.com/")
        ));
        assert!(!gemini_redirect_allowed(302, Some("https://evil.example/")));
        assert!(!gemini_redirect_allowed(
            302,
            Some("https://google.com/sorry/index")
        ));
        assert!(!gemini_redirect_allowed(
            302,
            Some("https://google.com/unsupported")
        ));
        assert!(!gemini_redirect_allowed(
            302,
            Some("https://google.com:invalid/")
        ));
        assert!(!gemini_redirect_allowed(
            302,
            Some("https://user:pass@google.com/")
        ));
        assert!(!gemini_redirect_allowed(302, None));
        assert!(gemini_region_blocked(
            b"Service not available in your location"
        ));
        assert!(gemini_region_blocked(b"Error code 1060"));
        assert!(!gemini_region_blocked(b"Welcome to Gemini"));
    }

    #[test]
    fn untouched_v1_default_catalog_migrates_root_feed_to_suffix() {
        let root = std::env::temp_dir().join(format!("src-catalog-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut legacy = default_sources(MODE_MULTI_SOURCE);
        legacy
            .iter_mut()
            .find(|source| source.id == "immalware-root-domains")
            .unwrap()
            .match_mode = "exact".into();
        save_source_specs(&root, &legacy).unwrap();

        let migrated = load_source_specs(&root, MODE_MULTI_SOURCE).unwrap();
        assert_eq!(
            migrated
                .iter()
                .find(|source| source.id == "immalware-root-domains")
                .unwrap()
                .match_mode,
            "suffix"
        );
        assert_eq!(
            load_source_specs(&root, MODE_MULTI_SOURCE).unwrap(),
            migrated
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn source_catalog_is_persisted_and_does_not_follow_legacy_mode_changes() {
        let root = std::env::temp_dir().join(format!("src-catalog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let initial = load_source_specs(&root, MODE_MULTI_SOURCE).unwrap();
        assert_eq!(initial.len(), 8);
        let mut edited = initial.clone();
        edited.retain(|source| source.id != "dartraiden-hosts");
        edited[0].enabled = false;
        edited[0].match_mode = "suffix".into();
        save_source_specs(&root, &edited).unwrap();
        let loaded = load_source_specs(&root, MODE_RUSSIA_FANCY_LISTS).unwrap();
        assert_eq!(loaded, edited);
        assert!(!loaded.iter().any(|source| source.id == "dartraiden-hosts"));
        assert!(!loaded[0].enabled);
        assert_eq!(loaded[0].match_mode, "suffix");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn src_shrink_protection_uses_per_source_and_aggregate_thresholds() {
        let specs = vec![
            SourceSpec {
                id: "source-a".into(),
                repository: "owner/a".into(),
                path: "domains.txt".into(),
                format: "domains".into(),
                default_branch: "main".into(),
                enabled: true,
                match_mode: "exact".into(),
                allow_large_shrink: false,
            },
            SourceSpec {
                id: "source-b".into(),
                repository: "owner/b".into(),
                path: "domains.txt".into(),
                format: "domains".into(),
                default_branch: "main".into(),
                enabled: true,
                match_mode: "exact".into(),
                allow_large_shrink: false,
            },
        ];
        let mut previous = BuilderState::default();
        for (id, repo) in [("source-a", "owner/a"), ("source-b", "owner/b")] {
            previous.source_files.insert(
                id.into(),
                SourceState {
                    source_id: id.into(),
                    repository: repo.into(),
                    file_path: "domains.txt".into(),
                    ..SourceState::default()
                },
            );
        }
        for index in 0..50 {
            previous
                .domain_sources
                .insert(format!("a-{index}.example"), vec!["source-a".into()]);
            previous
                .domain_sources
                .insert(format!("b-{index}.example"), vec!["source-b".into()]);
        }
        previous.src_generation_domain_count = 100;
        let mut candidate = BTreeMap::new();
        for index in 0..30 {
            candidate.insert(
                format!("a-{index}.example"),
                BTreeSet::from(["source-a".into()]),
            );
            candidate.insert(
                format!("b-{index}.example"),
                BTreeSet::from(["source-b".into()]),
            );
        }
        let fetched = BTreeSet::from(["source-a".into(), "source-b".into()]);
        let reasons = src_shrink_rejection_reasons(&previous, &candidate, &specs, &fetched);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("aggregate SRC shrank from 100 to 60"));

        let mut approved = specs.clone();
        approved
            .iter_mut()
            .for_each(|spec| spec.allow_large_shrink = true);
        assert!(
            src_shrink_rejection_reasons(&previous, &candidate, &approved, &fetched).is_empty()
        );
    }

    #[test]
    fn src_shrink_thresholds_are_strict_at_fifty_and_thirty_percent() {
        let specs = vec![
            SourceSpec {
                id: "source-a".into(),
                repository: "owner/a".into(),
                path: "domains.txt".into(),
                format: "domains".into(),
                default_branch: "main".into(),
                enabled: true,
                match_mode: "exact".into(),
                allow_large_shrink: false,
            },
            SourceSpec {
                id: "source-b".into(),
                repository: "owner/b".into(),
                path: "domains.txt".into(),
                format: "domains".into(),
                default_branch: "main".into(),
                enabled: true,
                match_mode: "exact".into(),
                allow_large_shrink: false,
            },
        ];
        let mut previous = BuilderState::default();
        for (id, repo) in [("source-a", "owner/a"), ("source-b", "owner/b")] {
            previous.source_files.insert(
                id.into(),
                SourceState {
                    source_id: id.into(),
                    repository: repo.into(),
                    file_path: "domains.txt".into(),
                    ..SourceState::default()
                },
            );
        }
        for index in 0..50 {
            previous
                .domain_sources
                .insert(format!("a-{index}.example"), vec!["source-a".into()]);
            previous
                .domain_sources
                .insert(format!("b-{index}.example"), vec!["source-b".into()]);
        }
        let candidate = (0..35)
            .flat_map(|index| {
                [
                    (
                        format!("a-{index}.example"),
                        BTreeSet::from(["source-a".into()]),
                    ),
                    (
                        format!("b-{index}.example"),
                        BTreeSet::from(["source-b".into()]),
                    ),
                ]
            })
            .collect::<BTreeMap<_, _>>();
        let changed = BTreeSet::from(["source-a".into(), "source-b".into()]);
        assert!(src_shrink_rejection_reasons(&previous, &candidate, &specs, &changed).is_empty());
    }

    #[test]
    fn rollback_source_snapshots_restores_lkg_and_removes_new_snapshot() {
        let root =
            std::env::temp_dir().join(format!("src-snapshot-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(SOURCES_DIR)).unwrap();
        let old_path = source_snapshot_path(&root, "source-a").unwrap();
        let new_path = source_snapshot_path(&root, "source-new").unwrap();
        let old_bytes = b"old.example\n";
        atomic_write(&old_path, old_bytes, MAX_SOURCE_FILE_BYTES).unwrap();
        let backups = BTreeMap::from([
            ("source-a".into(), Some(old_bytes.to_vec())),
            ("source-new".into(), None),
        ]);
        atomic_write(&old_path, b"candidate.example\n", MAX_SOURCE_FILE_BYTES).unwrap();
        atomic_write(&new_path, b"new.example\n", MAX_SOURCE_FILE_BYTES).unwrap();
        rollback_source_snapshots(&root, &backups, &["source-a".into(), "source-new".into()]);
        assert_eq!(
            read_regular_file(&old_path, MAX_SOURCE_FILE_BYTES).unwrap(),
            old_bytes
        );
        assert!(!new_path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn src_shrink_protection_blocks_single_source_drop_over_fifty_percent() {
        let spec = SourceSpec {
            id: "source-a".into(),
            repository: "owner/a".into(),
            path: "domains.txt".into(),
            format: "domains".into(),
            default_branch: "main".into(),
            enabled: true,
            match_mode: "exact".into(),
            allow_large_shrink: false,
        };
        let mut previous = BuilderState::default();
        previous.source_files.insert(
            "source-a".into(),
            SourceState {
                source_id: "source-a".into(),
                repository: "owner/a".into(),
                file_path: "domains.txt".into(),
                ..SourceState::default()
            },
        );
        for index in 0..100 {
            previous
                .domain_sources
                .insert(format!("d-{index}.example"), vec!["source-a".into()]);
        }
        let candidate = (0..40)
            .map(|index| {
                (
                    format!("d-{index}.example"),
                    BTreeSet::from(["source-a".into()]),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let reasons = src_shrink_rejection_reasons(
            &previous,
            &candidate,
            &[spec],
            &BTreeSet::from(["source-a".into()]),
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("source source-a shrank from 100 to 40"))
        );
    }

    #[test]
    fn src_shrink_protection_excludes_removed_sources_and_migrates_legacy_checkpoints() {
        let spec = SourceSpec {
            id: "kept-source".into(),
            repository: "owner/kept".into(),
            path: "domains.txt".into(),
            format: "domains".into(),
            default_branch: "main".into(),
            enabled: true,
            match_mode: "exact".into(),
            allow_large_shrink: false,
        };
        let mut previous = BuilderState::default();
        for index in 0..20 {
            previous
                .domain_sources
                .insert(format!("kept-{index}.example"), vec!["kept-source".into()]);
            previous.domain_sources.insert(
                format!("removed-{index}.example"),
                vec!["removed-source".into()],
            );
        }
        previous.src_generation_domain_count = 40;
        let candidate = (0..20)
            .map(|index| {
                (
                    format!("kept-{index}.example"),
                    BTreeSet::from(["kept-source".into()]),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert!(
            src_shrink_rejection_reasons(&previous, &candidate, &[spec], &BTreeSet::new())
                .is_empty()
        );
    }

    #[test]
    fn source_refresh_honors_shutdown_before_starting_network_io() {
        let stop = std::sync::atomic::AtomicBool::new(true);
        let spec = SourceSpec {
            id: "test-source".into(),
            repository: "owner/repository".into(),
            path: "domains.txt".into(),
            format: "domains".into(),
            default_branch: "main".into(),
            enabled: true,
            match_mode: "exact".into(),
            allow_large_shrink: false,
        };
        let result = refresh_source(
            Path::new("/nonexistent"),
            &spec,
            &SourceState::default(),
            &[],
            Duration::from_secs(1),
            &stop,
        );
        assert_eq!(result.unwrap_err(), "Builder source refresh cancelled");
    }

    #[test]
    fn src_refresh_falls_back_to_raw_default_branch_when_github_api_is_unavailable() {
        let root = std::env::temp_dir().join(format!("src-raw-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let spec = default_sources(MODE_MULTI_SOURCE)
            .into_iter()
            .find(|source| source.id == "astracat-base-hosts")
            .unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut calls = Vec::new();
        let body = b"127.0.0.1 alpha.example\n".to_vec();
        let result = refresh_source_with(
            &root,
            &spec,
            &SourceState::default(),
            Duration::from_secs(2),
            &stop,
            |host, path, headers, _| {
                calls.push((
                    host.to_owned(),
                    path.to_owned(),
                    headers
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                        .collect::<Vec<_>>(),
                ));
                if host == "api.github.com" {
                    Ok((403, Vec::new(), None))
                } else {
                    Ok((200, body.clone(), Some("\"seed-etag\"".into())))
                }
            },
        )
        .unwrap();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[1]
                .1
                .contains("/ASTRACAT2022/host-DNS/main/base_hosts.txt")
        );
        assert!(calls[1].2.is_empty());
        assert_eq!(result.state.last_commit_sha, "");
        assert_eq!(result.state.fetch_origin, "raw-branch");
        assert_eq!(result.state.etag, "\"seed-etag\"");
        assert!(result.fetched);
        assert_eq!(
            parse_imported_domains(&result.content, "hosts").unwrap(),
            vec!["alpha.example"]
        );
        let saved = load_state(&root);
        let mut saved = saved;
        saved
            .source_files
            .insert(spec.id.clone(), result.state.clone());
        save_state(&root, &saved).unwrap();
        assert_eq!(
            load_state(&root).source_files[&spec.id].etag,
            "\"seed-etag\""
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn src_refresh_uses_etag_and_accepts_not_modified_only_with_valid_lkg() {
        let root = std::env::temp_dir().join(format!("src-etag-304-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let spec = default_sources(MODE_MULTI_SOURCE)
            .into_iter()
            .find(|source| source.id == "astracat-base-hosts")
            .unwrap();
        let body = b"127.0.0.1 alpha.example\n";
        let snapshot = source_snapshot_path(&root, &spec.id).unwrap();
        atomic_write(&snapshot, body, MAX_SOURCE_FILE_BYTES).unwrap();
        let previous = SourceState {
            source_id: spec.id.clone(),
            repository: spec.repository.clone(),
            file_path: spec.path.clone(),
            content_hash: content_hash(body),
            etag: "\"v1\"".into(),
            ..SourceState::default()
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut raw_headers = Vec::new();
        let result = refresh_source_with(
            &root,
            &spec,
            &previous,
            Duration::from_secs(2),
            &stop,
            |host, _path, headers, _| {
                if host == "api.github.com" {
                    return Ok((403, Vec::new(), None));
                }
                raw_headers = headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect();
                Ok((304, Vec::new(), None))
            },
        )
        .unwrap();
        assert_eq!(raw_headers, vec![("If-None-Match".into(), "\"v1\"".into())]);
        assert!(!result.fetched);
        assert_eq!(result.content, body);
        assert_eq!(result.state.content_hash, previous.content_hash);
        assert_eq!(result.state.etag, previous.etag);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn src_refresh_uses_immutable_commit_and_optional_private_github_token() {
        let root = std::env::temp_dir().join(format!("src-api-token-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let token_path = root.join("github-token.txt");
        fs::write(&token_path, "ghp_012345678901234567890123456789012345").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        let spec = default_sources(MODE_MULTI_SOURCE)
            .into_iter()
            .find(|source| source.id == "astracat-base-hosts")
            .unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut api_authorization = String::new();
        let mut raw_path = String::new();
        let result = refresh_source_with(
            &root,
            &spec,
            &SourceState::default(),
            Duration::from_secs(2),
            &stop,
            |host, path, headers, _| {
                if host == "api.github.com" {
                    assert!(path.contains("base_hosts.txt"));
                    api_authorization = headers
                        .iter()
                        .find(|(name, _)| *name == "Authorization")
                        .map(|(_, value)| (*value).to_owned())
                        .unwrap_or_default();
                    Ok((200, br#"[{"sha":"abc123"}]"#.to_vec(), None))
                } else {
                    raw_path = path.to_owned();
                    Ok((
                        200,
                        b"127.0.0.1 alpha.example\n".to_vec(),
                        Some("\"commit-etag\"".into()),
                    ))
                }
            },
        )
        .unwrap();
        assert_eq!(
            api_authorization,
            "Bearer ghp_012345678901234567890123456789012345"
        );
        assert!(raw_path.contains("/ASTRACAT2022/host-DNS/abc123/base_hosts.txt"));
        assert_eq!(result.state.last_commit_sha, "abc123");
        assert_eq!(result.state.etag, "\"commit-etag\"");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_boot_seed_is_published_as_lkg_and_forces_immediate_refresh() {
        let root = std::env::temp_dir().join(format!("src-seed-publish-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let probe: std::sync::Arc<crate::smart_hosts::PairProbe> =
            std::sync::Arc::new(|_, _, _| false);
        let manager = crate::smart_hosts::SmartHostsRuntime::new(probe);
        assert!(ensure_seed_src(&root, MODE_MULTI_SOURCE, &manager).unwrap());
        assert!(!manager.source_hash().is_empty());
        let domains = manager.source_domains_snapshot();
        assert!(domains.len() >= 100);
        assert!(domains.contains(&"chatgpt.com".to_owned()));
        let state = load_state(&root);
        assert_eq!(state.last_src_update_epoch_seconds, 0);
        assert_eq!(state.last_src_update_mode, MODE_MULTI_SOURCE);
        assert!(state.last_src_update_error.is_empty());
        assert_eq!(state.src_origin, "seed");
        assert_eq!(state.src_generation_domain_count, domains.len());
        assert_eq!(
            state.source_files.len(),
            8,
            "all enabled multi-source feeds must be seeded"
        );
        for spec in default_sources(MODE_MULTI_SOURCE) {
            let source = state
                .source_files
                .get(&spec.id)
                .expect("every enabled source has seed provenance");
            assert_eq!(source.fetch_origin, "seed");
            assert!(
                !source.content_hash.is_empty(),
                "missing seed hash for {}",
                spec.id
            );
            let path = source_snapshot_path(&root, &spec.id).unwrap();
            let bytes = read_regular_file(&path, MAX_SOURCE_FILE_BYTES).unwrap();
            assert!(
                snapshot_matches(&bytes, &source.content_hash, &spec.format),
                "invalid seed snapshot for {}",
                spec.id
            );
        }
        let seed_path = source_snapshot_path(&root, "astracat-base-hosts").unwrap();
        let seed_snapshot = read_regular_file(&seed_path, MAX_SOURCE_FILE_BYTES).unwrap();
        assert!(snapshot_matches(
            &seed_snapshot,
            &state.source_files["astracat-base-hosts"].content_hash,
            "hosts"
        ));
        assert!(!ensure_seed_src(&root, MODE_MULTI_SOURCE, &manager).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_boot_seed_publishes_russia_fancy_lists_mode_with_complete_provenance() {
        let root =
            std::env::temp_dir().join(format!("src-seed-russia-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let probe: std::sync::Arc<crate::smart_hosts::PairProbe> =
            std::sync::Arc::new(|_, _, _| false);
        let manager = crate::smart_hosts::SmartHostsRuntime::new(probe);

        assert!(ensure_seed_src(&root, MODE_RUSSIA_FANCY_LISTS, &manager).unwrap());
        let domains = manager.source_domains_snapshot();
        let specs = default_sources(MODE_RUSSIA_FANCY_LISTS)
            .into_iter()
            .filter(|spec| spec.enabled)
            .collect::<Vec<_>>();
        let state = load_state(&root);

        assert_eq!(specs.len(), 1);
        assert_eq!(state.source_files.len(), specs.len());
        assert_eq!(state.src_origin, "seed");
        assert_eq!(state.last_src_update_mode, MODE_RUSSIA_FANCY_LISTS);
        assert_eq!(state.src_generation_domain_count, domains.len());
        assert!(domains.len() >= 300);
        assert!(domains.contains(&"adobe.com".to_owned()));
        assert!(!manager.source_hash().is_empty());

        for spec in specs {
            let source = state
                .source_files
                .get(&spec.id)
                .expect("every enabled RussiaFancyLists source has seed provenance");
            assert_eq!(source.fetch_origin, "seed");
            assert_eq!(source.repository, spec.repository);
            assert_eq!(source.file_path, spec.path);
            assert!(!source.content_hash.is_empty());
            let snapshot = source_snapshot_path(&root, &spec.id).unwrap();
            let bytes = read_regular_file(&snapshot, MAX_SOURCE_FILE_BYTES).unwrap();
            assert!(snapshot_matches(&bytes, &source.content_hash, &spec.format));
            let parsed = parse_imported_domains(&bytes, &spec.format).unwrap();
            assert_eq!(parsed.len(), domains.len());
        }

        let published_status = status(&root, true, MODE_RUSSIA_FANCY_LISTS, 60);
        assert_eq!(published_status.src_origin, "seed");
        assert_eq!(published_status.src_domain_count, domains.len());
        assert_eq!(published_status.sources.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn successful_src_publish_recovers_from_lkg_and_clears_degraded_error() {
        let mut state = BuilderState {
            last_src_update_error: "upstream unavailable; LKG retained".into(),
            src_origin: "lkg".into(),
            src_generation_published_epoch_seconds: 100,
            src_generation_domain_count: 12,
            ..BuilderState::default()
        };
        state.source_files.insert(
            "source-a".into(),
            SourceState {
                source_id: "source-a".into(),
                last_error: "upstream unavailable".into(),
                ..SourceState::default()
            },
        );

        state
            .source_files
            .get_mut("source-a")
            .unwrap()
            .last_error
            .clear();
        record_published_src_generation(&mut state, MODE_MULTI_SOURCE, 27, 0, 200);

        assert_eq!(state.src_origin, "network");
        assert!(state.last_src_update_error.is_empty());
        assert_eq!(state.last_src_update_mode, MODE_MULTI_SOURCE);
        assert_eq!(state.last_src_update_epoch_seconds, 200);
        assert_eq!(state.src_generation_published_epoch_seconds, 200);
        assert_eq!(state.src_generation_domain_count, 27);
        assert!(state.source_files["source-a"].last_error.is_empty());
    }

    #[test]
    fn builder_status_reports_lkg_origin_generation_age_count_and_source_health() {
        let root = std::env::temp_dir().join(format!("src-status-lkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut specs = default_sources(MODE_MULTI_SOURCE);
        specs[1].enabled = false;
        save_source_specs(&root, &specs).unwrap();
        let published_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(120) as i64;
        let source_id = specs[0].id.clone();
        let state = BuilderState {
            last_src_update_epoch_seconds: published_at,
            last_src_update_mode: MODE_MULTI_SOURCE.into(),
            last_src_update_error: "1 source failed; LKG retained".into(),
            src_origin: "lkg".into(),
            src_generation_published_epoch_seconds: published_at,
            src_generation_domain_count: 42,
            domain_sources: BTreeMap::from([("kept.example".into(), vec![source_id.clone()])]),
            source_files: BTreeMap::from([
                (
                    source_id.clone(),
                    SourceState {
                        source_id: source_id.clone(),
                        last_error: "upstream unavailable; using LKG".into(),
                        fetch_origin: "seed".into(),
                        ..SourceState::default()
                    },
                ),
                (
                    specs[1].id.clone(),
                    SourceState {
                        source_id: specs[1].id.clone(),
                        last_error: "disabled feed has stale error".into(),
                        ..SourceState::default()
                    },
                ),
            ]),
            ..BuilderState::default()
        };
        save_state(&root, &state).unwrap();

        let reported = status(&root, true, MODE_MULTI_SOURCE, 60);
        assert_eq!(reported.src_origin, "lkg");
        assert!(reported.src_generation_age_seconds >= 120);
        assert_eq!(reported.src_domain_count, 42);
        assert_eq!(reported.source_count, 7);
        assert_eq!(
            reported.source_errors, 1,
            "disabled source errors must not degrade active SRC health"
        );
        assert_eq!(reported.last_src_update_error, state.last_src_update_error);
        let source = reported
            .sources
            .iter()
            .find(|source| source.source_id == source_id)
            .unwrap();
        assert_eq!(source.last_error, "upstream unavailable; using LKG");
        assert_eq!(source.fetch_origin, "seed");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_src_seeds_are_valid_for_both_supported_modes() {
        let multi = include_bytes!("seed-src-multi-source-hosts.txt");
        let russia = include_bytes!("seed-src-russiafancylists-hosts.txt");
        let multi_domains = parse_imported_domains(multi, "hosts").unwrap();
        let russia_domains = parse_imported_domains(russia, "hosts").unwrap();
        assert!(multi_domains.len() >= 100);
        assert!(russia_domains.len() >= 300);
        assert!(multi_domains.contains(&"chatgpt.com".to_owned()));
        assert!(russia_domains.contains(&"adobe.com".to_owned()));
        assert_eq!(
            default_sources(MODE_MULTI_SOURCE)
                .iter()
                .find(|source| source.id == "astracat-base-hosts")
                .unwrap()
                .default_branch,
            "main"
        );
    }

    #[test]
    fn default_modes_have_exact_upstream_specs_and_poll_bounds() {
        assert_eq!(default_sources(MODE_MULTI_SOURCE).len(), 8);
        assert_eq!(default_sources(MODE_RUSSIA_FANCY_LISTS).len(), 1);
        assert_eq!(
            default_sources(MODE_RUSSIA_FANCY_LISTS)[0].repository,
            "Noktomezo/RussiaFancyLists"
        );
        assert_eq!(normalize_poll_interval(0), 60);
        assert_eq!(normalize_poll_interval(1), 60);
        assert_eq!(normalize_poll_interval(30), 30);
        assert_eq!(normalize_poll_interval(45), 45);
        assert_eq!(normalize_poll_interval(60), 60);
        assert_eq!(normalize_poll_interval(90), 60);
        assert!(!valid_mode("unknown"));
    }

    #[test]
    fn hosts_importer_uses_domains_only_and_ignores_source_ip_values() {
        let input = b"# comments\n1.2.3.4 alpha.example beta.example\n0.0.0.0 sink.example\n[2001:db8::1] v6.example\nbare.example other.example\n";
        let domains = parse_imported_domains(input, "hosts").unwrap();
        assert_eq!(
            domains,
            vec![
                "alpha.example",
                "bare.example",
                "beta.example",
                "other.example",
                "sink.example",
                "v6.example"
            ]
        );
    }

    #[test]
    fn domains_importer_normalizes_wildcards_comments_and_localhost_filters() {
        let input = b"*.Example.COM.\n+.sub.example.com\n.example.net\nlocalhost\nx.localhost\nbroadcasthost\n192.0.2.1\n# ignored\n// ignored too\n";
        let domains = parse_imported_domains(input, "domains").unwrap();
        assert_eq!(
            domains,
            vec!["example.com", "example.net", "sub.example.com"]
        );
    }

    #[test]
    fn json_importer_accepts_domain_arrays_and_single_domain_strings() {
        let input = br#"[{"name":"group-a","domains":["alpha.example","*.beta.example"]},{"domains":"gamma.example"}]"#;
        let domains = parse_imported_domains(input, "json").unwrap();
        assert_eq!(
            domains,
            vec!["alpha.example", "beta.example", "gamma.example"]
        );
    }

    #[test]
    fn parser_rejects_oversize_files_lines_and_empty_catalogues() {
        assert!(parse_imported_domains(b"# empty\n", "hosts").is_err());
        let line = vec![b'a'; (64 << 10) + 1];
        assert!(parse_imported_domains(&line, "domains").is_err());
        assert!(parse_imported_domains(&vec![b'x'; MAX_SOURCE_FILE_BYTES + 1], "domains").is_err());
    }

    #[test]
    fn default_catalog_enables_suffix_only_for_root_domain_feed() {
        let sources = default_sources(MODE_MULTI_SOURCE);
        assert_eq!(
            sources
                .iter()
                .find(|source| source.id == "immalware-root-domains")
                .unwrap()
                .match_mode,
            "suffix"
        );
        assert!(
            sources
                .iter()
                .filter(|source| source.id != "immalware-root-domains")
                .all(|source| source.match_mode == "exact")
        );
    }

    #[test]
    fn suffix_mode_marks_roots_without_expanding_candidate_domains() {
        let mut suffix_spec = default_sources(MODE_MULTI_SOURCE)[0].clone();
        suffix_spec.match_mode = "suffix".into();
        let domains = parse_imported_domains(b"example.com\n*.wild.example\n", "domains").unwrap();
        let mut domain_sources = BTreeMap::<String, BTreeSet<String>>::new();
        for domain in domains {
            domain_sources
                .entry(domain)
                .or_default()
                .insert(suffix_spec.id.clone());
        }
        let suffix_ids = BTreeSet::from([suffix_spec.id.as_str()]);
        let suffixes = domain_sources
            .iter()
            .filter(|(_, ids)| ids.iter().any(|id| suffix_ids.contains(id.as_str())))
            .map(|(domain, _)| domain.clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            suffixes,
            BTreeSet::from(["example.com".to_owned(), "wild.example".to_owned()])
        );
        assert_eq!(
            domain_sources.len(),
            2,
            "subdomains must not be synthesized into prewarm domains"
        );
    }

    #[test]
    fn unavailable_source_domains_are_retained_with_provenance() {
        let spec = default_sources(MODE_MULTI_SOURCE)[0].clone();
        let mut current = BTreeMap::new();
        let previous = BTreeMap::from([("alpha.example".into(), vec![spec.id.clone()])]);
        let restored = restore_unavailable_domains(
            &mut current,
            &previous,
            std::slice::from_ref(&spec),
            &BTreeSet::new(),
        );
        assert_eq!(restored[&spec.id], 1);
        assert!(current["alpha.example"].contains(&spec.id));
        let parsed = BTreeSet::from([spec.id.clone()]);
        let mut current = BTreeMap::new();
        assert!(restore_unavailable_domains(&mut current, &previous, &[spec], &parsed).is_empty());
    }

    #[test]
    fn source_serialization_preserves_empty_membership_with_sink_sentinel() {
        let catalog = BTreeMap::from([
            (
                "alpha.example".into(),
                vec!["1.1.1.1".into(), "8.8.8.8".into()],
            ),
            ("empty.example".into(), Vec::new()),
        ]);
        assert_eq!(
            String::from_utf8(serialize_src(&[
                "alpha.example".into(),
                "empty.example".into()
            ]))
            .unwrap(),
            "alpha.example\nempty.example\n",
        );
        assert_eq!(
            String::from_utf8(serialize_smartdns_list(&catalog)).unwrap(),
            "1.1.1.1 alpha.example\n8.8.8.8 alpha.example\n0.0.0.0 empty.example\n",
        );
    }

    #[test]
    fn prewarm_fingerprint_tracks_src_generation_and_resolver_pins() {
        let first_resolvers = BTreeMap::from([("resolver-a".into(), "1.1.1.1".into())]);
        let second_resolvers = BTreeMap::from([("resolver-a".into(), "8.8.8.8".into())]);
        let baseline = prewarm_fingerprint("src-generation-a", &first_resolvers);
        assert_ne!(
            baseline,
            prewarm_fingerprint("src-generation-b", &first_resolvers),
            "a newly published SRC generation must trigger a SmartDNS prewarm"
        );
        assert_ne!(
            baseline,
            prewarm_fingerprint("src-generation-a", &second_resolvers),
            "a changed ActiveDoH resolver pin must trigger a SmartDNS prewarm"
        );
    }

    #[test]
    fn resolver_ip_requires_matching_successful_endpoint_probe() {
        let now = SystemTime::now();
        let mut candidate = crate::active_doh_selector::Candidate {
            server_id: "resolver".into(),
            url: "https://resolver.example/dns-query".into(),
            hostname: "resolver.example".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec![],
            endpoint_probes: vec![crate::active_doh_selector::EndpointProbe {
                ip: "1.1.1.1".into(),
                success: true,
                duration: Duration::from_millis(2),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some("1.1.1.1".into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        assert_eq!(resolver_ipv4(&candidate).as_deref(), Some("1.1.1.1"));
        candidate.endpoint_probes[0].success = false;
        assert!(resolver_ipv4(&candidate).is_none());
    }

    #[test]
    fn admitted_resolver_pool_keeps_selected_and_only_required_healthy_fallbacks() {
        use crate::active_doh_selector::{Candidate, EndpointProbe, ProbeResult};
        let now = SystemTime::now();
        let make = |id: &str, ip: &str| Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec![ip.into()],
            ipv6: Vec::new(),
            endpoint_probes: vec![EndpointProbe {
                ip: ip.into(),
                success: true,
                duration: Duration::from_millis(5),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some(ip.into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 4,
        };
        let selected = make("selected", "1.1.1.1");
        let healthy = make("healthy", "8.8.8.8");
        let failed = make("failed", "9.9.9.9");
        let no_required = make("no-required", "4.2.2.2");
        let pool = ResolverPool {
            selected: Some(selected),
            candidates: vec![healthy.clone(), failed, no_required],
            probe_results: vec![
                ProbeResult {
                    server_id: "healthy".into(),
                    domain: "a.example".into(),
                    success: true,
                    required: true,
                    checked_at: now,
                    duration: Duration::from_millis(3),
                    addresses: Vec::new(),
                    dns_ok: true,
                    http_checked: true,
                    http_ok: true,
                    http_status: Some(200),
                    error: String::new(),
                },
                ProbeResult {
                    server_id: "failed".into(),
                    domain: "a.example".into(),
                    success: false,
                    required: true,
                    checked_at: now,
                    duration: Duration::from_millis(4),
                    addresses: Vec::new(),
                    dns_ok: false,
                    http_checked: false,
                    http_ok: false,
                    http_status: None,
                    error: "probe failed".into(),
                },
                ProbeResult {
                    server_id: "no-required".into(),
                    domain: "a.example".into(),
                    success: true,
                    required: false,
                    checked_at: now,
                    duration: Duration::from_millis(2),
                    addresses: Vec::new(),
                    dns_ok: true,
                    http_checked: true,
                    http_ok: true,
                    http_status: Some(200),
                    error: String::new(),
                },
            ],
            selection_generation: 11,
        };
        let ids = pool
            .admitted_resolvers()
            .into_iter()
            .map(|item| item.server_id)
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["selected", "healthy"]);
        let mut changed = pool.clone();
        changed.selection_generation = 12;
        assert!(!pool.same_ready_pool(&changed));
    }

    #[test]
    fn selected_pool_requires_a_successful_ipv4_probe_not_just_dns_resolution() {
        use crate::active_doh_selector::{Candidate, EndpointProbe};
        let now = SystemTime::now();
        let mut candidate = Candidate {
            server_id: "selected".into(),
            url: "https://resolver.example/dns-query".into(),
            hostname: "resolver.example".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec!["2606:4700:4700::1111".into()],
            endpoint_probes: vec![
                EndpointProbe {
                    ip: "1.1.1.1".into(),
                    success: false,
                    duration: Duration::from_millis(10),
                    source: "dns".into(),
                    error: None,
                },
                EndpointProbe {
                    ip: "2606:4700:4700::1111".into(),
                    success: true,
                    duration: Duration::from_millis(5),
                    source: "dns".into(),
                    error: None,
                },
            ],
            selected_endpoint_ip: Some("2606:4700:4700::1111".into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        assert!(
            ResolverPool {
                selected: Some(candidate.clone()),
                ..ResolverPool::default()
            }
            .admitted_resolvers()
            .is_empty()
        );
        candidate.endpoint_probes[0].success = true;
        candidate.selected_endpoint_ip = Some("1.1.1.1".into());
        let admitted = ResolverPool {
            selected: Some(candidate),
            ..ResolverPool::default()
        }
        .admitted_resolvers();
        assert_eq!(admitted.len(), 1);
        assert_eq!(resolver_ipv4(&admitted[0]).as_deref(), Some("1.1.1.1"));
    }

    #[test]
    fn raw_github_path_encoding_and_source_file_ids_are_restricted() {
        assert_eq!(
            percent_encode("lists/domains with space.txt"),
            "lists%2Fdomains%20with%20space.txt"
        );
        let dir = Path::new("/tmp/builder-data");
        assert!(source_snapshot_path(dir, "safe-source-1").is_ok());
        assert!(source_snapshot_path(dir, "../escape").is_err());
    }

    #[test]
    fn catalog_candidate_filter_never_serializes_private_or_duplicate_ipv4() {
        let domains = vec!["alpha.example".to_owned(), "empty.example".to_owned()];
        let candidates = BTreeMap::from([(
            "alpha.example".into(),
            vec![
                "1.1.1.1".into(),
                "10.0.0.1".into(),
                "1.1.1.1".into(),
                "8.8.8.8".into(),
            ],
        )]);
        let catalog = catalog_candidates(&domains, &candidates);
        assert_eq!(catalog["alpha.example"], vec!["1.1.1.1", "8.8.8.8"]);
        assert!(catalog["empty.example"].is_empty());
        let ranked = BTreeMap::from([(
            "ranked.example".into(),
            vec!["8.8.8.8".into(), "1.1.1.1".into()],
        )]);
        assert_eq!(
            catalog_candidates(&["ranked.example".into()], &ranked)["ranked.example"],
            vec!["8.8.8.8", "1.1.1.1"],
            "catalog serialization must preserve measured-latency order instead of lexically sorting IPs",
        );
    }

    #[test]
    fn builder_rejects_dns_response_when_connected_peer_differs_from_pinned_endpoint() {
        use crate::active_doh_selector::{Candidate, EndpointProbe};
        use std::sync::atomic::AtomicBool;

        let now = SystemTime::now();
        let candidate = Candidate {
            server_id: "peer-check".into(),
            url: "https://peer-check.example/dns-query".into(),
            hostname: "peer-check.example".into(),
            ipv4: vec!["8.8.8.8".into()],
            ipv6: Vec::new(),
            endpoint_probes: vec![EndpointProbe {
                ip: "8.8.8.8".into(),
                success: true,
                duration: Duration::from_millis(10),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some("8.8.8.8".into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        let stop = AtomicBool::new(false);
        let https_called = AtomicBool::new(false);
        let result = lookup_domain_via_resolver_with(
            "ready.example",
            &candidate,
            std::time::Instant::now(),
            &stop,
            |_candidate, _endpoint_ip, _query, _timeout| {
                Some((vec![0; 12], "1.1.1.1".parse::<std::net::IpAddr>().unwrap()))
            },
            |_, _, _, _| {
                https_called.store(true, std::sync::atomic::Ordering::Relaxed);
                Some((200, Vec::new(), None))
            },
        );

        assert!(result.is_none());
        assert!(
            !https_called.load(std::sync::atomic::Ordering::Relaxed),
            "Builder must reject an unexpected connected peer before probing the site IP"
        );
    }

    #[test]
    fn builder_rejects_candidate_when_its_tls_probe_fails_even_if_website_a_is_available() {
        use crate::active_doh_selector::{Candidate, EndpointProbe};
        use std::sync::atomic::AtomicBool;

        let now = SystemTime::now();
        let candidate = Candidate {
            server_id: "candidate-tls-failure".into(),
            url: "https://resolver.example/dns-query".into(),
            hostname: "resolver.example".into(),
            ipv4: vec!["8.8.8.8".into()],
            ipv6: Vec::new(),
            endpoint_probes: vec![EndpointProbe {
                ip: "8.8.8.8".into(),
                success: true,
                duration: Duration::from_millis(1),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some("8.8.8.8".into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        assert_eq!(resolver_ipv4(&candidate).as_deref(), Some("8.8.8.8"));
        let stop = AtomicBool::new(false);
        let https_peer = std::sync::Mutex::new(None);
        let result = lookup_domain_via_resolver_with(
            "ready.example",
            &candidate,
            std::time::Instant::now(),
            &stop,
            |_candidate, endpoint_ip, query, _timeout| {
                let mut response = query.to_vec();
                response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                response.extend_from_slice(&120u32.to_be_bytes());
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&[93, 184, 216, 34]);
                Some((response, std::net::IpAddr::V4(endpoint_ip)))
            },
            |_url, _domain, target_ip, _timeout| {
                *https_peer.lock().unwrap() = Some(target_ip);
                // Simulate TLS/SAN failure on the returned candidate IP.
                None
            },
        );

        assert!(
            result.is_none(),
            "failed candidate TLS must reject publication"
        );
        assert_eq!(
            *https_peer.lock().unwrap(),
            Some("8.8.8.8".parse().unwrap()),
            "Builder must probe the candidate IP, not the successful website A record",
        );
    }

    #[test]
    fn builder_prewarms_positive_candidates_and_publishes_pinned_endpoint_ips() {
        use crate::active_doh_selector::{Candidate, EndpointProbe};
        use crate::smart_hosts::{PairProbe, SmartHostsRuntime};
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};

        let now = SystemTime::now();
        let make_resolver = |id: &str, endpoint_ip: &str| Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec![endpoint_ip.into()],
            ipv6: Vec::new(),
            endpoint_probes: vec![EndpointProbe {
                ip: endpoint_ip.into(),
                success: true,
                duration: Duration::from_millis(1),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some(endpoint_ip.into()),
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 7,
        };
        let resolvers = vec![
            make_resolver("selected", "8.8.8.8"),
            make_resolver("fallback", "1.1.1.1"),
        ];
        let domains = vec!["cold.example".to_owned(), "ready.example".to_owned()];
        let stop = AtomicBool::new(false);
        fn test_dns_a_response(query: &[u8], address: Ipv4Addr) -> Vec<u8> {
            let mut response = query.to_vec();
            response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            response.extend_from_slice(&120u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&address.octets());
            response
        }

        let data_dir = std::env::temp_dir().join(format!(
            "rust-builder-publish-{}-{}",
            std::process::id(),
            now.duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        ));
        fs::create_dir_all(&data_dir).unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| false);
        let manager = SmartHostsRuntime::new(probe);
        let peer_ips = Arc::new(Mutex::new(BTreeSet::new()));
        let https_targets = Arc::new(Mutex::new(BTreeSet::new()));
        // The DNS response carries a site A record, but HTTPS validation
        // must pin to the exact DoH peer IPv4 that Builder will publish.
        // The original domain remains the TLS hostname/SNI and HTTP Host.
        let peer_ips_for_lookup = Arc::clone(&peer_ips);
        let https_targets_for_lookup = Arc::clone(&https_targets);
        let lookup = move |domain: &str,
                           candidate: &Candidate,
                           started: std::time::Instant,
                           stop: &AtomicBool| {
            let peer_ips = Arc::clone(&peer_ips_for_lookup);
            let https_targets = Arc::clone(&https_targets_for_lookup);
            lookup_domain_via_resolver_with(
                domain,
                candidate,
                started,
                stop,
                move |candidate, endpoint_ip, query, _timeout| {
                    let peer_ip = std::net::IpAddr::V4(endpoint_ip);
                    peer_ips
                        .lock()
                        .unwrap()
                        .insert((candidate.server_id.clone(), peer_ip.to_string()));
                    let website_ip = if candidate.server_id == "selected" {
                        "93.184.216.34"
                    } else {
                        "142.250.72.14"
                    };
                    Some((
                        test_dns_a_response(query, website_ip.parse().unwrap()),
                        peer_ip,
                    ))
                },
                move |url, host, target_ip, _timeout| {
                    https_targets
                        .lock()
                        .unwrap()
                        .insert((host.to_owned(), target_ip.to_string()));
                    (host == "ready.example" && url == "https://ready.example/").then_some((
                        200,
                        Vec::new(),
                        None,
                    ))
                },
            )
        };
        let provenance = domains
            .iter()
            .map(|domain| (domain.clone(), vec!["test-source".to_owned()]))
            .collect::<BTreeMap<_, _>>();
        manager
            .publish_src_snapshot(&data_dir, &serialize_src(&domains), &provenance)
            .unwrap();
        manager.reload(&data_dir, true).unwrap();
        let source_hash = manager.source_hash();
        let PrewarmPublication {
            list_changed: published,
            catalog,
            checked_pairs,
        } = prewarm_and_publish_with(
            &data_dir,
            &manager,
            &domains,
            &source_hash,
            &resolvers,
            std::time::Instant::now(),
            &stop,
            || Ok(()),
            lookup,
        )
        .unwrap();
        assert!(
            published,
            "positive Builder output should publish a new Source"
        );
        assert_eq!(
            checked_pairs, 4,
            "every domain must be checked against both admitted resolvers"
        );
        let mut discovered_ips = catalog.get("ready.example").cloned().unwrap_or_default();
        discovered_ips.sort();
        assert_eq!(
            discovered_ips,
            vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()]
        );
        assert_eq!(catalog.get("cold.example").unwrap(), &Vec::<String>::new());
        assert_eq!(
            *peer_ips.lock().unwrap(),
            BTreeSet::from([
                ("selected".to_owned(), "8.8.8.8".to_owned()),
                ("fallback".to_owned(), "1.1.1.1".to_owned()),
            ]),
            "captured DoH peer addresses must be endpoint IPs",
        );
        assert_eq!(
            *https_targets.lock().unwrap(),
            BTreeSet::from([
                ("ready.example".to_owned(), "8.8.8.8".to_owned()),
                ("ready.example".to_owned(), "1.1.1.1".to_owned()),
                ("cold.example".to_owned(), "8.8.8.8".to_owned()),
                ("cold.example".to_owned(), "1.1.1.1".to_owned()),
            ]),
            "pinned HTTPS must validate the exact published DoH peer IP with the requested hostname",
        );

        let mut catalog_ips = catalog.get("ready.example").unwrap().clone();
        catalog_ips.sort();
        assert_eq!(catalog_ips, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(catalog.get("cold.example").unwrap(), &Vec::<String>::new());
        assert_eq!(manager.status().source_domains, 2);
        assert_eq!(manager.status().source_ipv4_candidates, 2);
        assert_eq!(
            manager.status().cache_ipv4,
            0,
            "Builder publication must not eagerly populate AUTO-CACHE"
        );
        assert_eq!(
            manager.domains_without_candidates(),
            2,
            "unverified Runtime Cache is empty immediately after publication"
        );

        let src =
            String::from_utf8(fs::read(data_dir.join("smart-hosts-src.txt")).unwrap()).unwrap();
        let list =
            String::from_utf8(fs::read(data_dir.join("smartdns-list.txt")).unwrap()).unwrap();
        assert!(src.contains("cold.example\n"));
        assert!(src.contains("ready.example\n"));
        assert!(!src.contains("0.0.0.0") && !src.contains("8.8.8.8") && !src.contains("1.1.1.1"));
        assert!(list.contains("0.0.0.0 cold.example\n"));
        assert!(list.contains("8.8.8.8 ready.example\n"));
        assert!(list.contains("1.1.1.1 ready.example\n"));
        assert!(
            !list.contains("93.184.216.34") && !list.contains("142.250.72.14"),
            "website A records leaked into the published SmartDNS list"
        );
        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn source_snapshot_io_rejects_a_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("builder-parent-{}", std::process::id()));
        let target = root.join("target");
        let alias = root.join(SOURCES_DIR);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&target).unwrap();
        symlink(&target, &alias).unwrap();
        let path = alias.join("evil.txt");
        assert!(atomic_write(&path, b"unsafe", 1024).is_err());
        assert!(read_regular_file(&path, 1024).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_go_builder_checkpoint_without_last_build_mode_still_loads() {
        let bytes = br#"{
            "source_commits": {},
            "source_files": {},
            "last_build_fingerprint": "old-fingerprint",
            "last_build_at": "2026-12-10T00:00:00Z",
            "domain_sources": {},
            "cache_population_version": 1
        }"#;
        let state = parse_state(bytes).unwrap();
        assert_eq!(state.last_build_fingerprint, "old-fingerprint");
        assert_eq!(state.last_build_mode, "");
        let dir =
            std::env::temp_dir().join(format!("builder-legacy-checkpoint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(STATE_FILE), bytes).unwrap();
        assert_eq!(load_state_detailed(&dir).1, "legacy_compatible");
        fs::remove_dir_all(dir).unwrap();
        // Legacy Go fingerprints were based on source commits rather than the
        // published SRC generation, so rebuild once under the new fingerprint.
        assert!(needs_build(
            &PrewarmState {
                last_build_fingerprint: state.last_build_fingerprint.clone(),
                last_build_at: state.last_build_at.clone(),
                ..PrewarmState::default()
            },
            false,
            false,
            "new-src-generation-fingerprint"
        ));
    }

    #[test]
    fn prewarm_state_uses_its_own_checkpoint_and_migrates_legacy_once() {
        let dir =
            std::env::temp_dir().join(format!("builder-prewarm-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let legacy = br#"{
            "source_commits": {},
            "source_files": {},
            "last_build_fingerprint": "legacy-fingerprint",
            "last_build_at": "2026-12-10T00:00:00Z",
            "last_build_mode": "multi-source",
            "domain_sources": {},
            "cache_population_version": 1
        }"#;
        fs::write(dir.join(STATE_FILE), legacy).unwrap();
        assert_eq!(
            load_prewarm_state(&dir),
            PrewarmState {
                last_build_fingerprint: "legacy-fingerprint".into(),
                last_build_at: "2026-12-10T00:00:00Z".into(),
                ..PrewarmState::default()
            }
        );

        let state = PrewarmState {
            last_build_fingerprint: "published-src-generation".into(),
            last_build_at: "2026-12-17T00:00:00Z".into(),
            last_attempt_at: "2026-12-17T00:01:00Z".into(),
            last_error: "transient failure".into(),
            last_domain_count: 12,
            last_candidate_domain_count: 9,
            last_checked_pairs: 24,
            last_resolver_count: 2,
        };
        save_prewarm_state(&dir, &state).unwrap();
        let checkpoint = fs::read_to_string(dir.join(PREWARM_STATE_FILE)).unwrap();
        assert!(checkpoint.contains("last_build_fingerprint"));
        assert!(checkpoint.contains("last_build_at"));
        assert!(!checkpoint.contains("last_build_mode"));
        assert!(!checkpoint.contains("source_commits"));
        assert_eq!(load_prewarm_state(&dir), state);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_prewarm_attempt_is_persisted_without_overwriting_last_success() {
        let dir = std::env::temp_dir().join(format!(
            "builder-prewarm-failure-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let manager =
            crate::smart_hosts::SmartHostsRuntime::new(std::sync::Arc::new(|_, _, _| false));
        let src = b"alpha.example\n";
        let provenance =
            BTreeMap::from([("alpha.example".to_string(), vec!["source-a".to_string()])]);
        manager
            .publish_src_snapshot(&dir, src, &provenance)
            .unwrap();
        manager.reload(&dir, true).unwrap();
        let previous_success = PrewarmState {
            last_build_fingerprint: "last-good-generation".into(),
            last_build_at: "2026-12-18T12:00:00Z".into(),
            ..PrewarmState::default()
        };
        save_prewarm_state(&dir, &previous_success).unwrap();

        let result = run_cycle(
            &dir,
            &manager,
            ResolverPool::default(),
            ResolverPool::default,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert!(result.is_err());
        let status = load_prewarm_state(&dir);
        assert!(!status.last_attempt_at.is_empty());
        assert!(status.last_error.contains("ActiveDoH pool"));
        assert_eq!(status.last_build_at, previous_success.last_build_at);
        assert_eq!(
            status.last_build_fingerprint,
            previous_success.last_build_fingerprint
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prewarm_rebuild_triggers_on_schedule_incomplete_or_fingerprint_change() {
        let state = PrewarmState {
            last_build_fingerprint: "same-fingerprint".into(),
            last_build_at: "2026-12-10T00:01:00Z".into(),
            ..PrewarmState::default()
        };
        assert!(!needs_build(&state, false, false, "same-fingerprint"));
        assert!(needs_build(&state, true, false, "same-fingerprint"));
        assert!(needs_build(&state, false, true, "same-fingerprint"));
        assert!(needs_build(
            &state,
            false,
            false,
            "changed-src-or-resolver-fingerprint"
        ));
    }

    #[test]
    fn checkpoint_state_round_trips_go_json_fields() {
        let state = BuilderState {
            source_commits: BTreeMap::from([("source-a".into(), "abc123".into())]),
            source_files: BTreeMap::from([(
                "source-a".into(),
                SourceState {
                    source_id: "source-a".into(),
                    repository: "owner/repo".into(),
                    file_path: "hosts.txt".into(),
                    last_commit_sha: "abc123".into(),
                    content_hash: "0123".into(),
                    etag: "\"checkpoint-etag\"".into(),
                    last_successful_fetch: "2026-12-10T00:00:00Z".into(),
                    last_checked_at: "2026-12-10T00:01:00Z".into(),
                    last_error: String::new(),
                    fetch_origin: "raw-branch".into(),
                },
            )]),
            last_build_fingerprint: "fingerprint".into(),
            last_build_at: "2026-12-10T00:01:00Z".into(),
            last_build_mode: MODE_MULTI_SOURCE.into(),
            last_src_update_epoch_seconds: 1_797_000_000,
            last_src_update_mode: MODE_MULTI_SOURCE.into(),
            last_src_update_error: String::new(),
            src_origin: "network".into(),
            src_generation_published_epoch_seconds: 1_797_000_000,
            src_generation_domain_count: 1,
            domain_sources: BTreeMap::from([("alpha.example".into(), vec!["source-a".into()])]),
            cache_population_version: 1,
        };
        let dir = std::env::temp_dir().join(format!("builder-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        save_state(&dir, &state).unwrap();
        assert_eq!(load_state(&dir), state);
        fs::remove_dir_all(dir).unwrap();
    }
}
