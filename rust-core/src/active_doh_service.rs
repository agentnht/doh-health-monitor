//! Long-lived ActiveDoH service adapter.
//!
//! Loads the Go-compatible config/source snapshot, builds per-domain probe
//! targets, and connects the recurring retry scheduler to complete selection
//! cycles. The experimental `--run` entrypoint starts this service alongside DNS listeners.
use crate::active_doh_candidates::UpstreamEndpoint;
use crate::active_doh_cycle::{run_selection_cycle, SelectionCycle, SelectionCycleError};
use crate::active_doh_probe::ProbePlan;
use crate::active_doh_probe_runner::ProbeTarget;
use crate::active_doh_runtime::ProbeSchedule;
use crate::active_doh_selector::{Candidate, Policy, Selector};
use crate::doh_client;
use crate::dns_cache::{cache_key, minimum_response_ttl, prepare_dns_response_for_cache_with_policy};
use crate::dns_cache_store::{CacheLimits, DnsCache};
use crate::dns_server::{self, DnsHandler};
use crate::config::Config;
use crate::local_hosts;
use crate::http_server::StatusHandler;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, RwLock};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(9);
pub const DEFAULT_PROBE_WORKERS: usize = 6;

#[derive(Clone, Default)]
struct ResolverSnapshot {
    selected: Option<Candidate>,
    fallbacks: Vec<Candidate>,
    score: usize,
    check_count: usize,
    latency_ms: u64,
}

#[derive(Clone)]
struct ResolverSettings {
    timeout: Duration,
    cache_limits: CacheLimits,
    cache_stale_window: Duration,
    cache_min_ttl: u32,
    cache_max_ttl: u32,
    cache_negative_ttl: u32,
    local_hosts: BTreeMap<String, crate::config_sources::LocalHost>,
    smartdns_enabled: bool,
    smart_hosts_enabled: bool,
    ipv6_enabled: bool,
    dns_listen_udp: String,
    dns_listen_tcp: String,
    http_listen: String,
    gemini_enabled: bool,
}

impl ResolverSettings {
    fn from_config(config: &Config) -> Self {
        Self {
            timeout: config.doh_timeout(),
            cache_limits: CacheLimits {
                enabled: config.cache.enabled,
                max_entries: config.cache.max_entries,
                max_bytes: config.cache.max_bytes,
            },
            cache_stale_window: Duration::from_secs(config.cache.stale_ttl_seconds),
            cache_min_ttl: config.cache.min_ttl_seconds.max(1).min(u32::MAX as u64) as u32,
            cache_max_ttl: config.cache.max_ttl_seconds.min(u32::MAX as u64) as u32,
            cache_negative_ttl: config.cache.negative_ttl_seconds.min(u32::MAX as u64) as u32,
            local_hosts: config.local_hosts.clone(),
            smartdns_enabled: config.smartdns_enabled,
            smart_hosts_enabled: config.smart_hosts_enabled,
            ipv6_enabled: config.ipv6_enabled,
            dns_listen_udp: config.dns_listen_udp.to_string(),
            dns_listen_tcp: config.dns_listen_tcp.to_string(),
            http_listen: config.http_listen.to_string(),
            gemini_enabled: config.gemini_api.enabled,
        }
    }
}

struct SharedResolver {
    snapshot: RwLock<ResolverSnapshot>,
    settings: RwLock<ResolverSettings>,
    cache: DnsCache,
}

fn cached_response(resolver: &SharedResolver, settings: &ResolverSettings, key: Option<&str>, request_id: u16) -> Option<Vec<u8>> {
    if !settings.cache_limits.enabled { return None; }
    resolver.cache.get(key?, request_id, settings.cache_stale_window)
}

fn store_response(resolver: &SharedResolver, settings: &ResolverSettings, key: Option<&str>, response: &[u8]) {
    if !settings.cache_limits.enabled { return; }
    let Some(key) = key else { return; };
    let mut packet = response.to_vec();
    if prepare_dns_response_for_cache_with_policy(
        &mut packet,
        settings.cache_min_ttl,
        settings.cache_max_ttl,
        settings.cache_negative_ttl,
    ) && let Some(ttl) = minimum_response_ttl(&packet) {
        let _ = resolver.cache.store_with_ttl(
            key,
            &packet,
            Duration::from_secs(ttl as u64),
            settings.cache_limits,
        );
    }
}

fn stale_response(resolver: &SharedResolver, settings: &ResolverSettings, key: Option<&str>, request_id: u16) -> Option<Vec<u8>> {
    if !settings.cache_limits.enabled { return None; }
    resolver.cache.get_stale(key?, request_id, settings.cache_stale_window)
}

pub struct ActiveDohService {
    config: Config,
    endpoints: Vec<UpstreamEndpoint>,
    bootstrap_resolvers: Vec<std::net::SocketAddr>,
    targets: Vec<ProbeTarget>,
    selector: Selector,
    config_generation: u64,
    resolver: Arc<SharedResolver>,
    data_dir: Option<PathBuf>,
    doh_urls: BTreeMap<String, String>,
}

impl ActiveDohService {
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let (config, doh_urls) = Config::load_directory(data_dir)?;
        let mut service = Self::from_snapshot(config, doh_urls)?;
        service.data_dir = Some(data_dir.to_path_buf());
        Ok(service)
    }

    pub fn from_snapshot(config: Config, doh_urls: BTreeMap<String, String>) -> Result<Self, String> {
        config.validate()?;
        let (endpoints, targets) = build_runtime_inputs(&config, &doh_urls)?;
        let bootstrap_resolvers = config.bootstrap_sockets();
        let settings = ResolverSettings::from_config(&config);
        Ok(Self {
            bootstrap_resolvers,
            config,
            endpoints,
            targets,
            selector: Selector::new(Policy::default()),
            config_generation: 1,
            resolver: Arc::new(SharedResolver {
                snapshot: RwLock::new(ResolverSnapshot::default()),
                settings: RwLock::new(settings),
                cache: DnsCache::default(),
            }),
            data_dir: None,
            doh_urls,
        })
    }


    pub fn config(&self) -> &Config { &self.config }

    /// Build a thread-safe DNS handler. It reads a published selection snapshot
    /// and never holds the selector lock while performing network I/O.
    pub fn dns_handler(&self) -> Arc<DnsHandler> {
        let resolver = Arc::clone(&self.resolver);
        Arc::new(move |query: &[u8]| {
            let settings = resolver.settings.read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
            if let Some(response) = local_hosts::response(query, &settings.local_hosts) {
                return response;
            }
            let key = cache_key(query);
            let request_id = query.get(..2).and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_be_bytes).unwrap_or_default();
            if let Some(cached) = cached_response(&resolver, &settings, key.as_deref(), request_id) {
                return cached;
            }

            let snapshot = resolver.snapshot.read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
            let mut candidates = Vec::new();
            if let Some(selected) = snapshot.selected { candidates.push(selected); }
            candidates.extend(snapshot.fallbacks);
            for candidate in candidates {
                for raw_ip in candidate.ipv4.iter().chain(candidate.ipv6.iter()) {
                    let Ok(ip) = raw_ip.parse::<IpAddr>() else { continue };
                    let Ok(response) = doh_client::send_dns_query(
                        &candidate.url, ip, query, settings.timeout,
                    ) else { continue };
                    if response.get(3).is_some_and(|flags| flags & 0x0f == 2) {
                        continue;
                    }
                    store_response(&resolver, &settings, key.as_deref(), &response);
                    return response;
                }
            }
            if let Some(stale) = stale_response(&resolver, &settings, key.as_deref(), request_id) {
                return stale;
            }
            dns_server::servfail_response(query)
        })
    }

    /// Reload the complete configuration/source snapshot. Invalid edits are
    /// rejected without disturbing the last known-good runtime state.
    pub fn reload_from_disk(&mut self) -> Result<bool, String> {
        let Some(data_dir) = self.data_dir.clone() else { return Ok(false); };
        let (config, doh_urls) = Config::load_directory_unpersisted(&data_dir)?;
        if config.dns_listen_udp != self.config.dns_listen_udp
            || config.dns_listen_tcp != self.config.dns_listen_tcp
            || config.http_listen != self.config.http_listen
        {
            return Err("listener address changes require a process restart".into());
        }
        if config == self.config && doh_urls == self.doh_urls {
            return Ok(false);
        }
        let (endpoints, targets) = build_runtime_inputs(&config, &doh_urls)?;
        Config::persist_snapshot(&data_dir, &config)?;
        let bootstrap_resolvers = config.bootstrap_sockets();
        let settings = ResolverSettings::from_config(&config);
        self.resolver.cache.clear();
        *self.resolver.settings.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        *self.resolver.snapshot.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = ResolverSnapshot::default();
        self.config = config;
        self.doh_urls = doh_urls;
        self.endpoints = endpoints;
        self.targets = targets;
        self.bootstrap_resolvers = bootstrap_resolvers;
        self.config_generation = self.config_generation.saturating_add(1);
        Ok(true)
    }

    pub fn status_handler(&self) -> StatusHandler {
        let resolver = Arc::clone(&self.resolver);
        Arc::new(move || {
            let snapshot = resolver.snapshot.read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
            let settings = resolver.settings.read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
            let cache = resolver.cache.stats();
            let active = snapshot.selected.map(|candidate| format!(
                "\"active_doh\":{{\"type\":\"https\",\"server_id\":{},\"hostname\":{},\"ipv4\":{},\"ipv6\":{},\"generation\":{},\"score\":{},\"check_count\":{},\"latency_ms\":{}}},",
                json_quote(&candidate.server_id), json_quote(&endpoint_hostname(&candidate.url)),
                json_string_array(&candidate.ipv4), json_string_array(&candidate.ipv6),
                candidate.config_generation, snapshot.score, snapshot.check_count, snapshot.latency_ms,
            )).unwrap_or_default();
            let dns_mode = if active.is_empty() { "unavailable" } else { "endpoint_ip" };
            let cache_json = format!(
                "{{\"enabled\":{},\"entries\":{},\"max_entries\":{},\"bytes\":{},\"max_bytes\":{}}}",
                settings.cache_limits.enabled, cache.entries, settings.cache_limits.max_entries,
                cache.bytes, settings.cache_limits.max_bytes,
            );
            format!(
                concat!(
                    "{{\"id\":\"doh-health-monitor\",\"version\":{},",
                    "\"dns_udp\":{},\"dns_tcp\":{},\"dns_mode\":{},\"http\":{},\"config\":\"ok\",",
                    "\"cache\":{},{}",
                    "\"groups\":{{}},",
                    "\"smartdns\":{{\"enabled\":{},\"ipv6_enabled\":{},\"active\":false,\"last_known_good\":false,\"answer_ttl_seconds\":60}},",
                    "\"smart_hosts\":{{\"enabled\":{},\"source_domains\":0,\"source_ipv4_candidates\":0,\"cache_domains\":0,\"cache_ipv4\":0,\"probe_successes\":0,\"probe_failures\":0,\"active_operations\":0,\"active_probes\":0}},",
                    "\"gemini_api\":{},\"queries\":0,\"cache_hits\":0,\"dns_coalesced\":0,\"stale_cache_hits\":{},",
                    "\"bootstrap_extra_attempts\":0,\"hedge_wins\":0,\"dns_quality_rejections\":0,\"failures\":0,",
                    "\"active_udp\":0,\"udp_queue_depth\":0,\"udp_dropped\":0,\"active_tcp\":0,\"tcp_rejected\":0}}"
                ),
                json_quote(env!("CARGO_PKG_VERSION")),
                json_quote(&settings.dns_listen_udp), json_quote(&settings.dns_listen_tcp),
                json_quote(dns_mode), json_quote(&settings.http_listen),
                cache_json, active, settings.smartdns_enabled, settings.ipv6_enabled,
                settings.smart_hosts_enabled,
                json_quote(if settings.gemini_enabled { "enabled" } else { "disabled" }),
                cache.stale_hits,
            )
        })
    }

    pub fn targets(&self) -> &[ProbeTarget] { &self.targets }
    pub fn endpoints(&self) -> &[UpstreamEndpoint] { &self.endpoints }
    pub fn selector(&self) -> &Selector { &self.selector }

    pub fn run_cycle(&mut self, now: SystemTime) -> Result<SelectionCycle, SelectionCycleError> {
        let cycle = run_selection_cycle(
            &mut self.selector,
            &self.endpoints,
            &self.bootstrap_resolvers,
            &self.targets,
            ProbePlan::new(self.config.smartdns_enabled, self.config.ipv6_enabled),
            &[],
            DEFAULT_LOOKUP_TIMEOUT,
            DEFAULT_PROBE_TIMEOUT,
            DEFAULT_PROBE_WORKERS,
            self.config_generation,
            now,
        )?;
        let published = if let Some(selection) = &cycle.selection {
            ResolverSnapshot {
                selected: Some(selection.candidate.clone()),
                fallbacks: self.selector.healthy_fallback_candidates(&selection.candidate.server_id),
                score: selection.score,
                check_count: selection.check_count,
                latency_ms: selection.latency.as_millis().min(u64::MAX as u128) as u64,
            }
        } else {
            ResolverSnapshot::default()
        };
        *self.resolver.snapshot.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = published;
        Ok(cycle)
    }

    /// Run immediately and then follow the production retry cadence. A closed
    /// channel stops the service; sending a unit value requests an early cycle.
    pub fn run(self, wake_or_stop: Receiver<()>) {
        let service = std::cell::RefCell::new(self);
        let reload_interval = Duration::from_secs(service.borrow().config.reload_interval_seconds);
        ProbeSchedule::default().run_with_reload(
            wake_or_stop,
            reload_interval,
            || match service.borrow_mut().reload_from_disk() {
                Ok(changed) => changed,
                Err(error) => {
                    eprintln!("configuration reload rejected: {error}");
                    false
                }
            },
            || service.borrow_mut().run_cycle(SystemTime::now())
                .is_ok_and(|cycle| cycle.selection.is_some()),
        );
    }
}

fn endpoint_hostname(url: &str) -> String {
    let authority = url.strip_prefix("https://").unwrap_or(url).split('/').next().unwrap_or("");
    if authority.starts_with('[') {
        authority.split(']').next().unwrap_or("").trim_start_matches('[').to_string()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    }
}

fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(values: &[String]) -> String {
    format!("[{}]", values.iter().map(|value| json_quote(value)).collect::<Vec<_>>().join(","))
}

fn build_runtime_inputs(
    config: &Config,
    doh_urls: &BTreeMap<String, String>,
) -> Result<(Vec<UpstreamEndpoint>, Vec<ProbeTarget>), String> {
    let endpoints = config.upstreams.iter().filter_map(|upstream| {
        doh_urls.get(&upstream.id).map(|url| UpstreamEndpoint {
            server_id: upstream.id.clone(),
            url: url.clone(),
        })
    }).collect::<Vec<_>>();
    if endpoints.is_empty() {
        return Err("no configured DoH endpoints are available".into());
    }
    let group = config.groups.iter().find(|group| group.id == "google")
        .ok_or("config.json has no Google group")?;
    let targets = group.checks.iter().map(|check| ProbeTarget {
        domain: check.domain.clone(),
        qtypes: check.qtypes.clone(),
        required: check.required,
        http_url: check.http_url.clone(),
        expected_status: check.expected_status.clone(),
        verify_oidc: check.verify_oidc,
    }).collect();
    Ok((endpoints, targets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::LocalHost;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "doh-rust-active-service-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn loads_source_defined_targets_and_preserves_each_qtype_list() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        fs::write(
            dir.join("tst-domen.txt"),
            "# domain;qtypes;required;http_url;expected_status;verify_oidc\nalpha.example;AAAA;1;;;0\nbeta.example;A,HTTPS;0;;;0\n",
        ).unwrap();
        let service = ActiveDohService::load(&dir).unwrap();
        assert_eq!(service.endpoints().len(), 6);
        assert_eq!(service.targets().len(), 2);
        assert_eq!(service.targets()[0].qtypes, vec![28]);
        assert!(service.targets()[0].required);
        assert_eq!(service.targets()[1].qtypes, vec![1, 65]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dns_handler_returns_servfail_until_a_candidate_is_published() {
        let config = Config::default_config();
        let urls = config.upstreams.iter().map(|upstream| {
            (upstream.id.clone(), format!("https://{}.example/dns-query", upstream.id))
        }).collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let handler = service.dns_handler();
        let mut query = vec![0u8; 12];
        query[2] = 1;
        query[5] = 1;
        let response = handler(&query);
        assert_eq!(response.len(), 12);
        assert_eq!(response[2] & 0x80, 0x80);
        assert_eq!(response[3] & 0x0f, 2);
    }

    #[test]
    fn fresh_dns_cache_hit_restores_transaction_id_without_an_active_endpoint() {
        let config = Config::default_config();
        let urls = config.upstreams.iter().map(|upstream| {
            (upstream.id.clone(), format!("https://{}.example/dns-query", upstream.id))
        }).collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut query = vec![0xabu8, 0xcdu8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
        let key = cache_key(&query).unwrap();
        let ttl_offset = query.len() + 6;
        let mut response = query.clone();
        response[..2].copy_from_slice(&[0x12, 0x34]);
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 1, 1, 1]);
        assert!(service.resolver.cache.store_with_ttl(
            &key, &response, Duration::from_secs(30), service.resolver.settings.read().unwrap().cache_limits,
        ));
        let handler = service.dns_handler();
        let answer = handler(&query);
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[answer.len() - 4..], &[1, 1, 1, 1]);

        assert!(service.resolver.cache.store_with_ttl(
            &key, &response, Duration::from_millis(10), service.resolver.settings.read().unwrap().cache_limits,
        ));
        std::thread::sleep(Duration::from_millis(20));
        let stale = handler(&query);
        assert_eq!(&stale[..2], &[0xab, 0xcd]);
        assert_eq!(u32::from_be_bytes(stale[ttl_offset..ttl_offset + 4].try_into().unwrap()), 1);
    }

    #[test]
    fn local_hosts_are_answered_before_cache_or_upstream_resolution() {
        let mut config = Config::default_config();
        config.local_hosts.insert("manual.example".into(), LocalHost {
            ipv4: vec!["192.0.2.55".into()],
            ipv6: Vec::new(),
        });
        let urls = config.upstreams.iter().map(|upstream| {
            (upstream.id.clone(), format!("https://{}.example/dns-query", upstream.id))
        }).collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let handler = service.dns_handler();
        let mut query = vec![0x11, 0x22, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[6, b'm', b'a', b'n', b'u', b'a', b'l', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
        let answer = handler(&query);
        assert_eq!(u16::from_be_bytes(answer[6..8].try_into().unwrap()), 1);
        assert_eq!(&answer[answer.len() - 4..], &[192, 0, 2, 55]);
    }

    #[test]
    fn reload_applies_valid_source_changes_and_keeps_last_good_snapshot_on_error() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        let mut service = ActiveDohService::load(&dir).unwrap();
        let generation = service.config_generation;
        fs::write(
            dir.join("doh-servers.txt"),
            "# provider-id;https-url\ncustom;https://custom.example/dns-query\n",
        ).unwrap();
        assert!(service.reload_from_disk().unwrap());
        assert_eq!(service.endpoints().len(), 1);
        assert_eq!(service.endpoints()[0].server_id, "custom");
        assert_eq!(service.config_generation, generation + 1);

        fs::write(
            dir.join("doh-servers.txt"),
            "# provider-id;https-url\ncustom;https://custom.example/dns-query\ncustom;https://other.example/dns-query\n",
        ).unwrap();
        assert!(service.reload_from_disk().is_err());
        assert_eq!(service.endpoints().len(), 1);
        assert_eq!(service.endpoints()[0].server_id, "custom");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn listener_address_changes_require_restart_and_are_not_persisted_by_reload() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        let mut service = ActiveDohService::load(&dir).unwrap();
        let original_generation = service.config_generation;
        let config_path = dir.join("config.json");
        let raw = fs::read_to_string(&config_path).unwrap();
        let changed = raw.replace("127.0.0.1:5355", "127.0.0.1:5356");
        assert_ne!(raw, changed);
        fs::write(&config_path, &changed).unwrap();
        assert!(service.reload_from_disk().is_err());
        assert_eq!(service.config.dns_listen_udp.to_string(), "127.0.0.1:5355");
        assert_eq!(service.config_generation, original_generation);
        assert_eq!(fs::read_to_string(&config_path).unwrap(), changed);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_handler_omits_active_endpoint_until_selection_and_never_exposes_url() {
        let config = Config::default_config();
        let urls = config.upstreams.iter().map(|upstream| {
            (upstream.id.clone(), format!("https://{}.example/private/dns-query?secret=x", upstream.id))
        }).collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let status = (service.status_handler())();
        assert!(status.contains("\"dns_mode\":\"unavailable\""));
        assert!(!status.contains("\"active_doh\""));
        assert!(!status.contains("private"));
        assert!(!status.contains("secret"));
    }

    #[test]
    fn rejects_a_snapshot_without_any_provider_endpoint() {
        let config = Config::default_config();
        assert!(ActiveDohService::from_snapshot(config, BTreeMap::new()).is_err());
    }
}
