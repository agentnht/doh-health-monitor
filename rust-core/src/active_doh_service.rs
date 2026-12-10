//! Long-lived ActiveDoH service adapter.
//!
//! Loads the Go-compatible config/source snapshot, builds per-domain probe
//! targets, and connects the recurring retry scheduler to complete selection
//! cycles. The executable entrypoint does not start this service yet.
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
use crate::config_sources::LocalHost;
use crate::local_hosts;
use std::collections::BTreeMap;
use std::path::Path;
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
}

struct SharedResolver {
    snapshot: RwLock<ResolverSnapshot>,
    timeout: Duration,
    cache: DnsCache,
    cache_limits: CacheLimits,
    cache_stale_window: Duration,
    cache_min_ttl: u32,
    cache_max_ttl: u32,
    cache_negative_ttl: u32,
    local_hosts: BTreeMap<String, LocalHost>,
}

fn cached_response(resolver: &SharedResolver, key: Option<&str>, request_id: u16) -> Option<Vec<u8>> {
    if !resolver.cache_limits.enabled { return None; }
    resolver.cache.get(key?, request_id, resolver.cache_stale_window)
}

fn store_response(resolver: &SharedResolver, key: Option<&str>, response: &[u8]) {
    if !resolver.cache_limits.enabled { return; }
    let Some(key) = key else { return; };
    let mut packet = response.to_vec();
    if prepare_dns_response_for_cache_with_policy(
        &mut packet,
        resolver.cache_min_ttl,
        resolver.cache_max_ttl,
        resolver.cache_negative_ttl,
    ) && let Some(ttl) = minimum_response_ttl(&packet) {
        let _ = resolver.cache.store_with_ttl(
            key,
            &packet,
            Duration::from_secs(ttl as u64),
            resolver.cache_limits,
        );
    }
}

fn stale_response(resolver: &SharedResolver, key: Option<&str>, request_id: u16) -> Option<Vec<u8>> {
    if !resolver.cache_limits.enabled { return None; }
    resolver.cache.get_stale(key?, request_id, resolver.cache_stale_window)
}

pub struct ActiveDohService {
    config: Config,
    endpoints: Vec<UpstreamEndpoint>,
    bootstrap_resolvers: Vec<std::net::SocketAddr>,
    targets: Vec<ProbeTarget>,
    selector: Selector,
    config_generation: u64,
    resolver: Arc<SharedResolver>,
}

impl ActiveDohService {
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let (config, doh_urls) = Config::load_directory(data_dir)?;
        Self::from_snapshot(config, doh_urls)
    }

    pub fn from_snapshot(config: Config, doh_urls: BTreeMap<String, String>) -> Result<Self, String> {
        config.validate()?;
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
        let doh_timeout = config.doh_timeout();
        let bootstrap_resolvers = config.bootstrap_sockets();
        let cache_limits = CacheLimits { enabled: config.cache.enabled, max_entries: config.cache.max_entries, max_bytes: config.cache.max_bytes };
        let cache_stale_window = Duration::from_secs(config.cache.stale_ttl_seconds);
        let cache_min_ttl = config.cache.min_ttl_seconds.max(1).min(u32::MAX as u64) as u32;
        let cache_max_ttl = config.cache.max_ttl_seconds.min(u32::MAX as u64) as u32;
        let cache_negative_ttl = config.cache.negative_ttl_seconds.min(u32::MAX as u64) as u32;
        let local_hosts = config.local_hosts.clone();
        Ok(Self {
            bootstrap_resolvers,
            config,
            endpoints,
            targets,
            selector: Selector::new(Policy::default()),
            config_generation: 1,
            resolver: Arc::new(SharedResolver { snapshot: RwLock::new(ResolverSnapshot::default()), timeout: doh_timeout, cache: DnsCache::default(), cache_limits, cache_stale_window, cache_min_ttl, cache_max_ttl, cache_negative_ttl, local_hosts }),
        })
    }

    pub fn config(&self) -> &Config { &self.config }

    /// Build a thread-safe DNS handler. It reads a published selection snapshot
    /// and never holds the selector lock while performing network I/O.
    pub fn dns_handler(&self) -> Arc<DnsHandler> {
        let resolver = Arc::clone(&self.resolver);
        Arc::new(move |query: &[u8]| {
            if let Some(response) = local_hosts::response(query, &resolver.local_hosts) {
                return response;
            }
            let key = cache_key(query);
            let request_id = query.get(..2).and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_be_bytes).unwrap_or_default();
            if let Some(cached) = cached_response(&resolver, key.as_deref(), request_id) {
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
                        &candidate.url, ip, query, resolver.timeout,
                    ) else { continue };
                    if response.get(3).is_some_and(|flags| flags & 0x0f == 2) {
                        continue;
                    }
                    store_response(&resolver, key.as_deref(), &response);
                    return response;
                }
            }
            if let Some(stale) = stale_response(&resolver, key.as_deref(), request_id) {
                return stale;
            }
            dns_server::servfail_response(query)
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
        let mut service = self;
        ProbeSchedule::default().run(wake_or_stop, || {
            service.run_cycle(SystemTime::now())
                .is_ok_and(|cycle| cycle.selection.is_some())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            &key, &response, Duration::from_secs(30), service.resolver.cache_limits,
        ));
        let handler = service.dns_handler();
        let answer = handler(&query);
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[answer.len() - 4..], &[1, 1, 1, 1]);

        assert!(service.resolver.cache.store_with_ttl(
            &key, &response, Duration::from_millis(10), service.resolver.cache_limits,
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
    fn rejects_a_snapshot_without_any_provider_endpoint() {
        let config = Config::default_config();
        assert!(ActiveDohService::from_snapshot(config, BTreeMap::new()).is_err());
    }
}
