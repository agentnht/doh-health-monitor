//! Long-lived ActiveDoH service adapter.
//!
//! Loads the Go-compatible config/source snapshot, builds per-domain probe
//! targets, and connects the recurring retry scheduler to complete selection
//! cycles. The experimental `--run` entrypoint starts this service alongside DNS listeners.
use crate::active_doh_candidates::UpstreamEndpoint;
use crate::active_doh_cycle::{SelectionCycle, SelectionCycleError};
use crate::active_doh_probe::ProbePlan;
use crate::active_doh_probe_runner::ProbeTarget;
use crate::active_doh_runtime::ProbeSchedule;
use crate::active_doh_selector::{
    Candidate, DEFAULT_ENDPOINT_MAX_AGE, Policy, ProbeResult, Selector,
};
use crate::config::Config;
use crate::dns_cache::{
    cache_key, cname_chain_targets, extract_edns_opt, minimum_response_ttl,
    prepare_dns_response_for_cache_with_policy, question_info,
};
use crate::dns_cache_store::{CacheLimits, DnsCache};
#[cfg(test)]
use crate::dns_server::DnsHandler;
use crate::dns_server::{self, PeerDnsHandler};
use crate::doh_client;
use crate::http_server::StatusHandler;
use crate::local_hosts;
use crate::quad_doh::{QuadBulkheadPermit, QuadDohError, QuadDohRuntime};
use crate::smart_hosts::{SmartDnsFallbackIdentity, SmartHostsRuntime, SrcMembershipState};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(9);
pub const DEFAULT_PROBE_WORKERS: usize = 6;
const SMARTDNS_ANSWER_TTL_SECONDS: u32 = 60;
const SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE: Duration = Duration::from_secs(30 * 60);

static DOH_ALTERNATE_IP_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static DOH_RETRY_TRANSPORT: AtomicU64 = AtomicU64::new(0);
static DOH_RETRY_HTTP: AtomicU64 = AtomicU64::new(0);
static DOH_RETRY_RESPONSE: AtomicU64 = AtomicU64::new(0);
static DOH_RETRY_SERVFAIL_REFUSED: AtomicU64 = AtomicU64::new(0);
static DOH_RETRY_TRUNCATED: AtomicU64 = AtomicU64::new(0);
static DOH_HEDGE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static DOH_UPSTREAM_FALLBACK_SUCCESSES: AtomicU64 = AtomicU64::new(0);
static DOH_UPSTREAM_FALLBACK_FAILURES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
struct SmartDnsAddress {
    ipv4: Option<String>,
    ipv6: Option<String>,
    generation: u64,
    since: SystemTime,
    updated_at: SystemTime,
    last_known_good: bool,
}

#[derive(Clone, Default)]
struct ResolverSnapshot {
    selected: Option<Candidate>,
    config_generation: u64,
    fallbacks: Vec<Candidate>,
    selection_generation: u64,
    selected_at: Option<SystemTime>,
    fresh_until: Option<SystemTime>,
    smartdns: Option<SmartDnsAddress>,
    score: usize,
    check_count: usize,
    latency_ms: u64,
    candidates: Vec<Candidate>,
    probe_results: Vec<ProbeResult>,
    upstream_health: BTreeMap<String, UpstreamHealthStatus>,
}

#[derive(Clone, Default)]
struct UpstreamHealthStatus {
    state: String,
    success_streak: u64,
    failure_streak: u64,
    last_check_ms: u128,
    check_duration_ms: u64,
    last_error: String,
    last_http_status: Option<u16>,
    checks_json: String,
    gemini_api_state: String,
}

#[derive(Clone)]
struct ResolverSettings {
    timeout: Duration,
    dns_query_timeout: Duration,
    cache_limits: CacheLimits,
    cache_stale_window: Duration,
    cache_min_ttl: u32,
    cache_max_ttl: u32,
    cache_negative_ttl: u32,
    local_hosts: BTreeMap<String, crate::config_sources::LocalHost>,
    smart_hosts_enabled: bool,
    ipv6_enabled: bool,
    dns_listen_udp: String,
    dns_listen_tcp: String,
    http_listen: String,
    gemini_enabled: bool,
    group_id: String,
    group_upstreams: Vec<String>,
    smart_hosts_source_mode: String,
    smart_hosts_source_poll_interval_minutes: u64,
}

impl ResolverSettings {
    fn from_config(config: &Config) -> Self {
        Self {
            timeout: config.doh_timeout(),
            dns_query_timeout: Duration::from_secs(config.dns_query_timeout_seconds.max(1)),
            cache_limits: CacheLimits {
                enabled: config.cache.enabled,
                max_entries: config.cache.max_entries,
                max_bytes: config.cache.max_bytes,
            },
            cache_stale_window: Duration::from_secs(config.cache.stale_ttl_seconds),
            cache_min_ttl: config.cache.min_ttl_seconds.min(u32::MAX as u64) as u32,
            cache_max_ttl: config.cache.max_ttl_seconds.min(u32::MAX as u64) as u32,
            cache_negative_ttl: config.cache.negative_ttl_seconds.min(u32::MAX as u64) as u32,
            local_hosts: config.local_hosts.clone(),
            smart_hosts_enabled: config.smart_hosts_enabled,
            ipv6_enabled: config.ipv6_enabled,
            dns_listen_udp: config.dns_listen_udp.to_string(),
            dns_listen_tcp: config.dns_listen_tcp.to_string(),
            http_listen: config.http_listen.to_string(),
            gemini_enabled: config.gemini_api.enabled,
            group_id: config
                .groups
                .first()
                .map(|group| group.id.clone())
                .unwrap_or_default(),
            group_upstreams: config
                .groups
                .first()
                .map(|group| group.upstreams.clone())
                .unwrap_or_default(),
            smart_hosts_source_mode: crate::smart_hosts_builder::normalize_mode(
                &config.smart_hosts_source_mode,
            ),
            smart_hosts_source_poll_interval_minutes:
                crate::smart_hosts_builder::normalize_poll_interval(
                    config.smart_hosts_source_poll_interval_minutes,
                ),
        }
    }
}

struct DnsRequestGate {
    limit: usize,
    active: Mutex<usize>,
}

struct DnsRequestPermit<'a> {
    gate: &'a DnsRequestGate,
}

impl DnsRequestGate {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            active: Mutex::new(0),
        }
    }

    fn try_acquire(&self) -> Option<DnsRequestPermit<'_>> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *active >= self.limit {
            return None;
        }
        *active += 1;
        Some(DnsRequestPermit { gate: self })
    }

    #[cfg(test)]
    fn active(&self) -> usize {
        *self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for DnsRequestPermit<'_> {
    fn drop(&mut self) {
        let mut active = self
            .gate
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
    }
}

fn candidate_diagnostic_counts(
    snapshot: &ResolverSnapshot,
) -> (usize, usize, usize, usize, usize, usize, usize) {
    let unresolved = snapshot
        .candidates
        .iter()
        .filter(|candidate| candidate.ipv4.is_empty() && candidate.ipv6.is_empty())
        .count();
    let stale = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            SystemTime::now()
                .duration_since(candidate.resolved_at)
                .map_or(true, |age| age >= DEFAULT_ENDPOINT_MAX_AGE)
        })
        .count();
    let cached_ip_fallback = snapshot
        .candidates
        .iter()
        .filter(|candidate| candidate.candidate_source == "cache")
        .count();
    let bootstrap_failed = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.resolution_error.is_some() && candidate.candidate_source != "cache"
        })
        .count();
    let endpoint_probe_failed = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            !candidate.endpoint_probes.is_empty()
                && candidate.endpoint_probes.iter().all(|probe| !probe.success)
        })
        .count();
    let endpoint_probe_partial = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.endpoint_probes.iter().any(|probe| probe.success)
                && candidate.endpoint_probes.iter().any(|probe| !probe.success)
        })
        .count();
    let required_check_failed = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            snapshot.probe_results.iter().any(|result| {
                result.server_id == candidate.server_id && result.required && !result.success
            })
        })
        .count();
    (
        unresolved,
        stale,
        cached_ip_fallback,
        bootstrap_failed,
        endpoint_probe_failed,
        endpoint_probe_partial,
        required_check_failed,
    )
}

fn emit_forward_diagnostics() {
    let transport = DOH_RETRY_TRANSPORT.swap(0, Ordering::Relaxed);
    let http = DOH_RETRY_HTTP.swap(0, Ordering::Relaxed);
    let response = DOH_RETRY_RESPONSE.swap(0, Ordering::Relaxed);
    let servfail_refused = DOH_RETRY_SERVFAIL_REFUSED.swap(0, Ordering::Relaxed);
    let truncated = DOH_RETRY_TRUNCATED.swap(0, Ordering::Relaxed);
    let hedges = DOH_HEDGE_ATTEMPTS.swap(0, Ordering::Relaxed);
    let alternate_ip_attempts = DOH_ALTERNATE_IP_ATTEMPTS.swap(0, Ordering::Relaxed);
    let fallback_successes = DOH_UPSTREAM_FALLBACK_SUCCESSES.swap(0, Ordering::Relaxed);
    let fallback_failures = DOH_UPSTREAM_FALLBACK_FAILURES.swap(0, Ordering::Relaxed);
    if transport
        + http
        + response
        + servfail_refused
        + truncated
        + hedges
        + alternate_ip_attempts
        + fallback_successes
        + fallback_failures
        > 0
    {
        crate::logging::emit(
            if fallback_failures > 0 {
                "WARN"
            } else {
                "INFO"
            },
            format_args!(
                "DNS forwarding summary retry_transport={} retry_http={} retry_invalid_response={} servfail_refused_responses={} truncated_responses={} hedge_attempts={} alternate_ip_attempts={} upstream_fallback_successes={} upstream_fallback_failures={}",
                transport,
                http,
                response,
                servfail_refused,
                truncated,
                hedges,
                alternate_ip_attempts,
                fallback_successes,
                fallback_failures
            ),
        );
    }
}

/// Operator-facing lines describing what a published snapshot changed compared
/// with the previous one: selection changes, loss of a usable endpoint and
/// upstream health transitions. Pure so the wording is unit-tested.
fn publication_log_lines(
    previous: &ResolverSnapshot,
    published: &ResolverSnapshot,
    group_id: &str,
    check_targets: usize,
) -> Vec<(&'static str, String)> {
    let mut lines = Vec::new();
    let endpoint_probes = published
        .candidates
        .iter()
        .flat_map(|candidate| candidate.endpoint_probes.iter());
    let endpoint_probe_total = endpoint_probes.clone().count();
    let endpoint_probe_successes = endpoint_probes.filter(|probe| probe.success).count();
    let previous_endpoint_probes = previous
        .candidates
        .iter()
        .flat_map(|candidate| candidate.endpoint_probes.iter());
    let previous_endpoint_probe_total = previous_endpoint_probes.clone().count();
    let previous_endpoint_probe_successes = previous_endpoint_probes
        .filter(|probe| probe.success)
        .count();
    let check_successes = published
        .probe_results
        .iter()
        .filter(|result| result.success)
        .count();
    let check_failures = published
        .probe_results
        .len()
        .saturating_sub(check_successes);
    let previous_check_successes = previous
        .probe_results
        .iter()
        .filter(|result| result.success)
        .count();
    if published.candidates.len() != previous.candidates.len()
        || endpoint_probe_total != previous_endpoint_probe_total
        || endpoint_probe_successes != previous_endpoint_probe_successes
        || published.probe_results.len() != previous.probe_results.len()
        || check_successes != previous_check_successes
    {
        lines.push((
            "INFO",
            format!(
                "ACTIVE_DOH probe summary candidates={} endpoint_probes={} endpoint_probe_successes={} endpoint_probe_failures={} check_targets={} check_successes={} check_failures={}",
                published.candidates.len(),
                endpoint_probe_total,
                endpoint_probe_successes,
                endpoint_probe_total.saturating_sub(endpoint_probe_successes),
                check_targets,
                check_successes,
                check_failures
            ),
        ));
    }
    let current_diagnostics = candidate_diagnostic_counts(published);
    let previous_diagnostics = candidate_diagnostic_counts(previous);
    if current_diagnostics != previous_diagnostics {
        let eligible = usize::from(published.selected.is_some()) + published.fallbacks.len();
        let excluded = published.candidates.len().saturating_sub(eligible);
        lines.push((
            "INFO",
            format!(
                "ACTIVE_DOH candidate eligibility candidates={} eligible={} excluded={} unresolved={} stale={} cached_ip_fallback={} bootstrap_failed={} endpoint_probe_failed={} endpoint_probe_partial={} required_check_failed={}",
                published.candidates.len(),
                eligible,
                excluded,
                current_diagnostics.0,
                current_diagnostics.1,
                current_diagnostics.2,
                current_diagnostics.3,
                current_diagnostics.4,
                current_diagnostics.5,
                current_diagnostics.6
            ),
        ));
    }
    let old = previous.selected.as_ref().map(|c| c.server_id.as_str());
    match published.selected.as_ref() {
        Some(selected) => {
            let new = Some(selected.server_id.as_str());
            if old != new || previous.selection_generation != published.selection_generation {
                lines.push((
                    "INFO",
                    format!(
                        "ACTIVE_DOH selected server={} endpoint_ip={} resolved_by={} source={} score={}/{} latency={}ms ipv4={} ipv6={} generation={} freshness_until={}",
                        selected.server_id,
                        selected.selected_endpoint_ip.as_deref().unwrap_or("none"),
                        selected.resolved_by.as_deref().unwrap_or("unknown"),
                        selected.candidate_source,
                        published.score,
                        published.check_count,
                        published.latency_ms,
                        selected.ipv4.len(),
                        selected.ipv6.len(),
                        published.selection_generation,
                        published.fresh_until.map(rfc3339_utc).unwrap_or_default()
                    ),
                ));
            }
            if old != new {
                lines.push((
                    "INFO",
                    format!(
                        "DNS upstream selection changed group={group_id} old={} new={}",
                        old.unwrap_or("none"),
                        selected.server_id
                    ),
                ));
            }
        }
        None => {
            let successes = published.probe_results.iter().filter(|r| r.success).count();
            let reason = if published.candidates.is_empty() {
                "ACTIVE_DOH no fresh bootstrap endpoints are eligible".to_owned()
            } else if check_targets == 0 {
                "ACTIVE_DOH no configured check domains are available".to_owned()
            } else {
                format!(
                    "ACTIVE_DOH no healthy endpoint selected candidates={} successful_checks={successes}",
                    published.candidates.len()
                )
            };
            lines.push(("WARN", reason));
            if let Some(old) = old {
                lines.push((
                    "WARN",
                    format!(
                        "DNS upstream selection cleared group={group_id} old={old} reason=no_usable_upstream"
                    ),
                ));
            }
        }
    }
    for (id, health) in &published.upstream_health {
        let before = previous
            .upstream_health
            .get(id)
            .map_or("", |entry| entry.state.as_str());
        if health.state.is_empty() || health.state == before {
            continue;
        }
        let level = if health.state == "down" {
            "WARN"
        } else {
            "INFO"
        };
        let mut line = format!(
            "HEALTH upstream={id} state={} previous={} failures={}",
            health.state,
            if before.is_empty() { "none" } else { before },
            health.failure_streak
        );
        if !health.last_error.is_empty() {
            line.push_str(&format!(" error={}", health.last_error));
        }
        lines.push((level, line));
    }
    lines
}

/// Identity of the resolver state a cached failure belongs to. A failure is only
/// served while both generations still match, so a newly published selection
/// (or a changed configuration) is never answered from a failure produced under
/// the previous one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FailureScope {
    config_generation: u64,
    selection_generation: u64,
}

impl FailureScope {
    fn of(snapshot: &ResolverSnapshot) -> Self {
        Self {
            config_generation: snapshot.config_generation,
            selection_generation: snapshot.selection_generation,
        }
    }

    fn failure_cache_key(self, key: &str) -> String {
        format!(
            "{}:{}:{key}",
            self.config_generation, self.selection_generation
        )
    }
}

struct ResolverCacheKeys {
    fresh: String,
    stale: String,
    flight: String,
}

impl ResolverCacheKeys {
    fn new(key: &str, scope: FailureScope) -> Self {
        Self {
            fresh: format!(
                "mode1:{}:{}:{key}",
                scope.config_generation, scope.selection_generation
            ),
            stale: format!("mode1-stale:{}:{key}", scope.config_generation),
            flight: format!(
                "mode1-flight:{}:{}:{key}",
                scope.config_generation, scope.selection_generation
            ),
        }
    }
}

struct FailureCacheEntry {
    expires: Instant,
    response: Vec<u8>,
    scope: FailureScope,
}

const QUAD_FAILURE_CACHE_TTL: Duration = Duration::from_secs(1);
const MAX_QUAD_FAILURE_CACHE_ENTRIES: usize = 1024;

#[derive(Default)]
struct QuadFailureCache {
    entries: Mutex<HashMap<String, Instant>>,
}

impl QuadFailureCache {
    fn contains(&self, key: &str, now: Instant) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, expires| *expires > now);
        entries.contains_key(key)
    }

    fn insert(&self, key: &str, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, expires| *expires > now);
        if entries.len() >= MAX_QUAD_FAILURE_CACHE_ENTRIES
            && !entries.contains_key(key)
            && let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, expires)| **expires)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest_key);
        }
        entries.insert(key.to_owned(), now + QUAD_FAILURE_CACHE_TTL);
    }

    fn remove(&self, key: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key);
    }
}

struct SharedResolver {
    snapshot: RwLock<ResolverSnapshot>,
    settings: RwLock<ResolverSettings>,
    cache: DnsCache,
    // Serializes cache writes against config/selection snapshot publication.
    cache_scope_lock: Mutex<()>,
    stale_rechecks: Mutex<HashMap<String, Instant>>,
    queries: AtomicU64,
    dns_coalesced: AtomicU64,
    failures: AtomicU64,
    bootstrap_extra_attempts: AtomicU64,
    dns_quality_rejections: AtomicU64,
    hedge_wins: AtomicU64,
    route_smart_hosts: AtomicU64,
    route_smartdns: AtomicU64,
    route_quad: AtomicU64,
    route_unavailable: AtomicU64,
    route_local_hosts: AtomicU64,
    route_reserved_name: AtomicU64,
    route_disabled_nodata: AtomicU64,
    route_refused: AtomicU64,
    route_invalid_name: AtomicU64,
    route_smart_hosts_cache_hit: AtomicU64,
    route_smart_hosts_cache_miss: AtomicU64,
    route_quad_cache_hit: AtomicU64,
    route_quad_cache_miss: AtomicU64,
    forward_latency: FixedLatencyHistogram,
    last_reload: Mutex<Option<SystemTime>>,
    last_error: Mutex<Option<String>>,
    dns_gate: DnsRequestGate,
    inflight: Mutex<HashSet<String>>,
    inflight_changed: Condvar,
    failure_cache: Mutex<HashMap<String, FailureCacheEntry>>,
    smart_hosts: Arc<SmartHostsRuntime>,
    // Runtime-owned Quad branch cache; transport itself never caches DNS answers.
    quad_cache: DnsCache,
    quad_failure_cache: QuadFailureCache,
    quad_doh: RwLock<Arc<QuadDohRuntime>>,
}

const DOH_FORWARD_LATENCY_BOUNDS_MS: [u64; 8] = [50, 100, 200, 400, 800, 1600, 3200, 60_000];
const DOH_HEDGE_DELAY: Duration = Duration::from_millis(250);
const DOH_FORWARD_ATTEMPT_LIMIT: usize = 512;
const STALE_RECHECK_INTERVAL: Duration = Duration::from_secs(2);
const MAX_STALE_RECHECKS: usize = 4096;
static DOH_FORWARD_ATTEMPT_GATE: DnsRequestGate = DnsRequestGate {
    limit: DOH_FORWARD_ATTEMPT_LIMIT,
    active: Mutex::new(0),
};

#[derive(Default)]
struct FixedLatencyHistogram {
    buckets: [AtomicU64; 8],
    samples: AtomicU64,
}

impl FixedLatencyHistogram {
    fn record(&self, elapsed: Duration) {
        let bucket = DOH_FORWARD_LATENCY_BOUNDS_MS
            .iter()
            .position(|bound| elapsed <= Duration::from_millis(*bound))
            .unwrap_or(DOH_FORWARD_LATENCY_BOUNDS_MS.len() - 1);
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }

    fn percentile_ms(&self, percentile: u64) -> u64 {
        let samples = self.samples.load(Ordering::Relaxed);
        if samples == 0 {
            return 0;
        }
        let rank = samples.saturating_mul(percentile.max(1)).saturating_add(99) / 100;
        let mut cumulative = 0u64;
        for (index, bucket) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(bucket.load(Ordering::Relaxed));
            if cumulative >= rank {
                return DOH_FORWARD_LATENCY_BOUNDS_MS[index];
            }
        }
        DOH_FORWARD_LATENCY_BOUNDS_MS[DOH_FORWARD_LATENCY_BOUNDS_MS.len() - 1]
    }

    fn sample_count(&self) -> u64 {
        self.samples.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedProcessStatus {
    threads: u64,
    rss_bytes: u64,
    virtual_bytes: u64,
}

fn parse_process_status(content: &str) -> Option<ParsedProcessStatus> {
    fn kibibytes(content: &str, key: &str) -> Option<u64> {
        let value = content.lines().find_map(|line| {
            let (name, rest) = line.split_once(':')?;
            (name == key).then_some(rest.trim())
        })?;
        let mut fields = value.split_whitespace();
        let kib = fields.next()?.parse::<u64>().ok()?;
        (fields.next()? == "kB").then_some(kib.saturating_mul(1024))
    }

    let threads = content.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name == "Threads" {
            value.trim().parse::<u64>().ok()
        } else {
            None
        }
    })?;
    Some(ParsedProcessStatus {
        threads,
        rss_bytes: kibibytes(content, "VmRSS")?,
        virtual_bytes: kibibytes(content, "VmSize")?,
    })
}

fn process_metrics_json() -> String {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return "null".to_owned();
    };
    let Some(process) = parse_process_status(&status) else {
        return "null".to_owned();
    };

    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage writes one initialized rusage struct to the supplied pointer.
    let cpu = if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
        // SAFETY: the successful getrusage call initialized the structure.
        let usage = unsafe { usage.assume_init() };
        let timeval_ns = |time: libc::timeval| {
            (time.tv_sec.max(0) as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add((time.tv_usec.max(0) as u64).saturating_mul(1_000))
        };
        Some((timeval_ns(usage.ru_utime), timeval_ns(usage.ru_stime)))
    } else {
        None
    };
    let cpu_user_ns = cpu
        .map(|value| value.0.to_string())
        .unwrap_or_else(|| "null".into());
    let cpu_system_ns = cpu
        .map(|value| value.1.to_string())
        .unwrap_or_else(|| "null".into());

    format!(
        "{{\"threads\":{},\"rss_bytes\":{},\"virtual_bytes\":{},\"cpu_user_ns\":{},\"cpu_system_ns\":{}}}",
        process.threads, process.rss_bytes, process.virtual_bytes, cpu_user_ns, cpu_system_ns
    )
}

struct DnsFlightGuard<'a> {
    resolver: &'a SharedResolver,
    key: String,
}

impl Drop for DnsFlightGuard<'_> {
    fn drop(&mut self) {
        let mut active = self
            .resolver
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        active.remove(&self.key);
        self.resolver.inflight_changed.notify_all();
    }
}

impl SharedResolver {
    fn acquire_dns_flight(
        &self,
        key: &str,
        deadline: Instant,
        shutdown: Option<&AtomicBool>,
    ) -> Option<DnsFlightGuard<'_>> {
        let mut active = self
            .inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut counted_coalesced = false;
        loop {
            if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return None;
            }
            if Instant::now() >= deadline {
                return None;
            }
            if active.insert(key.to_owned()) {
                return Some(DnsFlightGuard {
                    resolver: self,
                    key: key.to_owned(),
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !counted_coalesced {
                self.dns_coalesced.fetch_add(1, Ordering::Relaxed);
                counted_coalesced = true;
            }
            if remaining.is_zero() {
                return None;
            }
            let wait_for = shutdown.map_or(remaining, |_| remaining.min(Duration::from_millis(10)));
            let (next, wait) = self
                .inflight_changed
                .wait_timeout(active, wait_for)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            active = next;
            if wait.timed_out() && Instant::now() >= deadline && active.contains(key) {
                return None;
            }
        }
    }

    fn cached_failure(&self, key: &str, request_id: u16, scope: FailureScope) -> Option<Vec<u8>> {
        let now = Instant::now();
        let scoped_key = scope.failure_cache_key(key);
        let mut failures = self
            .failure_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        failures.retain(|_, entry| entry.expires > now);
        let entry = failures
            .get(&scoped_key)
            .filter(|entry| entry.scope == scope)?;
        let mut response = entry.response.clone();
        if response.len() >= 2 {
            response[..2].copy_from_slice(&request_id.to_be_bytes());
        }
        Some(response)
    }

    fn store_failure(&self, key: &str, response: &[u8], scope: FailureScope, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let ttl = ttl.min(Duration::from_secs(5));
        let scoped_key = scope.failure_cache_key(key);
        let mut failures = self
            .failure_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if failures.len() >= 1024
            && !failures.contains_key(&scoped_key)
            && let Some(oldest_key) = failures.keys().next().cloned()
        {
            failures.remove(&oldest_key);
        }
        failures.insert(
            scoped_key,
            FailureCacheEntry {
                expires: Instant::now() + ttl,
                response: response.to_vec(),
                scope,
            },
        );
    }

    fn clear_failure(&self, key: &str, scope: FailureScope) {
        self.failure_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&scope.failure_cache_key(key));
    }

    fn stale_recheck_suppressed(&self, key: &str, now: Instant) -> bool {
        let mut rechecks = self
            .stale_rechecks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(deadline) = rechecks.get(key).copied() else {
            return false;
        };
        if now >= deadline {
            rechecks.remove(key);
            return false;
        }
        true
    }

    fn mark_stale_recheck(&self, key: &str, now: Instant) {
        let mut rechecks = self
            .stale_rechecks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if rechecks.len() >= MAX_STALE_RECHECKS {
            rechecks.retain(|_, deadline| *deadline > now);
        }
        if rechecks.len() >= MAX_STALE_RECHECKS
            && let Some(oldest_key) = rechecks.keys().next().cloned()
        {
            rechecks.remove(&oldest_key);
        }
        rechecks.insert(key.to_owned(), now + STALE_RECHECK_INTERVAL);
    }

    fn store_response_if_scope_current(
        &self,
        settings: &ResolverSettings,
        failure_key: &str,
        fresh_key: &str,
        stale_key: Option<&str>,
        response: &[u8],
        expected_scope: FailureScope,
    ) -> bool {
        let _guard = self
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current_scope = {
            let snapshot = self
                .snapshot
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            FailureScope::of(&snapshot)
        };
        if current_scope != expected_scope {
            return false;
        }
        self.clear_failure(failure_key, expected_scope);
        store_response(self, settings, Some(fresh_key), response);
        if settings.cache_stale_window > Duration::ZERO
            && let Some(stale_key) = stale_key
        {
            store_response(self, settings, Some(stale_key), response);
        }
        true
    }

    fn cached_response_if_scope_current(
        &self,
        settings: &ResolverSettings,
        key: Option<&str>,
        request_id: u16,
        expected_scope: FailureScope,
    ) -> Option<Vec<u8>> {
        let _guard = self
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (FailureScope::of(&snapshot) == expected_scope)
            .then(|| cached_response(self, settings, key, request_id))
            .flatten()
    }

    fn cached_failure_if_scope_current(
        &self,
        key: &str,
        request_id: u16,
        expected_scope: FailureScope,
    ) -> Option<Vec<u8>> {
        let _guard = self
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (FailureScope::of(&snapshot) == expected_scope)
            .then(|| self.cached_failure(key, request_id, expected_scope))
            .flatten()
    }

    fn stale_response_if_config_current(
        &self,
        settings: &ResolverSettings,
        key: Option<&str>,
        request_id: u16,
        config_generation: u64,
    ) -> Option<Vec<u8>> {
        let _guard = self
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (snapshot.config_generation == config_generation)
            .then(|| stale_response(self, settings, key, request_id))
            .flatten()
    }
}

fn cached_response(
    resolver: &SharedResolver,
    settings: &ResolverSettings,
    key: Option<&str>,
    request_id: u16,
) -> Option<Vec<u8>> {
    if !settings.cache_limits.enabled {
        return None;
    }
    resolver
        .cache
        .get(key?, request_id, settings.cache_stale_window)
}

fn store_response(
    resolver: &SharedResolver,
    settings: &ResolverSettings,
    key: Option<&str>,
    response: &[u8],
) {
    if !settings.cache_limits.enabled {
        return;
    }
    let Some(key) = key else {
        return;
    };
    let mut packet = response.to_vec();
    if prepare_dns_response_for_cache_with_policy(
        &mut packet,
        settings.cache_min_ttl,
        settings.cache_max_ttl,
        settings.cache_negative_ttl,
    ) && let Some(ttl) = minimum_response_ttl(&packet)
    {
        let _ = resolver.cache.store_with_ttl(
            key,
            &packet,
            Duration::from_secs(ttl as u64),
            settings.cache_limits,
        );
    }
}

fn stale_response(
    resolver: &SharedResolver,
    settings: &ResolverSettings,
    key: Option<&str>,
    request_id: u16,
) -> Option<Vec<u8>> {
    if !settings.cache_limits.enabled {
        return None;
    }
    resolver
        .cache
        .get_stale(key?, request_id, settings.cache_stale_window)
}

fn requires_process_restart(current: &Config, requested: &Config) -> bool {
    requested.dns_listen_udp != current.dns_listen_udp
        || requested.dns_listen_tcp != current.dns_listen_tcp
        || requested.http_listen != current.http_listen
        || requested.dns_max_concurrent != current.dns_max_concurrent
}

fn preserve_active_listener_settings(requested: &mut Config, active: &Config) {
    requested.dns_listen_udp = active.dns_listen_udp;
    requested.dns_listen_tcp = active.dns_listen_tcp;
    requested.http_listen = active.http_listen;
    requested.dns_max_concurrent = active.dns_max_concurrent;
}

fn restore_requested_listener_settings(persisted: &mut Config, requested: &Config) {
    persisted.dns_listen_udp = requested.dns_listen_udp;
    persisted.dns_listen_tcp = requested.dns_listen_tcp;
    persisted.http_listen = requested.http_listen;
    persisted.dns_max_concurrent = requested.dns_max_concurrent;
}

fn same_active_doh_generation_inputs(
    left: &Config,
    left_doh_urls: &BTreeMap<String, String>,
    right: &Config,
    right_doh_urls: &BTreeMap<String, String>,
) -> bool {
    // Keep this field list aligned with Go buildSnapshot's activeDoHGeneration:
    // unrelated health/reload/Gemini/Smart Hosts settings must not flush DNS state.
    left.upstreams == right.upstreams
        && left_doh_urls == right_doh_urls
        && left.bootstrap_resolvers == right.bootstrap_resolvers
        && left.cache == right.cache
        && left.local_hosts == right.local_hosts
        && left.groups == right.groups
        && left.ipv6_enabled == right.ipv6_enabled
}

pub struct ActiveDohService {
    config: Config,
    persisted_config: Config,
    endpoints: Vec<UpstreamEndpoint>,
    bootstrap_resolvers: Vec<std::net::SocketAddr>,
    targets: Vec<ProbeTarget>,
    selector: Selector,
    config_generation: u64,
    started_at: SystemTime,
    resolver: Arc<SharedResolver>,
    dns_counters: Option<Arc<dns_server::DnsServerCounters>>,
    data_dir: Option<PathBuf>,
    doh_urls: BTreeMap<String, String>,
    last_gemini: BTreeMap<String, SystemTime>,
}

fn doh_bootstrap_status_json(snapshot: &ResolverSnapshot) -> String {
    use crate::config::json_quote;

    let entries = snapshot
        .candidates
        .iter()
        .map(|candidate| {
            let mut resolved_ips = candidate.ipv4.clone();
            resolved_ips.extend(candidate.ipv6.iter().cloned());
            resolved_ips.sort();
            resolved_ips.dedup();
            let probes = candidate
                .endpoint_probes
                .iter()
                .map(|probe| {
                    format!(
                        "{{\"ip\":{},\"result\":{},\"response_ms\":{},\"source\":{},\"error\":{}}}",
                        json_quote(&probe.ip),
                        json_quote(if probe.success { "ok" } else { "failed" }),
                        probe.duration.as_millis().min(u64::MAX as u128) as u64,
                        json_quote(&probe.source),
                        probe.error
                            .as_deref()
                            .map(json_quote)
                            .unwrap_or_else(|| "null".into()),
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{}:{{\"hostname\":{},\"resolved_ips\":{},\"resolved_by\":{},\"resolution_error\":{},\"resolved_at\":{},\"candidate_source\":{},\"last_probe_at\":{},\"selected_until\":{},\"candidate_ips\":{},\"selected_ip\":{},\"last_probe\":[{}]}}",
                json_quote(&candidate.server_id),
                json_quote(&candidate.hostname),
                json_string_array(&resolved_ips),
                candidate.resolved_by.as_deref().map(json_quote).unwrap_or_else(|| "null".into()),
                candidate.resolution_error.as_deref().map(json_quote).unwrap_or_else(|| "null".into()),
                json_quote(&rfc3339_utc(candidate.resolved_at)),
                json_quote(&candidate.candidate_source),
                candidate.last_probe_at.map(|time| json_quote(&rfc3339_utc(time))).unwrap_or_else(|| "null".into()),
                snapshot
                    .selected
                    .as_ref()
                    .filter(|selected| selected.server_id == candidate.server_id)
                    .and(snapshot.fresh_until)
                    .map(|until| json_quote(&rfc3339_utc(until)))
                    .unwrap_or_else(|| "null".into()),
                json_string_array(&resolved_ips),
                candidate
                    .selected_endpoint_ip
                    .as_deref()
                    .map(json_quote)
                    .unwrap_or_else(|| "null".into()),
                probes,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{entries}}}")
}

fn group_active_upstream(snapshot: &ResolverSnapshot, settings: &ResolverSettings) -> String {
    // Keep this projection independent from the global ActiveDoH selector.
    // Match Go publishHealthState(): first "up" in configured order, otherwise
    // first upstream that is not explicitly "down".
    settings
        .group_upstreams
        .iter()
        .find(|id| {
            snapshot
                .upstream_health
                .get(*id)
                .map(|state| state.state == "up")
                .unwrap_or(false)
        })
        .or_else(|| {
            settings.group_upstreams.iter().find(|id| {
                snapshot
                    .upstream_health
                    .get(*id)
                    .map(|state| state.state != "down")
                    .unwrap_or(true)
            })
        })
        .cloned()
        .unwrap_or_default()
}

fn groups_status_json(snapshot: &ResolverSnapshot, settings: &ResolverSettings) -> String {
    use crate::config::json_quote;

    if settings.group_id.is_empty() {
        return "{}".into();
    }
    let active = group_active_upstream(snapshot, settings);
    let upstreams = settings.group_upstreams.iter().map(|id| {
        let state = snapshot.upstream_health.get(id).cloned().unwrap_or_default();
        let last_check = if state.last_check_ms == 0 {
            "null".into()
        } else {
            let millis = state.last_check_ms.min(u64::MAX as u128) as u64;
            json_quote(&rfc3339_utc(UNIX_EPOCH + Duration::from_millis(millis)))
        };
        let last_http_status = state.last_http_status
            .map(|status| format!(",\"last_http_status\":{status}"))
            .unwrap_or_default();
        let checks = if state.checks_json.is_empty() { "[]" } else { &state.checks_json };
        format!(
            "{}:{{\"state\":{},\"success_streak\":{},\"failure_streak\":{},\"last_check\":{},\"check_duration_ms\":{},\"last_error\":{}{},\"gemini_api_state\":{},\"checks\":{}}}",
            json_quote(id),
            json_quote(if state.state.is_empty() { "unknown" } else { &state.state }),
            state.success_streak,
            state.failure_streak,
            last_check,
            state.check_duration_ms,
            json_quote(&state.last_error),
            last_http_status,
            json_quote(if state.gemini_api_state.is_empty() { "not_checked" } else { &state.gemini_api_state }),
            checks,
        )
    }).collect::<Vec<_>>().join(",");
    format!(
        "{{{}:{{\"active_upstream\":{},\"upstreams\":{{{}}}}}}}",
        json_quote(&settings.group_id),
        json_quote(&active),
        upstreams,
    )
}

impl ActiveDohService {
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let (config, doh_urls) = Config::load_directory(data_dir)?;
        let mut service = Self::from_snapshot(config, doh_urls)?;
        if let Err(error) = service
            .resolver
            .smart_hosts
            .reload(data_dir, service.config.smart_hosts_enabled)
        {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "Smart Hosts initialization failed; SRC updater and ActiveDoH will continue independently: {error}"
                ),
            );
            if let Err(src_error) = service.resolver.smart_hosts.reload(data_dir, false) {
                crate::logging::emit(
                    "ERROR",
                    format_args!(
                        "SRC membership could not be loaded at startup; independent updater will attempt recovery: {src_error}"
                    ),
                );
            }
        }
        service.resolver.smart_hosts.start_background();
        service
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .configure_bootstrap_cache(data_dir);
        service.data_dir = Some(data_dir.to_path_buf());
        Ok(service)
    }

    pub fn from_snapshot(
        config: Config,
        doh_urls: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        config.validate()?;
        let (endpoints, targets) = build_runtime_inputs(&config, &doh_urls)?;
        let bootstrap_resolvers = config.bootstrap_sockets();
        let settings = ResolverSettings::from_config(&config);
        let quad_doh = Arc::new(QuadDohRuntime::new(
            &config.quad_doh_url,
            config.quad_doh_bootstrap_sockets(),
            config.quad_doh_timeout(),
        )?);
        let dns_gate = DnsRequestGate::new(config.dns_max_concurrent);
        let resolver = Arc::new_cyclic(|weak: &Weak<SharedResolver>| {
            let weak_resolver = weak.clone();
            let probe: Arc<crate::smart_hosts::PairProbe> =
                Arc::new(move |endpoint_ip, domain, timeout| {
                    weak_resolver.upgrade().is_some_and(|shared| {
                        probe_smart_hosts_pair(&shared, endpoint_ip, domain, timeout)
                    })
                });
            SharedResolver {
                snapshot: RwLock::new(ResolverSnapshot::default()),
                settings: RwLock::new(settings),
                cache: DnsCache::default(),
                cache_scope_lock: Mutex::new(()),
                stale_rechecks: Mutex::new(HashMap::new()),
                queries: AtomicU64::new(0),
                dns_coalesced: AtomicU64::new(0),
                failures: AtomicU64::new(0),
                bootstrap_extra_attempts: AtomicU64::new(0),
                dns_quality_rejections: AtomicU64::new(0),
                hedge_wins: AtomicU64::new(0),
                route_smart_hosts: AtomicU64::new(0),
                route_smartdns: AtomicU64::new(0),
                route_quad: AtomicU64::new(0),
                route_unavailable: AtomicU64::new(0),
                route_local_hosts: AtomicU64::new(0),
                route_reserved_name: AtomicU64::new(0),
                route_disabled_nodata: AtomicU64::new(0),
                route_refused: AtomicU64::new(0),
                route_invalid_name: AtomicU64::new(0),
                route_smart_hosts_cache_hit: AtomicU64::new(0),
                route_smart_hosts_cache_miss: AtomicU64::new(0),
                route_quad_cache_hit: AtomicU64::new(0),
                route_quad_cache_miss: AtomicU64::new(0),
                forward_latency: FixedLatencyHistogram::default(),
                last_reload: Mutex::new(None),
                last_error: Mutex::new(None),
                dns_gate,
                inflight: Mutex::new(HashSet::new()),
                inflight_changed: Condvar::new(),
                failure_cache: Mutex::new(HashMap::new()),
                smart_hosts: SmartHostsRuntime::new(probe),
                quad_cache: DnsCache::default(),
                quad_failure_cache: QuadFailureCache::default(),
                quad_doh: RwLock::new(Arc::clone(&quad_doh)),
            }
        });
        Ok(Self {
            bootstrap_resolvers,
            persisted_config: config.clone(),
            config,
            endpoints,
            targets,
            selector: Selector::new(Policy::default()),
            config_generation: 1,
            started_at: SystemTime::now(),
            resolver,
            dns_counters: None,
            data_dir: None,
            doh_urls,
            last_gemini: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn smart_hosts_runtime(&self) -> Arc<SmartHostsRuntime> {
        Arc::clone(&self.resolver.smart_hosts)
    }

    /// Explain the selected DNS branch from the loaded SRC snapshot without
    /// issuing a DNS request or changing routing state.
    pub fn explain_dns_name(&self, raw_name: &str, data_dir: &Path) -> serde_json::Value {
        let name = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
        let membership = self
            .resolver
            .smart_hosts
            .src_membership_state_with_generation(&name);
        let settings = self
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let query = build_dns_a_query(&name);
        let local_host = query.as_ref().is_some_and(|query| {
            crate::local_hosts::response(query, &settings.local_hosts).is_some()
        });
        let (route, cache_path) = if query.is_none() {
            ("invalid_name", "none")
        } else if local_host {
            ("local_hosts", "none")
        } else if is_local_or_reserved_dns_name(&name) {
            ("reserved_name", "none")
        } else {
            dns_explain_route(&membership, self.config.smart_hosts_enabled)
        };
        let (membership_name, generation) = match &membership {
            SrcMembershipState::Member { generation } => ("member", Some(generation.clone())),
            SrcMembershipState::NonMember { generation } => {
                ("non_member", Some(generation.clone()))
            }
            SrcMembershipState::SrcUnavailable => ("unavailable", None),
        };
        let builder = crate::smart_hosts_builder::status(
            data_dir,
            true,
            &self.config.smart_hosts_source_mode,
            self.config.smart_hosts_source_poll_interval_minutes,
        );
        let state = crate::smart_hosts_builder::load_state(data_dir);
        let source_ids = state
            .domain_sources
            .get(&name)
            .cloned()
            .or_else(|| {
                state
                    .domain_sources
                    .iter()
                    .filter(|(domain, _)| name.ends_with(&format!(".{domain}")))
                    .max_by_key(|(domain, _)| domain.len())
                    .map(|(_, ids)| ids.clone())
            })
            .unwrap_or_default();
        let sources = builder
            .sources
            .iter()
            .filter(|source| source_ids.contains(&source.source_id))
            .map(|source| {
                serde_json::json!({
                    "source_id": source.source_id,
                    "repository": source.repository,
                    "path": source.file_path,
                    "fetch_origin": source.fetch_origin,
                    "content_hash": source.content_hash,
                    "last_successful_fetch": source.last_successful_fetch
                })
            })
            .collect::<Vec<_>>();
        let quad = self
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let circuit = quad.circuit_status();
        let latency = quad.latency_status();
        serde_json::json!({
            "read_only": true,
            "name": name,
            "route": route,
            "membership": membership_name,
            "src_generation": generation,
            "src_origin": builder.src_origin,
            "source_provenance": sources,
            "matched_source_ids": source_ids,
            "cache_path": cache_path,
            "smart_hosts_enabled": self.config.smart_hosts_enabled,
            "quad_circuit_breaker": {
                "state": circuit.mode,
                "consecutive_failures": circuit.consecutive_failures,
                "retry_in_ms": circuit.retry_in_ms,
                "transitions": {
                    "opened": circuit.open_transitions,
                    "half_opened": circuit.half_open_transitions,
                    "closed": circuit.close_transitions
                }
            },
            "quad_latency": {
                "p50_ms": latency.p50_ms,
                "p95_ms": latency.p95_ms,
                "samples": latency.samples
            }
        })
    }

    /// Build a thread-safe DNS handler. It reads a published selection snapshot
    /// and never holds the selector lock while performing network I/O.
    #[cfg(test)]
    pub fn dns_handler(&self) -> Arc<DnsHandler> {
        let resolver = Arc::clone(&self.resolver);
        Arc::new(move |query: &[u8]| handle_dns_query_counted_until(&resolver, query, None, None))
    }

    pub fn peer_dns_handler(&self, shutdown: Arc<AtomicBool>) -> Arc<PeerDnsHandler> {
        let resolver = Arc::clone(&self.resolver);
        Arc::new(move |query: &[u8], peer: SocketAddr| {
            handle_dns_query_counted_until(&resolver, query, Some(peer), Some(&shutdown))
        })
    }

    /// Reload the complete configuration/source snapshot. Invalid edits are
    /// rejected without disturbing the last known-good runtime state.
    pub fn reload_from_disk(&mut self) -> Result<bool, String> {
        let Some(data_dir) = self.data_dir.clone() else {
            return Ok(false);
        };
        let (requested_config, doh_urls) = Config::load_directory_unpersisted(&data_dir)?;
        let smart_hosts_changed = match self
            .resolver
            .smart_hosts
            .reload(&data_dir, requested_config.smart_hosts_enabled)
        {
            Ok(changed) => changed,
            Err(error) => {
                crate::logging::emit(
                    "WARN",
                    format_args!(
                        "Smart Hosts reload rejected; retrying SRC-only reload while preserving ActiveDoH: {error}"
                    ),
                );
                match self.resolver.smart_hosts.reload(&data_dir, false) {
                    Ok(changed) => changed,
                    Err(src_error) => {
                        crate::logging::emit(
                            "ERROR",
                            format_args!(
                                "SRC-only reload failed; previous in-memory SRC snapshot retained: {src_error}"
                            ),
                        );
                        false
                    }
                }
            }
        };
        self.resolver.smart_hosts.start_background();

        if requested_config == self.persisted_config && doh_urls == self.doh_urls {
            return Ok(smart_hosts_changed);
        }

        // Match the Go runtime: listener addresses and the DNS admission
        // semaphore are bound at process start. Keep their active values while
        // applying unrelated hot-reload settings, and retain the requested
        // values in config.json for the next process restart.
        let mut config = requested_config.clone();
        let restart_required = requires_process_restart(&self.config, &requested_config);
        preserve_active_listener_settings(&mut config, &self.config);

        let mut persisted_config = config.clone();
        if restart_required {
            restore_requested_listener_settings(&mut persisted_config, &requested_config);
        }

        if config == self.config && doh_urls == self.doh_urls {
            Config::persist_snapshot(&data_dir, &persisted_config)?;
            self.persisted_config = persisted_config;
            return Ok(smart_hosts_changed);
        }

        if same_active_doh_generation_inputs(&config, &doh_urls, &self.config, &self.doh_urls) {
            Config::persist_snapshot(&data_dir, &persisted_config)?;
            if requested_config.quad_doh_url != self.persisted_config.quad_doh_url
                || requested_config.quad_doh_timeout_seconds
                    != self.persisted_config.quad_doh_timeout_seconds
                || requested_config.quad_doh_bootstrap_resolvers
                    != self.persisted_config.quad_doh_bootstrap_resolvers
            {
                let quad_doh = Arc::new(QuadDohRuntime::new(
                    &requested_config.quad_doh_url,
                    requested_config.quad_doh_bootstrap_sockets(),
                    requested_config.quad_doh_timeout(),
                )?);
                quad_doh.configure_bootstrap_cache(&data_dir);
                *self
                    .resolver
                    .quad_doh
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = quad_doh;
            }
            *self
                .resolver
                .settings
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                ResolverSettings::from_config(&config);
            self.persisted_config = persisted_config;
            self.config = config;
            // The config did change and was applied, so the scheduler should
            // wake immediately (notably for a newly configured health interval).
            return Ok(true);
        }

        let (endpoints, targets) = build_runtime_inputs(&config, &doh_urls)?;
        Config::persist_snapshot(&data_dir, &persisted_config)?;
        if requested_config.quad_doh_url != self.persisted_config.quad_doh_url
            || requested_config.quad_doh_timeout_seconds
                != self.persisted_config.quad_doh_timeout_seconds
            || requested_config.quad_doh_bootstrap_resolvers
                != self.persisted_config.quad_doh_bootstrap_resolvers
        {
            let quad_doh = Arc::new(QuadDohRuntime::new(
                &requested_config.quad_doh_url,
                requested_config.quad_doh_bootstrap_sockets(),
                requested_config.quad_doh_timeout(),
            )?);
            quad_doh.configure_bootstrap_cache(&data_dir);
            *self
                .resolver
                .quad_doh
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = quad_doh;
        }
        let bootstrap_resolvers = config.bootstrap_sockets();
        let settings = ResolverSettings::from_config(&config);
        let _cache_scope_guard = self
            .resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.resolver.cache.clear();
        *self
            .resolver
            .settings
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        *self
            .resolver
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = ResolverSnapshot::default();
        self.persisted_config = persisted_config;
        self.config = config;
        let configured_ids = self
            .config
            .upstreams
            .iter()
            .map(|upstream| upstream.id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        self.last_gemini.retain(|id, _| configured_ids.contains(id));
        self.doh_urls = doh_urls;
        self.endpoints = endpoints;
        self.targets = targets;
        self.bootstrap_resolvers = bootstrap_resolvers;
        self.config_generation = self.config_generation.saturating_add(1);
        drop(_cache_scope_guard);
        Ok(true)
    }

    pub fn attach_dns_counters(&mut self, counters: Arc<dns_server::DnsServerCounters>) {
        self.dns_counters = Some(counters);
    }

    pub fn status_handler(&self) -> StatusHandler {
        use crate::config::json_quote;

        let resolver = Arc::clone(&self.resolver);
        let prewarmer_data_dir = self.data_dir.clone();
        let dns_counters = self.dns_counters.clone();
        let started_at = self.started_at;
        let plugin_id =
            std::env::var("LUCX_PLUGIN_ID").unwrap_or_else(|_| "doh-health-monitor".to_string());
        let plugin_version = std::env::var("LUCX_PLUGIN_VERSION")
            .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
        Arc::new(move || {
            let snapshot = resolver
                .snapshot
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let settings = resolver
                .settings
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let cache = resolver.cache.stats();
            let updated_at = SystemTime::now();
            let dns_stats = dns_counters
                .as_ref()
                .map(|counters| counters.snapshot())
                .unwrap_or_default();
            let dns_stats_json = format!(
                "{{\"udp_received\":{},\"udp_dropped\":{},\"tcp_accepted\":{},\"tcp_rejected\":{},\"active_udp\":{},\"udp_queue_depth\":{},\"active_tcp\":{}}}",
                dns_stats.udp_received,
                dns_stats.udp_dropped,
                dns_stats.tcp_accepted,
                dns_stats.tcp_rejected,
                dns_stats.active_udp,
                dns_stats.udp_queue_depth,
                dns_stats.active_tcp,
            );
            let groups_json = groups_status_json(&snapshot, &settings);
            let doh_bootstrap_json = doh_bootstrap_status_json(&snapshot);
            let last_reload = resolver
                .last_reload
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .map(|time| json_quote(&rfc3339_utc(time)))
                .unwrap_or_else(|| "null".into());
            let last_error = resolver
                .last_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_deref()
                .map(json_quote)
                .unwrap_or_else(|| "null".into());
            let builder_status = prewarmer_data_dir
                .as_deref()
                .map(|data_dir| {
                    crate::smart_hosts_builder::status(
                        data_dir,
                        true,
                        &settings.smart_hosts_source_mode,
                        settings.smart_hosts_source_poll_interval_minutes,
                    )
                })
                .unwrap_or_default();
            let smart_hosts_status = resolver.smart_hosts.status();
            let builder_sources = builder_status.sources.iter().map(|source| format!(
                "{{\"source_id\":{},\"repository\":{},\"file_path\":{},\"last_commit_sha\":{},\"content_hash\":{},\"fetch_origin\":{},\"last_successful_fetch\":{},\"last_checked_at\":{},\"last_error\":{}}}",
                json_quote(&source.source_id), json_quote(&source.repository), json_quote(&source.file_path),
                json_quote(&source.last_commit_sha), json_quote(&source.content_hash),
                json_quote(&source.fetch_origin), json_quote(&source.last_successful_fetch), json_quote(&source.last_checked_at),
                json_quote(&source.last_error),
            )).collect::<Vec<_>>().join(",");
            let src_state = if builder_status.src_origin == "seed" {
                "degraded"
            } else if builder_status.last_src_update_at.is_empty() {
                "pending"
            } else if !builder_status.last_src_update_error.is_empty()
                || builder_status.source_errors > 0
            {
                "degraded"
            } else {
                "healthy"
            };
            let src_generation = if smart_hosts_status.source_sha256.is_empty() {
                "null".to_string()
            } else {
                json_quote(&smart_hosts_status.source_sha256)
            };
            let src_updater_json = format!(
                "{{\"state\":{},\"enabled\":true,\"mode\":{},\"generation\":{},\"origin\":{},\"generation_age_seconds\":{},\"domain_count\":{},\"source_count\":{},\"source_errors\":{},\"poll_interval_hours\":24,\"last_update_at\":{},\"last_error\":{},\"sources\":[{}]}}",
                json_quote(src_state),
                json_quote(&builder_status.mode),
                src_generation,
                json_quote(&builder_status.src_origin),
                builder_status.src_generation_age_seconds,
                smart_hosts_status.source_domains,
                builder_status.source_count,
                builder_status.source_errors,
                json_quote(&builder_status.last_src_update_at),
                json_quote(&builder_status.last_src_update_error),
                builder_sources,
            );
            let prewarmer_state = if !smart_hosts_status.enabled {
                "disabled"
            } else if !builder_status.last_prewarm_error.is_empty() {
                "degraded"
            } else if builder_status.last_build_at.is_empty() {
                "pending"
            } else if smart_hosts_status.smartdns_sentinel_domains > 0 {
                "partial"
            } else {
                "ready"
            };
            let smartdns_prewarmer_json = format!(
                "{{\"state\":{},\"enabled\":{},\"src_generation\":{},\"list_generation\":{},\"list_sha256\":{},\"domain_count\":{},\"candidate_domains\":{},\"sentinel_domains\":{},\"candidate_ips\":{},\"last_attempt_at\":{},\"last_success_at\":{},\"last_error\":{},\"last_domain_count\":{},\"last_candidate_domain_count\":{},\"last_checked_pairs\":{},\"last_resolver_count\":{}}}",
                json_quote(prewarmer_state),
                smart_hosts_status.enabled,
                src_generation,
                if smart_hosts_status.smartdns_list_generation.is_empty() {
                    "null".to_string()
                } else {
                    json_quote(&smart_hosts_status.smartdns_list_generation)
                },
                if smart_hosts_status.smartdns_list_sha256.is_empty() {
                    "null".to_string()
                } else {
                    json_quote(&smart_hosts_status.smartdns_list_sha256)
                },
                smart_hosts_status.smartdns_list_domains,
                smart_hosts_status.smartdns_candidate_domains,
                smart_hosts_status.smartdns_sentinel_domains,
                smart_hosts_status.source_ipv4_candidates,
                json_quote(&builder_status.last_prewarm_attempt_at),
                json_quote(&builder_status.last_build_at),
                json_quote(&builder_status.last_prewarm_error),
                builder_status.last_prewarm_domain_count,
                builder_status.last_prewarm_candidate_domain_count,
                builder_status.last_prewarm_checked_pairs,
                builder_status.last_prewarm_resolver_count,
            );
            let builder_json = format!(
                "{{\"enabled\":{},\"mode\":{},\"poll_interval_minutes\":{},\"last_src_update_at\":{},\"last_src_update_error\":{},\"last_build_at\":{},\"last_prewarm_attempt_at\":{},\"last_prewarm_error\":{},\"sources\":[{}]}}",
                builder_status.enabled,
                json_quote(&builder_status.mode),
                builder_status.poll_interval_minutes,
                json_quote(&builder_status.last_src_update_at),
                json_quote(&builder_status.last_src_update_error),
                json_quote(&builder_status.last_build_at),
                json_quote(&builder_status.last_prewarm_attempt_at),
                json_quote(&builder_status.last_prewarm_error),
                builder_sources,
            );
            let active = snapshot.selected.as_ref().map(|candidate| format!(
                "\"active_doh\":{{\"type\":\"https\",\"server_id\":{},\"hostname\":{},\"ipv4\":{},\"ipv6\":{},\"resolved_at\":{},\"selected_at\":{},\"fresh_until\":{},\"generation\":{},\"score\":{},\"check_count\":{},\"latency_ms\":{}}},",
                json_quote(&candidate.server_id), json_quote(&endpoint_hostname(&candidate.url)),
                json_string_array(&candidate.ipv4), json_string_array(&candidate.ipv6),
                json_quote(&rfc3339_utc(candidate.resolved_at)),
                json_quote(&snapshot.selected_at.map(rfc3339_utc).unwrap_or_default()),
                json_quote(&snapshot.fresh_until.map(rfc3339_utc).unwrap_or_default()),
                snapshot.selection_generation, snapshot.score, snapshot.check_count, snapshot.latency_ms,
            )).unwrap_or_default();
            let smartdns =
                smartdns_status_json(&settings, snapshot.smartdns.as_ref(), SystemTime::now());
            let quad_doh = resolver
                .quad_doh
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let (quad_requests, quad_successes, quad_failures) = quad_doh.counters();
            let quad_cache = resolver.quad_cache.stats();
            let quad_latency = quad_doh.latency_status();
            let quad_bulkhead = quad_doh.bulkhead_status();
            let quad_circuit = quad_doh.circuit_status();
            let quad_last_error = quad_doh
                .last_error()
                .map(|error| json_quote(&format!("{error:?}")))
                .unwrap_or_else(|| "null".into());
            let quad_doh_json = format!(
                "{{\"enabled\":true,\"hostname\":{},\"available\":{},\"generation\":{},\"timeout_seconds\":{},\"requests\":{},\"successes\":{},\"failures\":{},\"latency\":{{\"p50_ms\":{},\"p95_ms\":{},\"samples\":{}}},\"bulkhead_limit\":{},\"bulkhead_active\":{},\"bulkhead_queued\":{},\"bulkhead_rejected\":{},\"bulkhead_queue_timeouts\":{},\"bulkhead_queue_wait_samples\":{},\"bulkhead_queue_wait_total_ms\":{},\"bulkhead_queue_wait_max_ms\":{},\"circuit_breaker\":{{\"state\":{},\"consecutive_failures\":{},\"retry_in_ms\":{},\"transitions\":{{\"opened\":{},\"half_opened\":{},\"closed\":{}}}}},\"cache_entries\":{},\"cache_hits\":{},\"stale_cache_hits\":{},\"cache_bytes\":{},\"bootstrap_cache_entries\":{},\"last_error\":{}}}",
                json_quote(quad_doh.endpoint_host()),
                quad_doh.is_available(),
                quad_doh.generation(),
                quad_doh.timeout_seconds(),
                quad_requests,
                quad_successes,
                quad_failures,
                quad_latency.p50_ms,
                quad_latency.p95_ms,
                quad_latency.samples,
                quad_bulkhead.limit,
                quad_bulkhead.active,
                quad_bulkhead.queued,
                quad_bulkhead.rejected,
                quad_bulkhead.queue_timeouts,
                quad_bulkhead.queue_wait_samples,
                quad_bulkhead.queue_wait_total_ms,
                quad_bulkhead.queue_wait_max_ms,
                json_quote(quad_circuit.mode),
                quad_circuit.consecutive_failures,
                quad_circuit.retry_in_ms,
                quad_circuit.open_transitions,
                quad_circuit.half_open_transitions,
                quad_circuit.close_transitions,
                quad_cache.entries,
                quad_cache.hits,
                quad_cache.stale_hits,
                quad_cache.bytes,
                quad_doh.bootstrap_cache_entries(),
                quad_last_error,
            );
            let smart_hosts_json = format!(
                "{{\"enabled\":{},\"source_sha256\":{},\"source_domains\":{},\"smartdns_list_sha256\":{},\"smartdns_list_generation\":{},\"smartdns_list_domains\":{},\"smartdns_candidate_domains\":{},\"smartdns_sentinel_domains\":{},\"source_ipv4_candidates\":{},\"cache_domains\":{},\"cache_ipv4\":{},\"probe_successes\":{},\"probe_failures\":{},\"active_operations\":{},\"active_probes\":{},\"last_error\":{}}}",
                smart_hosts_status.enabled,
                json_quote(&smart_hosts_status.source_sha256),
                smart_hosts_status.source_domains,
                json_quote(&smart_hosts_status.smartdns_list_sha256),
                json_quote(&smart_hosts_status.smartdns_list_generation),
                smart_hosts_status.smartdns_list_domains,
                smart_hosts_status.smartdns_candidate_domains,
                smart_hosts_status.smartdns_sentinel_domains,
                smart_hosts_status.source_ipv4_candidates,
                smart_hosts_status.cache_domains,
                smart_hosts_status.cache_ipv4,
                smart_hosts_status.probe_successes,
                smart_hosts_status.probe_failures,
                smart_hosts_status.active_operations,
                smart_hosts_status.active_probes,
                json_quote(&smart_hosts_status.last_error),
            );
            let cache_json = format!(
                "{{\"enabled\":{},\"entries\":{},\"max_entries\":{},\"bytes\":{},\"max_bytes\":{}}}",
                settings.cache_limits.enabled,
                cache.entries,
                settings.cache_limits.max_entries,
                cache.bytes,
                settings.cache_limits.max_bytes,
            );
            let route_decisions_json = format!(
                "{{\"local_hosts\":{},\"reserved_name\":{},\"a_only_nodata\":{},\"refused\":{},\"smart_hosts\":{},\"smartdns\":{},\"quad\":{},\"unavailable\":{},\"invalid_name\":{},\"smart_hosts_cache_hit\":{},\"smart_hosts_cache_miss\":{},\"quad_cache_hit\":{},\"quad_cache_miss\":{}}}",
                resolver.route_local_hosts.load(Ordering::Relaxed),
                resolver.route_reserved_name.load(Ordering::Relaxed),
                resolver.route_disabled_nodata.load(Ordering::Relaxed),
                resolver.route_refused.load(Ordering::Relaxed),
                resolver.route_smart_hosts.load(Ordering::Relaxed),
                resolver.route_smartdns.load(Ordering::Relaxed),
                resolver.route_quad.load(Ordering::Relaxed),
                resolver.route_unavailable.load(Ordering::Relaxed),
                resolver.route_invalid_name.load(Ordering::Relaxed),
                resolver.route_smart_hosts_cache_hit.load(Ordering::Relaxed),
                resolver
                    .route_smart_hosts_cache_miss
                    .load(Ordering::Relaxed),
                resolver.route_quad_cache_hit.load(Ordering::Relaxed),
                resolver.route_quad_cache_miss.load(Ordering::Relaxed),
            );
            format!(
                concat!(
                    "{{\"id\":{},\"version\":{},\"started_at\":{},\"updated_at\":{},",
                    "\"dns_udp\":{},\"dns_tcp\":{},\"http\":{},\"config\":\"ok\",",
                    "\"cache\":{},{}",
                    "\"route_decisions\":{},",
                    "\"dns_server\":{},",
                    "\"groups\":{},\"doh_bootstrap\":{},",
                    "\"smartdns\":{},\"quad_doh\":{},",
                    "\"src_updater\":{},\"smartdns_prewarmer\":{},",
                    "\"smart_hosts\":{},\"smart_hosts_builder\":{},",
                    "\"gemini_api\":{},\"queries\":{},\"cache_hits\":{},\"dns_coalesced\":{},\"stale_cache_hits\":{},",
                    "\"failures\":{},\"bootstrap_extra_attempts\":{},\"hedge_wins\":{},\"dns_quality_rejections\":{},",
                    "\"doh_forward_p50_ms\":{},\"doh_forward_p95_ms\":{},\"doh_forward_samples\":{},\"process\":{},\"last_reload\":{},\"last_error\":{},",
                    "\"active_udp\":{},\"udp_queue_depth\":{},\"udp_dropped\":{},\"active_tcp\":{},\"tcp_rejected\":{}}}"
                ),
                json_quote(&plugin_id),
                json_quote(&plugin_version),
                json_quote(&rfc3339_utc(started_at)),
                json_quote(&rfc3339_utc(updated_at)),
                json_quote(&settings.dns_listen_udp),
                json_quote(&settings.dns_listen_tcp),
                json_quote(&settings.http_listen),
                cache_json,
                active,
                route_decisions_json,
                dns_stats_json,
                groups_json,
                doh_bootstrap_json,
                smartdns,
                quad_doh_json,
                src_updater_json,
                smartdns_prewarmer_json,
                smart_hosts_json,
                builder_json,
                json_quote(if settings.gemini_enabled {
                    "enabled"
                } else {
                    "disabled"
                }),
                resolver.queries.load(Ordering::Relaxed),
                cache.hits,
                resolver.dns_coalesced.load(Ordering::Relaxed),
                cache.stale_hits,
                resolver.failures.load(Ordering::Relaxed),
                resolver.bootstrap_extra_attempts.load(Ordering::Relaxed),
                resolver.hedge_wins.load(Ordering::Relaxed),
                resolver.dns_quality_rejections.load(Ordering::Relaxed),
                resolver.forward_latency.percentile_ms(50),
                resolver.forward_latency.percentile_ms(95),
                resolver.forward_latency.sample_count(),
                process_metrics_json(),
                last_reload,
                last_error,
                dns_stats.active_udp,
                dns_stats.udp_queue_depth,
                dns_stats.udp_dropped,
                dns_stats.active_tcp,
                dns_stats.tcp_rejected,
            )
        })
    }

    #[cfg(test)]
    pub fn targets(&self) -> &[ProbeTarget] {
        &self.targets
    }
    #[cfg(test)]
    pub fn endpoints(&self) -> &[UpstreamEndpoint] {
        &self.endpoints
    }
    pub fn run_cycle_until(
        &mut self,
        now: SystemTime,
        shutdown: &AtomicBool,
    ) -> Result<SelectionCycle, SelectionCycleError> {
        if shutdown.load(Ordering::Acquire) {
            return Ok(SelectionCycle {
                candidates: Vec::new(),
                results: Vec::new(),
                selection: None,
            });
        }
        let previous = self.selector.last_selection();
        let bootstrap_started = Instant::now();
        let mut cycle = match crate::active_doh_cycle::prepare_selection_cycle_until(
            &self.endpoints,
            &self.bootstrap_resolvers,
            &self.targets,
            ProbePlan::new(true, self.config.ipv6_enabled),
            &[],
            DEFAULT_LOOKUP_TIMEOUT,
            DEFAULT_PROBE_TIMEOUT,
            DEFAULT_PROBE_WORKERS,
            self.config_generation,
            previous.as_ref().map(|selection| &selection.candidate),
            now,
            shutdown,
        ) {
            Ok(cycle) => cycle,
            Err(error) => {
                crate::logging::emit(
                    "WARN",
                    format_args!("ACTIVE_DOH bootstrap refresh failed reason={error:?}"),
                );
                return Err(error);
            }
        };
        if shutdown.load(Ordering::Acquire) {
            return Ok(cycle);
        }
        let bootstrap_resolved = cycle
            .candidates
            .iter()
            .filter(|candidate| !candidate.ipv4.is_empty() || !candidate.ipv6.is_empty())
            .count();
        let bootstrap_cached = cycle
            .candidates
            .iter()
            .filter(|candidate| candidate.candidate_source == "cache")
            .count();
        let bootstrap_failed = cycle
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.resolution_error.is_some() && candidate.candidate_source != "cache"
            })
            .count();
        let endpoint_probe_successes = cycle
            .candidates
            .iter()
            .flat_map(|candidate| candidate.endpoint_probes.iter())
            .filter(|probe| probe.success)
            .count();
        let endpoint_probe_failures = cycle
            .candidates
            .iter()
            .flat_map(|candidate| candidate.endpoint_probes.iter())
            .filter(|probe| !probe.success)
            .count();
        crate::logging::emit(
            if bootstrap_failed > 0 { "WARN" } else { "INFO" },
            format_args!(
                "ACTIVE_DOH bootstrap refresh completed configured={} candidates={} not_refreshed_or_invalid={} resolved={} cached_ip_fallback={} resolution_failed={} endpoint_probe_successes={} endpoint_probe_failures={} duration_ms={}",
                self.endpoints.len(),
                cycle.candidates.len(),
                self.endpoints.len().saturating_sub(cycle.candidates.len()),
                bootstrap_resolved,
                bootstrap_cached,
                bootstrap_failed,
                endpoint_probe_successes,
                endpoint_probe_failures,
                bootstrap_started.elapsed().as_millis()
            ),
        );

        for candidate in &cycle.candidates {
            for probe in candidate
                .endpoint_probes
                .iter()
                .filter(|probe| !probe.success)
            {
                crate::logging::emit(
                    "WARN",
                    format_args!(
                        "ACTIVE_DOH endpoint probe failed server={} ip={} error={}",
                        candidate.server_id,
                        probe.ip,
                        probe.error.as_deref().unwrap_or("unknown")
                    ),
                );
            }
        }

        let previous_snapshot = self
            .resolver
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let mut gemini_states = BTreeMap::new();
        let mut gemini_errors = BTreeMap::new();
        let mut gemini_required_failures = BTreeSet::new();
        let mut gemini_durations = BTreeMap::new();
        let gemini_config = self.config.gemini_api.clone();
        let group = &self.config.groups[0];
        let gemini_enabled_for_group = gemini_config.enabled && group.id == gemini_config.group_id;

        if gemini_enabled_for_group && !shutdown.load(Ordering::Acquire) {
            if let Some(data_dir) = self.data_dir.as_deref() {
                let mut due_candidates = Vec::new();
                for candidate in &cycle.candidates {
                    let due = self
                        .last_gemini
                        .get(&candidate.server_id)
                        .is_none_or(|last| {
                            now.duration_since(*last).unwrap_or_default()
                                >= Duration::from_secs(gemini_config.interval_seconds)
                        });
                    if due {
                        self.last_gemini.insert(candidate.server_id.clone(), now);
                        due_candidates.push(candidate.clone());
                    } else {
                        gemini_states.insert(candidate.server_id.clone(), "not_due".to_owned());
                    }
                }

                // Run per-upstream Gemini checks independently like the Go
                // health worker. Their outcomes update group health only; the
                // ActiveDoH selector continues to consume DNS/HTTPS results.
                let gemini_results = Mutex::new(Vec::with_capacity(due_candidates.len()));
                let probe_timeout = self
                    .config
                    .doh_timeout()
                    .saturating_add(Duration::from_secs(5));
                thread::scope(|scope| {
                    for candidate in due_candidates {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let gemini_results = &gemini_results;
                        let config = &gemini_config;
                        scope.spawn(move || {
                            if shutdown.load(Ordering::Acquire) {
                                return;
                            }
                            let started = std::time::Instant::now();
                            let result = crate::gemini::probe_until(
                                data_dir,
                                config,
                                &candidate,
                                probe_timeout,
                                shutdown,
                            );
                            gemini_results
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .push((candidate.server_id, result, started.elapsed()));
                        });
                    }
                });
                for (server_id, result, elapsed) in gemini_results
                    .into_inner()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                {
                    gemini_durations.insert(
                        server_id.clone(),
                        elapsed.as_millis().min(u64::MAX as u128) as u64,
                    );
                    match result {
                        Ok(_text) => {
                            gemini_states.insert(server_id, "ok".to_owned());
                        }
                        Err(error) => {
                            gemini_states.insert(server_id.clone(), "failed".to_owned());
                            if gemini_config.required_for_group && !error.auth_or_quota {
                                gemini_required_failures.insert(server_id.clone());
                            }
                            gemini_errors.insert(server_id.clone(), error.message.clone());
                            crate::logging::emit(
                                "WARN",
                                format_args!(
                                    "Gemini API probe failed group={} upstream={} error={}",
                                    gemini_config.group_id, server_id, error.message
                                ),
                            );
                        }
                    }
                }
            } else {
                for candidate in &cycle.candidates {
                    gemini_states.insert(candidate.server_id.clone(), "not_checked".into());
                }
            }
        } else {
            for upstream_id in &group.upstreams {
                gemini_states.insert(upstream_id.clone(), "disabled".into());
            }
        }
        for upstream_id in &group.upstreams {
            gemini_states.entry(upstream_id.clone()).or_insert_with(|| {
                if gemini_enabled_for_group {
                    "not_checked"
                } else {
                    "disabled"
                }
                .into()
            });
        }

        // Gemini affects the group's health state according to RequiredForGroup,
        // but must not become a DNS ProbeResult or alter ActiveDoH scoring.
        if shutdown.load(Ordering::Acquire) {
            return Ok(cycle);
        }
        // Selector generation and the published resolver snapshot must move
        // atomically from the DNS cache's point of view. Otherwise a cache hit
        // could observe the old snapshot after the selector has already switched.
        let _cache_scope_guard = self
            .resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cycle.selection = self.selector.select(&cycle.candidates, &cycle.results, now);

        let mut upstream_health = BTreeMap::new();
        for upstream_id in &group.upstreams {
            let results = cycle
                .results
                .iter()
                .filter(|result| result.server_id == *upstream_id)
                .collect::<Vec<_>>();
            let required_failed =
                self.targets
                    .iter()
                    .filter(|target| target.required)
                    .any(|target| {
                        results
                            .iter()
                            .find(|result| result.domain == target.domain)
                            .is_none_or(|result| !result.success)
                    });
            let gemini_required_failed = gemini_required_failures.contains(upstream_id);
            let ok = !required_failed && !gemini_required_failed;
            let previous_health = previous_snapshot
                .upstream_health
                .get(upstream_id)
                .cloned()
                .unwrap_or_default();
            let (state, success_streak, failure_streak) = if ok {
                let success = previous_health.success_streak.saturating_add(1);
                let state = if success >= self.config.health.success_threshold
                    || previous_health.state.is_empty() && self.config.health.success_threshold == 1
                {
                    "up"
                } else if previous_health.state.is_empty() {
                    "unknown"
                } else {
                    previous_health.state.as_str()
                };
                (state.to_owned(), success, 0)
            } else {
                let failure = previous_health.failure_streak.saturating_add(1);
                let state = if failure >= self.config.health.failure_threshold {
                    "down"
                } else if previous_health.state.is_empty() {
                    "unknown"
                } else {
                    previous_health.state.as_str()
                };
                (state.to_owned(), 0, failure)
            };
            let duration_ms = results
                .iter()
                .fold(0u64, |total, result| {
                    total.saturating_add(result.duration.as_millis().min(u64::MAX as u128) as u64)
                })
                .saturating_add(
                    gemini_durations
                        .get(upstream_id)
                        .copied()
                        .unwrap_or_default(),
                );
            let failed_dns_check = results
                .iter()
                .find(|result| result.required && !result.success);
            let last_error = if gemini_required_failed {
                gemini_errors
                    .get(upstream_id)
                    .cloned()
                    .unwrap_or_else(|| "required Gemini API check failed".into())
            } else if let Some(result) = failed_dns_check {
                if result.error.is_empty() {
                    format!("{}: required DNS/HTTPS check failed", result.domain)
                } else {
                    format!("{}: {}", result.domain, result.error)
                }
            } else if required_failed {
                self.targets
                    .iter()
                    .find(|target| {
                        target.required
                            && !results.iter().any(|result| result.domain == target.domain)
                    })
                    .map(|target| {
                        format!(
                            "{}: CheckExecutor did not produce an observation",
                            target.domain
                        )
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let checks_json = format!(
                "[{}]",
                results
                    .iter()
                    .map(|result| {
                        let mut fields = vec![
                            format!("\"domain\":{}", json_quote(&result.domain)),
                            format!("\"required\":{}", result.required),
                            format!("\"dns_ok\":{}", result.dns_ok),
                            format!("\"http_checked\":{}", result.http_checked),
                            format!("\"http_ok\":{}", result.http_ok),
                        ];
                        if let Some(status) = result.http_status {
                            fields.push(format!("\"http_status\":{status}"));
                        }
                        if !result.addresses.is_empty() {
                            let addresses = format!(
                                "[{}]",
                                result
                                    .addresses
                                    .iter()
                                    .map(|address| json_quote(address))
                                    .collect::<Vec<_>>()
                                    .join(",")
                            );
                            fields.push(format!("\"addresses\":{addresses}"));
                        }
                        if !result.error.is_empty() {
                            fields.push(format!("\"error\":{}", json_quote(&result.error)));
                        }
                        format!("{{{}}}", fields.join(","))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let last_http_status = results.iter().rev().find_map(|result| result.http_status);
            upstream_health.insert(
                upstream_id.clone(),
                UpstreamHealthStatus {
                    state,
                    success_streak,
                    failure_streak,
                    last_check_ms: now
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis(),
                    check_duration_ms: duration_ms,
                    last_error,
                    last_http_status,
                    checks_json,
                    gemini_api_state: gemini_states.get(upstream_id).cloned().unwrap_or_else(
                        || {
                            if gemini_config.enabled {
                                "not_checked"
                            } else {
                                "disabled"
                            }
                            .into()
                        },
                    ),
                },
            );
        }

        let selected = cycle.selection.as_ref();
        let smartdns = selected.and_then(|selection| {
            build_smartdns_address(
                &selection.candidate,
                selection.generation,
                self.config.ipv6_enabled,
                previous_snapshot.smartdns.as_ref(),
                now,
            )
        });
        if shutdown.load(Ordering::Acquire) {
            return Ok(cycle);
        }
        let published = ResolverSnapshot {
            selected: selected.map(|selection| selection.candidate.clone()),
            config_generation: self.config_generation,
            fallbacks: selected
                .map(|selection| {
                    self.selector
                        .healthy_fallback_candidates(&selection.candidate.server_id)
                })
                .unwrap_or_default(),
            selection_generation: self.selector.generation(),
            selected_at: selected.map(|selection| selection.selected_at),
            fresh_until: selected.map(|selection| selection.fresh_until),
            smartdns,
            score: selected.map_or(0, |selection| selection.score),
            check_count: selected.map_or(0, |selection| selection.check_count),
            latency_ms: selected.map_or(0, |selection| {
                selection.latency.as_millis().min(u64::MAX as u128) as u64
            }),
            candidates: cycle.candidates.clone(),
            probe_results: cycle.results.clone(),
            upstream_health,
        };
        let alternate_ip_attempts = DOH_ALTERNATE_IP_ATTEMPTS.swap(0, Ordering::Relaxed);
        if alternate_ip_attempts > 0 {
            crate::logging::emit(
                "INFO",
                format_args!(
                    "DOH alternate_endpoint_ip_attempts_since_last_cycle={alternate_ip_attempts}"
                ),
            );
        }
        emit_forward_diagnostics();
        for (level, line) in publication_log_lines(
            &previous_snapshot,
            &published,
            self.config
                .groups
                .first()
                .map_or("", |group| group.id.as_str()),
            self.targets.len(),
        ) {
            crate::logging::emit(level, format_args!("{line}"));
        }
        let probe_scope = (published.config_generation, published.selection_generation);
        *self
            .resolver
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = published;
        drop(_cache_scope_guard);
        self.resolver
            .smart_hosts
            .set_probe_scope(probe_scope.0, probe_scope.1);
        Ok(cycle)
    }

    /// Run immediately and then follow the production retry cadence. A closed
    /// channel stops the service; sending a unit value requests an early cycle.
    pub fn run(self, wake_or_stop: Receiver<()>, shutdown: Arc<AtomicBool>) {
        let service = std::cell::RefCell::new(self);
        let reload_interval = Duration::from_secs(service.borrow().config.reload_interval_seconds);
        let prewarmer_resolver = Arc::clone(&service.borrow().resolver);
        let prewarmer_data_dir = service.borrow().data_dir.clone();
        let prewarmer_shutdown = Arc::new(AtomicBool::new(false));
        let (prewarmer_wake_tx, prewarmer_wake_rx) = mpsc::sync_channel(1);
        let prewarmer_shutdown_for_thread = Arc::clone(&prewarmer_shutdown);
        let prewarmer_thread = prewarmer_data_dir
            .map(|data_dir| {
                let resolver = Arc::clone(&prewarmer_resolver);
                thread::Builder::new()
                    .name("smartdns-prewarmer".into())
                    .spawn(move || {
                        smartdns_prewarmer_worker(
                            prewarmer_wake_rx,
                            prewarmer_shutdown_for_thread,
                            resolver,
                            data_dir,
                        );
                    })
            })
            .transpose()
            .map_err(|error| {
                crate::logging::emit(
                    "ERROR",
                    format_args!("could not start SmartDNS Prewarmer worker: {error}"),
                );
            })
            .ok()
            .flatten();

        let health_interval =
            Duration::from_secs(service.borrow().config.health.interval_seconds.min(300));
        let retry_base = Duration::from_secs(15);
        let cycle_failures = std::cell::Cell::new(0u32);
        ProbeSchedule::new(health_interval, retry_base).run_with_dynamic_intervals(
            wake_or_stop,
            reload_interval,
            || {
                let before = service.borrow().config.smart_hosts_enabled;
                let reload_result = service.borrow_mut().reload_from_disk();
                match reload_result {
                    Ok(changed) => {
                        if changed {
                            let current = service.borrow();
                            crate::logging::emit(
                                "INFO",
                                format_args!(
                                    "CONFIG reloaded upstreams={} groups={} checks={} local_hosts={}",
                                    current.config.upstreams.len(),
                                    current.config.groups.len(),
                                    current.targets.len(),
                                    current.config.local_hosts.len()
                                ),
                            );
                            if before != current.config.smart_hosts_enabled {
                                crate::logging::emit(
                                    "INFO",
                                    format_args!(
                                        "SMART_HOSTS {}",
                                        if current.config.smart_hosts_enabled { "enabled" } else { "disabled" }
                                    ),
                                );
                            }
                        }
                        *service
                            .borrow()
                            .resolver
                            .last_reload
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                            Some(SystemTime::now());
                        *service
                            .borrow()
                            .resolver
                            .last_error
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                        if changed {
                            let _ = prewarmer_wake_tx.try_send(());
                        }
                        changed
                    }
                    Err(error) => {
                        *service
                            .borrow()
                            .resolver
                            .last_error
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.clone());
                        crate::logging::emit(
                            "WARN",
                            format_args!("configuration reload rejected: {error}"),
                        );
                        false
                    }
                }
            },
            || Duration::from_secs(service.borrow().config.reload_interval_seconds),
            || Duration::from_secs(service.borrow().config.health.interval_seconds.min(300)),
            || {
                if shutdown.load(Ordering::Acquire) {
                    return false;
                }
                let cycle = service
                    .borrow_mut()
                    .run_cycle_until(SystemTime::now(), &shutdown);
                let selected = cycle.as_ref().is_ok_and(|value| value.selection.is_some());
                if let Err(error) = &cycle
                    && !shutdown.load(Ordering::Acquire)
                {
                    crate::logging::emit(
                        "WARN",
                        format_args!("ACTIVE_DOH selection cycle failed: {error:?}"),
                    );
                }
                if selected {
                    if cycle_failures.replace(0) > 0 {
                        crate::logging::emit(
                            "INFO",
                            format_args!("CHECK_EXECUTOR selection recovered; shared cadence restored"),
                        );
                    }
                    let _ = prewarmer_wake_tx.try_send(());
                } else if !shutdown.load(Ordering::Acquire) {
                    let failures = cycle_failures.get().saturating_add(1);
                    cycle_failures.set(failures);
                    crate::logging::emit(
                        "WARN",
                        format_args!(
                            "CHECK_EXECUTOR no active selection; shared cycle retry scheduled failures={failures}"
                        ),
                    );
                }
                selected
            },
        );

        // A SmartDNS prewarm probe can be in flight while the DNS daemon receives a
        // termination signal. Stop scheduling new work and wait only for the
        // bounded in-flight HTTPS/DoH requests to return.
        prewarmer_shutdown.store(true, Ordering::Release);
        drop(prewarmer_wake_tx);
        if let Some(handle) = prewarmer_thread
            && handle.join().is_err()
        {
            crate::logging::emit("ERROR", format_args!("SmartDNS Prewarmer worker panicked"));
        }
    }
}

fn smartdns_prewarmer_worker(
    wake: Receiver<()>,
    shutdown: Arc<AtomicBool>,
    resolver: Arc<SharedResolver>,
    data_dir: PathBuf,
) {
    let poll_minutes = {
        let settings = resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::smart_hosts_builder::normalize_poll_interval(
            settings.smart_hosts_source_poll_interval_minutes,
        )
    };
    crate::logging::emit(
        "INFO",
        format_args!("SMARTDNS_PREWARMER started poll_interval={poll_minutes}m"),
    );
    smartdns_prewarmer_loop(wake, shutdown, resolver, data_dir);
    crate::logging::emit("INFO", format_args!("SMARTDNS_PREWARMER stopped"));
}

fn smartdns_prewarmer_loop(
    wake: Receiver<()>,
    shutdown: Arc<AtomicBool>,
    resolver: Arc<SharedResolver>,
    data_dir: PathBuf,
) {
    let mut first_cycle = true;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let poll_interval = {
            let settings = resolver
                .settings
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Duration::from_secs(
                crate::smart_hosts_builder::normalize_poll_interval(
                    settings.smart_hosts_source_poll_interval_minutes,
                )
                .saturating_mul(60),
            )
        };
        let periodic_due = if first_cycle {
            false
        } else {
            match wake.recv_timeout(poll_interval) {
                Ok(()) => false,
                Err(RecvTimeoutError::Timeout) => true,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        };
        first_cycle = false;
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let settings = resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !settings.smart_hosts_enabled || !resolver.smart_hosts.status().enabled {
            continue;
        }

        let pool = resolver_pool_snapshot(&resolver);
        let src_generation = resolver.smart_hosts.source_hash();
        let prewarm_state = crate::smart_hosts_builder::load_prewarm_state(&data_dir);
        let current_fingerprint =
            crate::smart_hosts_builder::prewarm_fingerprint(&src_generation, &pool.resolver_ips());
        let incomplete = resolver.smart_hosts.domains_without_candidates() > 0;
        let should_run = crate::smart_hosts_builder::needs_build(
            &prewarm_state,
            periodic_due,
            incomplete,
            &current_fingerprint,
        );
        if !should_run {
            continue;
        }

        match crate::smart_hosts_builder::run_cycle(
            &data_dir,
            &resolver.smart_hosts,
            pool,
            || resolver_pool_snapshot(&resolver),
            &shutdown,
        ) {
            Ok(result) if result.published => {
                crate::logging::emit(
                    "INFO",
                    format_args!(
                        "SMARTDNS_PREWARMER published domains={} warmed_domains={} checked_pairs={} resolvers={}",
                        result.domain_count,
                        result.candidate_domain_count,
                        result.checked_pairs,
                        result.resolver_count
                    ),
                );
            }
            Ok(_) => {
                crate::logging::emit(
                    "INFO",
                    format_args!(
                        "SMARTDNS_PREWARMER cycle finished without publication; candidates unchanged"
                    ),
                );
            }
            Err(error) => {
                crate::logging::emit(
                    "WARN",
                    format_args!("SMARTDNS_PREWARMER cycle deferred: {error}"),
                );
            }
        }
    }
}

fn resolver_pool_snapshot(resolver: &SharedResolver) -> crate::smart_hosts_builder::ResolverPool {
    let snapshot = resolver
        .snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    crate::smart_hosts_builder::ResolverPool {
        selected: snapshot.selected,
        candidates: snapshot.candidates,
        probe_results: snapshot.probe_results,
        selection_generation: snapshot.selection_generation,
    }
}

fn restore_question_wire_case(response: &mut [u8], query: &[u8]) {
    let (Some((_, _, _, query_end)), Some((_, _, _, response_end))) =
        (question_info(query), question_info(response))
    else {
        return;
    };
    if query_end == response_end && query_end <= response.len() && query_end <= query.len() {
        response[12..query_end].copy_from_slice(&query[12..query_end]);
    }
}

#[derive(Debug)]
struct ForwardAttemptResult {
    response: Result<Vec<u8>, doh_client::DohError>,
    elapsed: Duration,
    hedged: bool,
}

#[derive(Debug, Default)]
struct CandidateForwardOutcome {
    response: Option<Vec<u8>>,
    elapsed: Duration,
    hedge_win: bool,
    quality_rejections: u64,
    attempts: u64,
}

fn doh_retry_error_category(error: &doh_client::DohError) -> Option<&'static str> {
    match error {
        doh_client::DohError::Transport => Some("transport"),
        doh_client::DohError::HttpStatus(_) => Some("http"),
        doh_client::DohError::InvalidDnsResponse
        | doh_client::DohError::InvalidContentType
        | doh_client::DohError::ResponseTooLarge
        | doh_client::DohError::PeerMismatch
        | doh_client::DohError::InvalidEndpoint => Some("invalid_response"),
        doh_client::DohError::Cancelled => None,
    }
}

fn record_doh_retry_error(error: &doh_client::DohError) {
    match doh_retry_error_category(error) {
        Some("transport") => {
            DOH_RETRY_TRANSPORT.fetch_add(1, Ordering::Relaxed);
        }
        Some("http") => {
            DOH_RETRY_HTTP.fetch_add(1, Ordering::Relaxed);
        }
        Some("invalid_response") => {
            DOH_RETRY_RESPONSE.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

fn upstream_response_requires_fallback(response: &[u8]) -> bool {
    let rcode = response.get(3).map_or(0, |flags| flags & 0x0f);
    let truncated = response.get(2).is_some_and(|flags| flags & 0x02 != 0);
    rcode == 2 || rcode == 5 || truncated
}

fn should_try_next_candidate(response: &[u8], has_next: bool) -> bool {
    has_next && upstream_response_requires_fallback(response)
}

fn forward_candidate_hedged_with<F>(
    candidate: &Candidate,
    query: &[u8],
    deadline: Instant,
    timeout: Duration,
    shutdown: Option<&AtomicBool>,
    send: F,
) -> CandidateForwardOutcome
where
    F: Fn(IpAddr, Vec<u8>, Duration, Arc<AtomicBool>) -> Result<Vec<u8>, doh_client::DohError>
        + Send
        + Sync
        + 'static,
{
    forward_candidate_hedged_with_gate(
        candidate,
        query,
        deadline,
        timeout,
        shutdown,
        &DOH_FORWARD_ATTEMPT_GATE,
        send,
    )
}

fn forward_candidate_hedged_with_gate<F>(
    candidate: &Candidate,
    query: &[u8],
    deadline: Instant,
    timeout: Duration,
    shutdown: Option<&AtomicBool>,
    gate: &'static DnsRequestGate,
    send: F,
) -> CandidateForwardOutcome
where
    F: Fn(IpAddr, Vec<u8>, Duration, Arc<AtomicBool>) -> Result<Vec<u8>, doh_client::DohError>
        + Send
        + Sync
        + 'static,
{
    let mut ips = Vec::new();
    for probe in candidate
        .endpoint_probes
        .iter()
        .filter(|probe| probe.success)
    {
        if let Ok(ip) = probe.ip.parse::<IpAddr>()
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    if ips.is_empty()
        || timeout.is_zero()
        || shutdown.is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return CandidateForwardOutcome::default();
    }

    let send = Arc::new(send);
    let (tx, rx) = mpsc::channel::<ForwardAttemptResult>();
    let mut next_ip = 0usize;
    let mut active = 0usize;
    let mut attempts = 0u64;
    let mut hedge_launched = false;
    let mut quality_retry_launched = false;
    let hedge_delay = doh_client::pooled_dns_hedge_delay(&candidate.url, &ips, DOH_HEDGE_DELAY);
    let mut hedge_deadline = Instant::now() + hedge_delay;
    let mut last_quality_response: Option<(Vec<u8>, Duration)> = None;
    let mut quality_rejections = 0u64;
    let cancellation_flags = Arc::new(Mutex::new(Vec::<Arc<AtomicBool>>::new()));
    let cancel_attempts = || {
        for flag in cancellation_flags
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            flag.store(true, Ordering::Release);
        }
    };

    let launch = |ip: IpAddr,
                  hedged: bool,
                  tx: mpsc::Sender<ForwardAttemptResult>,
                  send: Arc<F>,
                  query: Vec<u8>,
                  request_timeout: Duration| {
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return false;
        }
        let Some(permit) = gate.try_acquire() else {
            return false;
        };
        let cancellation = Arc::new(AtomicBool::new(false));
        cancellation_flags
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Arc::clone(&cancellation));
        let launched = thread::Builder::new()
            .name("doh-forward".into())
            .spawn(move || {
                let _permit = permit;
                let started = Instant::now();
                let response = send(ip, query, request_timeout, cancellation);
                let _ = tx.send(ForwardAttemptResult {
                    response,
                    elapsed: started.elapsed(),
                    hedged,
                });
            })
            .is_ok();
        if launched && hedged {
            DOH_HEDGE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        }
        launched
    };

    let first_timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
    if first_timeout.is_zero() {
        return CandidateForwardOutcome::default();
    }
    if !launch(
        ips[next_ip],
        false,
        tx.clone(),
        Arc::clone(&send),
        query.to_vec(),
        first_timeout,
    ) {
        return CandidateForwardOutcome::default();
    }
    next_ip += 1;
    active += 1;
    attempts += 1;

    while active > 0 || next_ip < ips.len() {
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            cancel_attempts();
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = if !hedge_launched && next_ip < ips.len() {
            hedge_deadline
                .saturating_duration_since(Instant::now())
                .min(remaining)
        } else {
            remaining
        };
        let wait = shutdown.map_or(wait, |_| wait.min(Duration::from_millis(10)));
        match rx.recv_timeout(wait) {
            Ok(result) => {
                active = active.saturating_sub(1);
                match result.response {
                    Ok(response) => {
                        let rcode = response.get(3).map_or(0, |flags| flags & 0x0f);
                        if rcode == 2 || rcode == 5 {
                            quality_rejections = quality_rejections.saturating_add(1);
                            DOH_RETRY_SERVFAIL_REFUSED.fetch_add(1, Ordering::Relaxed);
                            last_quality_response = Some((response, result.elapsed));
                            if !quality_retry_launched && active == 0 && next_ip < ips.len() {
                                quality_retry_launched = true;
                                let request_timeout =
                                    timeout.min(deadline.saturating_duration_since(Instant::now()));
                                if !request_timeout.is_zero() {
                                    if launch(
                                        ips[next_ip],
                                        false,
                                        tx.clone(),
                                        Arc::clone(&send),
                                        query.to_vec(),
                                        request_timeout,
                                    ) {
                                        next_ip += 1;
                                        active += 1;
                                        attempts += 1;
                                        DOH_ALTERNATE_IP_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
                                    } else if let Some((response, elapsed)) =
                                        last_quality_response.take()
                                    {
                                        cancel_attempts();
                                        return CandidateForwardOutcome {
                                            response: Some(response),
                                            elapsed,
                                            quality_rejections,
                                            attempts,
                                            ..CandidateForwardOutcome::default()
                                        };
                                    }
                                }
                            } else if active == 0
                                && (quality_retry_launched || next_ip >= ips.len())
                                && let Some((response, elapsed)) = last_quality_response.take()
                            {
                                cancel_attempts();
                                return CandidateForwardOutcome {
                                    response: Some(response),
                                    elapsed,
                                    quality_rejections,
                                    attempts,
                                    ..CandidateForwardOutcome::default()
                                };
                            }
                        } else if response.get(2).is_some_and(|flags| flags & 0x02 != 0) {
                            quality_rejections = quality_rejections.saturating_add(1);
                            DOH_RETRY_TRUNCATED.fetch_add(1, Ordering::Relaxed);
                            if next_ip < ips.len() {
                                let request_timeout =
                                    timeout.min(deadline.saturating_duration_since(Instant::now()));
                                if !request_timeout.is_zero() {
                                    if launch(
                                        ips[next_ip],
                                        active > 0,
                                        tx.clone(),
                                        Arc::clone(&send),
                                        query.to_vec(),
                                        request_timeout,
                                    ) {
                                        next_ip += 1;
                                        active += 1;
                                        attempts += 1;
                                        DOH_ALTERNATE_IP_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        // A truncated response must not consume the
                                        // only opportunity to try the remaining IP.
                                        hedge_deadline = Instant::now() + Duration::from_millis(10);
                                        hedge_launched = false;
                                    }
                                }
                            }
                        } else {
                            cancel_attempts();
                            return CandidateForwardOutcome {
                                response: Some(response),
                                elapsed: result.elapsed,
                                hedge_win: result.hedged,
                                quality_rejections,
                                attempts,
                            };
                        }
                    }
                    Err(error) => {
                        if next_ip < ips.len() {
                            let request_timeout =
                                timeout.min(deadline.saturating_duration_since(Instant::now()));
                            if !request_timeout.is_zero() {
                                let hedged = active > 0;
                                if launch(
                                    ips[next_ip],
                                    hedged,
                                    tx.clone(),
                                    Arc::clone(&send),
                                    query.to_vec(),
                                    request_timeout,
                                ) {
                                    next_ip += 1;
                                    active += 1;
                                    attempts += 1;
                                    DOH_ALTERNATE_IP_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
                                    record_doh_retry_error(&error);
                                    if !hedged {
                                        hedge_deadline = Instant::now() + hedge_delay;
                                        hedge_launched = false;
                                    }
                                } else {
                                    // A full gate is transient: preserve the
                                    // remaining IP and retry before the deadline.
                                    hedge_deadline = Instant::now() + Duration::from_millis(10);
                                    hedge_launched = false;
                                }
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !hedge_launched && next_ip < ips.len() && Instant::now() >= hedge_deadline {
                    let request_timeout =
                        timeout.min(deadline.saturating_duration_since(Instant::now()));
                    if !request_timeout.is_zero() {
                        if launch(
                            ips[next_ip],
                            active > 0,
                            tx.clone(),
                            Arc::clone(&send),
                            query.to_vec(),
                            request_timeout,
                        ) {
                            next_ip += 1;
                            active += 1;
                            attempts += 1;
                            DOH_ALTERNATE_IP_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
                            hedge_launched = true;
                        } else {
                            // The global attempt gate may be temporarily full.
                            // Retry after a short pause instead of permanently
                            // suppressing the only remaining hedge.
                            hedge_deadline = Instant::now() + Duration::from_millis(10);
                        }
                    }
                } else if Instant::now() >= deadline {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if active == 0 && next_ip >= ips.len() {
            break;
        }
    }

    cancel_attempts();
    if let Some((response, elapsed)) = last_quality_response {
        CandidateForwardOutcome {
            response: Some(response),
            elapsed,
            quality_rejections,
            attempts,
            ..CandidateForwardOutcome::default()
        }
    } else {
        CandidateForwardOutcome {
            attempts,
            quality_rejections,
            ..CandidateForwardOutcome::default()
        }
    }
}

fn forward_candidate_hedged(
    candidate: &Candidate,
    query: &[u8],
    deadline: Instant,
    timeout: Duration,
    shutdown: Option<&AtomicBool>,
) -> CandidateForwardOutcome {
    let endpoint_url = candidate.url.clone();
    forward_candidate_hedged_with(
        candidate,
        query,
        deadline,
        timeout,
        shutdown,
        move |ip, query, request_timeout, cancellation| {
            doh_client::send_dns_query_pooled_cancellable(
                &endpoint_url,
                ip,
                &query,
                request_timeout,
                &cancellation,
            )
        },
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AQueryRoute {
    SmartHosts,
    SmartDns,
    QuadDoh,
    Unavailable,
}

fn route_a_query(src_membership: Option<bool>, smart_hosts_enabled: bool) -> AQueryRoute {
    match src_membership {
        None => AQueryRoute::Unavailable,
        Some(false) => AQueryRoute::QuadDoh,
        Some(true) if smart_hosts_enabled => AQueryRoute::SmartHosts,
        Some(true) => AQueryRoute::SmartDns,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DnsQueryRoute {
    A(AQueryRoute),
    DisabledNodata,
    Refused,
    ActiveDoh,
}

// This classifier applies to client queries only: for IN, A is the sole
// supported QTYPE and every other type receives local NODATA. The separate
// internal bootstrap resolver may still resolve A/AAAA for upstream endpoints.
// SRC membership selects only the A-record branch.
fn build_dns_a_query(raw_name: &str) -> Option<Vec<u8>> {
    let name = raw_name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut query = vec![0; 12];
    query[0..2].copy_from_slice(&0x4e58u16.to_be_bytes());
    query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    query[4..6].copy_from_slice(&1u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Some(query)
}

fn dns_explain_route(
    membership: &SrcMembershipState,
    smart_hosts_enabled: bool,
) -> (&'static str, &'static str) {
    match membership {
        SrcMembershipState::Member { .. } if smart_hosts_enabled => {
            ("smart_hosts", "smart_hosts_runtime")
        }
        SrcMembershipState::Member { .. } => ("smartdns", "smartdns_list"),
        SrcMembershipState::NonMember { .. } => ("quad_doh", "quad_runtime_dns_cache"),
        SrcMembershipState::SrcUnavailable => ("unavailable", "none"),
    }
}

fn route_dns_query(
    qtype: u16,
    qclass: u16,
    src_membership: Option<bool>,
    smart_hosts_enabled: bool,
) -> DnsQueryRoute {
    if qclass != 1 {
        return DnsQueryRoute::Refused;
    }
    if qtype == 1 {
        DnsQueryRoute::A(route_a_query(src_membership, smart_hosts_enabled))
    } else {
        DnsQueryRoute::DisabledNodata
    }
}

fn handle_dns_query_counted_until(
    resolver: &Arc<SharedResolver>,
    query: &[u8],
    peer: Option<SocketAddr>,
    shutdown: Option<&AtomicBool>,
) -> Vec<u8> {
    let response = handle_dns_query_until(resolver, query, peer, shutdown);
    if response.get(3).is_some_and(|flags| flags & 0x0f == 2) {
        resolver.failures.fetch_add(1, Ordering::Relaxed);
    }
    response
}

fn handle_dns_query_until(
    resolver: &Arc<SharedResolver>,
    query: &[u8],
    peer: Option<SocketAddr>,
    shutdown: Option<&AtomicBool>,
) -> Vec<u8> {
    let query_started = Instant::now();
    if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Vec::new();
    }
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return Vec::new();
    }
    let mut request = query.to_vec();
    let diagnostic = peer
        .is_some_and(|source| crate::dns_diagnostic::strip_loopback_marker(&mut request, source));
    let query = request.as_slice();
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0x0040 != 0 {
        return dns_error_response(query, 1);
    }
    if (flags >> 11) & 0x0f != 0 {
        return dns_server::notimp_response(query);
    }
    if question_info(query).is_none() {
        resolver.route_invalid_name.fetch_add(1, Ordering::Relaxed);
        return dns_error_response(query, 1);
    }
    if !crate::dns_cache::validate_dns_sections(query) {
        return dns_error_response(query, 1);
    }
    if question_info(query).is_some_and(|(_, _, qclass, _)| qclass != 1) {
        resolver.route_refused.fetch_add(1, Ordering::Relaxed);
        return dns_server::refused_response(query);
    }
    // Settings and resolver selection form one published runtime view.
    // Read them before acquiring the shared upstream gate so local-hosts can
    // answer even when every upstream slot is occupied by stalled requests.
    let (settings, snapshot) = {
        let _cache_scope_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let settings = resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let snapshot = resolver
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        (settings, snapshot)
    };
    let query_deadline = query_started + settings.dns_query_timeout;
    resolver.queries.fetch_add(1, Ordering::Relaxed);
    if !diagnostic
        && let Some((_, qtype, qclass, _)) = question_info(query)
        && route_dns_query(qtype, qclass, None, false) == DnsQueryRoute::DisabledNodata
    {
        resolver
            .route_disabled_nodata
            .fetch_add(1, Ordering::Relaxed);
        return dns_nodata_response(query);
    }
    if let Some(response) = local_hosts::response(query, &settings.local_hosts) {
        resolver.route_local_hosts.fetch_add(1, Ordering::Relaxed);
        return response;
    }
    if let Some(response) = reserved_name_response(query) {
        resolver.route_reserved_name.fetch_add(1, Ordering::Relaxed);
        return response;
    }
    let Some(_permit) = resolver.dns_gate.try_acquire() else {
        return dns_server::servfail_response(query);
    };
    let failure_scope = FailureScope::of(&snapshot);
    if !diagnostic && let Some((host, qtype, qclass, _)) = question_info(query) {
        let membership = if qtype == 1 && qclass == 1 {
            Some(
                resolver
                    .smart_hosts
                    .src_membership_state_with_generation(&host),
            )
        } else {
            None
        };
        let membership_value = match membership.as_ref() {
            Some(SrcMembershipState::Member { .. }) => Some(true),
            Some(SrcMembershipState::NonMember { .. }) => Some(false),
            Some(SrcMembershipState::SrcUnavailable) => {
                resolver.route_unavailable.fetch_add(1, Ordering::Relaxed);
                return dns_server::servfail_response(query);
            }
            None => None,
        };
        match route_dns_query(
            qtype,
            qclass,
            membership_value,
            settings.smart_hosts_enabled,
        ) {
            DnsQueryRoute::A(AQueryRoute::SmartHosts) => {
                resolver.route_smart_hosts.fetch_add(1, Ordering::Relaxed);
                return smart_hosts_dns_response(resolver, query, &snapshot);
            }
            DnsQueryRoute::A(AQueryRoute::SmartDns) => {
                resolver.route_smartdns.fetch_add(1, Ordering::Relaxed);
                return smart_dns_response(
                    query,
                    snapshot.smartdns.as_ref(),
                    settings.ipv6_enabled,
                );
            }
            // Non-members use only the independent Quad DoH transport and its Runtime cache.
            DnsQueryRoute::A(AQueryRoute::QuadDoh) => {
                resolver.route_quad.fetch_add(1, Ordering::Relaxed);
                let src_generation = match membership.as_ref() {
                    Some(
                        SrcMembershipState::Member { generation }
                        | SrcMembershipState::NonMember { generation },
                    ) => generation.as_str(),
                    Some(SrcMembershipState::SrcUnavailable) | None => "",
                };
                return quad_doh_dns_response(
                    resolver,
                    query,
                    src_generation,
                    &settings,
                    query_deadline,
                    shutdown,
                );
            }
            DnsQueryRoute::A(AQueryRoute::Unavailable) => {
                resolver.route_unavailable.fetch_add(1, Ordering::Relaxed);
                return dns_server::servfail_response(query);
            }
            DnsQueryRoute::DisabledNodata => return dns_nodata_response(query),
            DnsQueryRoute::Refused => return dns_server::refused_response(query),
            DnsQueryRoute::ActiveDoh => {}
        }
    }
    let key = if diagnostic { None } else { cache_key(query) };
    let cache_keys = key
        .as_deref()
        .map(|cache_key| ResolverCacheKeys::new(cache_key, failure_scope));
    let request_id = query
        .get(..2)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or_default();
    if !diagnostic
        && let Some(cache_keys) = cache_keys.as_ref()
        && let Some(mut cached) = resolver.cached_response_if_scope_current(
            &settings,
            Some(&cache_keys.fresh),
            request_id,
            failure_scope,
        )
    {
        restore_question_wire_case(&mut cached, query);
        return cached;
    }
    if !diagnostic
        && settings.cache_limits.enabled
        && let Some(cache_key) = key.as_deref()
        && let Some(mut failure) =
            resolver.cached_failure_if_scope_current(cache_key, request_id, failure_scope)
    {
        restore_question_wire_case(&mut failure, query);
        return failure;
    }
    if !diagnostic
        && settings.cache_limits.enabled
        && let Some(cache_keys) = cache_keys.as_ref()
        && resolver.stale_recheck_suppressed(&cache_keys.stale, Instant::now())
        && let Some(mut stale) = resolver.stale_response_if_config_current(
            &settings,
            Some(&cache_keys.stale),
            request_id,
            failure_scope.config_generation,
        )
    {
        restore_question_wire_case(&mut stale, query);
        return stale;
    }
    let _flight = if !diagnostic && settings.cache_limits.enabled {
        cache_keys.as_ref().and_then(|cache_keys| {
            resolver.acquire_dns_flight(&cache_keys.flight, query_deadline, shutdown)
        })
    } else {
        None
    };
    if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Vec::new();
    }
    if !diagnostic && settings.cache_limits.enabled {
        if let Some(cache_keys) = cache_keys.as_ref()
            && let Some(mut cached) = resolver.cached_response_if_scope_current(
                &settings,
                Some(&cache_keys.fresh),
                request_id,
                failure_scope,
            )
        {
            restore_question_wire_case(&mut cached, query);
            return cached;
        }
        if let Some(cache_key) = key.as_deref()
            && let Some(mut failure) =
                resolver.cached_failure_if_scope_current(cache_key, request_id, failure_scope)
        {
            restore_question_wire_case(&mut failure, query);
            return failure;
        }
    }
    let mut candidates = Vec::new();
    if let Some(selected) = snapshot.selected {
        candidates.push(selected);
    }
    candidates.extend(snapshot.fallbacks);
    let candidate_count = candidates.len();
    let mut forward_attempts = 0u64;
    for (candidate_index, candidate) in candidates.into_iter().enumerate() {
        let remaining = query_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let outcome = forward_candidate_hedged(
            &candidate,
            query,
            query_deadline,
            settings.timeout.min(remaining),
            shutdown,
        );
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Vec::new();
        }
        let extra_attempts = if forward_attempts == 0 {
            outcome.attempts.saturating_sub(1)
        } else {
            outcome.attempts
        };
        if extra_attempts > 0 {
            resolver
                .bootstrap_extra_attempts
                .fetch_add(extra_attempts, Ordering::Relaxed);
        }
        forward_attempts = forward_attempts.saturating_add(outcome.attempts);
        if outcome.hedge_win {
            resolver.hedge_wins.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.quality_rejections > 0 {
            resolver
                .dns_quality_rejections
                .fetch_add(outcome.quality_rejections, Ordering::Relaxed);
        }
        if let Some(mut response) = outcome.response {
            if should_try_next_candidate(&response, candidate_index + 1 < candidate_count) {
                continue;
            }
            if candidate_index > 0 {
                if upstream_response_requires_fallback(&response) {
                    DOH_UPSTREAM_FALLBACK_FAILURES.fetch_add(1, Ordering::Relaxed);
                } else {
                    DOH_UPSTREAM_FALLBACK_SUCCESSES.fetch_add(1, Ordering::Relaxed);
                }
            }
            resolver.forward_latency.record(outcome.elapsed);
            restore_question_wire_case(&mut response, query);
            if !diagnostic
                && let (Some(cache_key), Some(cache_keys)) = (key.as_deref(), cache_keys.as_ref())
            {
                // A request may finish after a hot reload or ActiveDoH
                // publication. Never return or cache a response from an
                // upstream selection that is no longer current.
                if !resolver.store_response_if_scope_current(
                    &settings,
                    cache_key,
                    &cache_keys.fresh,
                    Some(&cache_keys.stale),
                    &response,
                    failure_scope,
                ) {
                    return dns_server::servfail_response(query);
                }
            }
            return response;
        }
        if candidate_index > 0 {
            DOH_UPSTREAM_FALLBACK_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        if query_deadline <= Instant::now() {
            break;
        }
    }
    if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Vec::new();
    }
    if !diagnostic
        && let Some(cache_keys) = cache_keys.as_ref()
        && let Some(mut stale) = resolver.stale_response_if_config_current(
            &settings,
            Some(&cache_keys.stale),
            request_id,
            failure_scope.config_generation,
        )
    {
        resolver.mark_stale_recheck(&cache_keys.stale, Instant::now());
        restore_question_wire_case(&mut stale, query);
        return stale;
    }
    let failure = dns_server::servfail_response(query);
    if !diagnostic
        && settings.cache_limits.enabled
        && let Some(cache_key) = key.as_deref()
    {
        resolver.store_failure(
            cache_key,
            &failure,
            failure_scope,
            Duration::from_secs(settings.cache_negative_ttl as u64),
        );
    }
    failure
}

/// Local and special-use DNS names must not be disclosed to public
/// upstream resolvers. Explicit local-hosts entries are checked first.
fn is_local_or_reserved_dns_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if !host.contains('.') {
        return true;
    }

    const RESERVED_SUFFIXES: &[&str] = &[
        "localhost",
        "local",
        "lan",
        "home.arpa",
        "internal",
        "invalid",
        "test",
        "example",
        "onion",
    ];

    RESERVED_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || host
                .strip_suffix(*suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn reserved_name_response(query: &[u8]) -> Option<Vec<u8>> {
    let (host, _, _, _) = question_info(query)?;
    is_local_or_reserved_dns_name(&host).then(|| dns_error_response(query, 3))
}

fn dns_nodata_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let Some((_, qtype, qclass, question_end)) = question_info(query) else {
        return dns_server::servfail_response(query);
    };
    if qclass != 1 || qtype == 1 {
        return dns_server::servfail_response(query);
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8080).to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);
    response.extend_from_slice(&query[12..question_end]);
    if crate::dns_cache::extract_edns_opt(query)
        .is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0))
    {
        return crate::smart_hosts::badvers_response(query);
    }
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

fn current_smartdns_fallback_identity(
    snapshot: &ResolverSnapshot,
) -> Option<SmartDnsFallbackIdentity> {
    let selected = snapshot.selected.as_ref()?;
    let address = snapshot.smartdns.as_ref()?;
    if address.generation != snapshot.selection_generation {
        return None;
    }
    if address.last_known_good
        && SystemTime::now()
            .duration_since(address.updated_at)
            .map_or(true, |age| age >= SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE)
    {
        return None;
    }
    Some(SmartDnsFallbackIdentity {
        server_id: selected.server_id.clone(),
        active_doh_generation: selected.config_generation,
        selection_generation: snapshot.selection_generation,
        ipv4: address.ipv4.clone()?,
    })
}

fn quad_runtime_cache_key(
    query: &[u8],
    src_generation: &str,
    quad_runtime_generation: u64,
) -> Option<String> {
    if src_generation.is_empty() {
        return None;
    }
    cache_key(query).map(|key| format!("quad:{src_generation}:{quad_runtime_generation}:{key}"))
}

fn resolve_quad_query_interruptibly(
    runtime: Arc<QuadDohRuntime>,
    query: &[u8],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
    bulkhead: QuadBulkheadPermit,
) -> Result<Vec<u8>, QuadDohError> {
    let Some(shutdown) = shutdown else {
        let _bulkhead = bulkhead;
        return runtime.resolve_query_until(query, None, deadline);
    };
    if shutdown.load(Ordering::Acquire) {
        return runtime.resolve_query_until(query, Some(shutdown), deadline);
    }

    // reqwest's blocking request cannot be interrupted in-place. Run the
    // bounded exchange on a detached worker and poll shutdown on the DNS
    // request thread; the process may exit without waiting for a stalled
    // upstream socket to reach its transport timeout.
    let query = query.to_vec();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("quad-doh-request".into())
        .spawn(move || {
            let _bulkhead = bulkhead;
            let result = runtime.resolve_query_until(&query, None, deadline);
            let _ = sender.send(result);
        })
        .map_err(|_| QuadDohError::Transport)?;

    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(QuadDohError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(QuadDohError::Timeout);
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(10))) {
            Ok(result) => {
                return if Instant::now() < deadline {
                    result
                } else {
                    Err(QuadDohError::Timeout)
                };
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(QuadDohError::Transport);
            }
        }
    }
}

fn quad_doh_dns_response(
    resolver: &SharedResolver,
    query: &[u8],
    src_generation: &str,
    settings: &ResolverSettings,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Vec<u8> {
    quad_doh_dns_response_with_transport(
        resolver,
        query,
        src_generation,
        settings,
        deadline,
        shutdown,
        resolve_quad_query_interruptibly,
    )
}

fn quad_doh_dns_response_with_transport<F>(
    resolver: &SharedResolver,
    query: &[u8],
    src_generation: &str,
    settings: &ResolverSettings,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
    resolve: F,
) -> Vec<u8>
where
    F: FnOnce(
        Arc<QuadDohRuntime>,
        &[u8],
        Instant,
        Option<&AtomicBool>,
        QuadBulkheadPermit,
    ) -> Result<Vec<u8>, QuadDohError>,
{
    // The cache scope follows both the SRC snapshot used for routing and the
    // exact Quad endpoint configuration/runtime used for the exchange.
    let runtime = resolver
        .quad_doh
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let key = quad_runtime_cache_key(query, src_generation, runtime.generation());
    let request_id = u16::from_be_bytes([query[0], query[1]]);
    // Serve a branch-scoped cached answer before consuming Quad admission.
    if settings.cache_limits.enabled
        && let Some(key) = key.as_deref()
    {
        if let Some(mut cached) = resolver.quad_cache.get(key, request_id, Duration::ZERO) {
            resolver
                .route_quad_cache_hit
                .fetch_add(1, Ordering::Relaxed);
            restore_question_wire_case(&mut cached, query);
            return cached;
        }
        resolver
            .route_quad_cache_miss
            .fetch_add(1, Ordering::Relaxed);
    }
    if key
        .as_deref()
        .is_some_and(|key| resolver.quad_failure_cache.contains(key, Instant::now()))
    {
        return dns_server::servfail_response(query);
    }

    // Quad coalescing has its own branch/generation namespace, separate from
    // ActiveDoH. Acquire the flight before transport admission so identical
    // followers do not consume scarce Quad permits while waiting for one
    // upstream exchange to finish.
    let flight_key = key.as_ref().map(|key| format!("quad-flight:{key}"));
    let _flight = match flight_key.as_deref() {
        Some(flight_key) => match resolver.acquire_dns_flight(flight_key, deadline, shutdown) {
            Some(guard) => Some(guard),
            None => return dns_server::servfail_response(query),
        },
        None => None,
    };
    if Instant::now() >= deadline {
        return dns_server::servfail_response(query);
    }
    // A previous same-key request may have populated the cache while this
    // request waited for its branch-scoped flight.
    if settings.cache_limits.enabled
        && let Some(key) = key.as_deref()
        && let Some(mut cached) = resolver.quad_cache.get(key, request_id, Duration::ZERO)
    {
        restore_question_wire_case(&mut cached, query);
        return cached;
    }
    if key
        .as_deref()
        .is_some_and(|key| resolver.quad_failure_cache.contains(key, Instant::now()))
    {
        return dns_server::servfail_response(query);
    }

    // Only the flight leader consumes a transport permit. Unique requests
    // still fail immediately at saturation; coalesced followers wait under
    // the original DNS deadline without occupying Quad transport capacity.
    let Some(admission) = runtime.try_acquire_request_until(deadline, shutdown) else {
        if let Some(key) = key.as_deref() {
            resolver.quad_failure_cache.insert(key, Instant::now());
        }
        return dns_server::servfail_response(query);
    };
    let (bulkhead, mut circuit) = admission.into_parts();

    let result = resolve(Arc::clone(&runtime), query, deadline, shutdown, bulkhead);
    match &result {
        Ok(_) if Instant::now() < deadline => circuit.finish(true, false, Instant::now()),
        Ok(_) => circuit.finish(false, true, Instant::now()),
        Err(QuadDohError::Cancelled | QuadDohError::InvalidQuery) => {
            circuit.finish(false, false, Instant::now())
        }
        Err(_) => circuit.finish(false, true, Instant::now()),
    }

    match result {
        Ok(response) if Instant::now() < deadline => {
            // A Quad CNAME may alias into SRC. In that case the alias itself
            // must use the member's Smart Hosts/ActiveDoH route, not Quad's A.
            let targets = match cname_chain_targets(&response, 8) {
                Some(targets) => targets,
                None => return dns_server::servfail_response(query),
            };
            for target in targets {
                match resolver
                    .smart_hosts
                    .src_membership_state_with_generation(&target)
                {
                    SrcMembershipState::Member { generation } => {
                        if generation != src_generation {
                            return dns_server::servfail_response(query);
                        }
                        if let Some(key) = key.as_deref() {
                            resolver.quad_failure_cache.remove(key);
                        }
                        if settings.smart_hosts_enabled {
                            return smart_hosts_dns_response_for_member(resolver, query, &target);
                        }
                        let snapshot = resolver
                            .snapshot
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        return smart_dns_response(
                            query,
                            snapshot.smartdns.as_ref(),
                            settings.ipv6_enabled,
                        );
                    }
                    SrcMembershipState::NonMember { generation } => {
                        if generation != src_generation {
                            return dns_server::servfail_response(query);
                        }
                    }
                    SrcMembershipState::SrcUnavailable => {
                        return dns_server::servfail_response(query);
                    }
                }
            }
            if let Some(key) = key.as_deref() {
                resolver.quad_failure_cache.remove(key);
            }
            if settings.cache_limits.enabled
                && let Some(key) = key
            {
                let mut cache_response = response.clone();
                if prepare_dns_response_for_cache_with_policy(
                    &mut cache_response,
                    settings.cache_min_ttl,
                    settings.cache_max_ttl,
                    settings.cache_negative_ttl,
                ) && let Some(ttl) = minimum_response_ttl(&cache_response)
                {
                    resolver.quad_cache.store_with_ttl(
                        &key,
                        &cache_response,
                        Duration::from_secs(ttl as u64),
                        settings.cache_limits,
                    );
                }
            }
            response
        }
        // A result that arrives after the Runtime deadline is never cached or returned.
        Ok(_) | Err(QuadDohError::Cancelled) => dns_server::servfail_response(query),
        Err(_) => {
            if let Some(key) = key.as_deref() {
                resolver.quad_failure_cache.insert(key, Instant::now());
            }
            dns_server::servfail_response(query)
        }
    }
}

fn smart_hosts_dns_response(
    resolver: &SharedResolver,
    query: &[u8],
    _snapshot: &ResolverSnapshot,
) -> Vec<u8> {
    let Some((host, qtype, qclass, _)) = question_info(query) else {
        return dns_server::servfail_response(query);
    };
    if qtype != 1 || qclass != 1 || !resolver.smart_hosts.is_member(&host) {
        return dns_server::servfail_response(query);
    }
    smart_hosts_dns_response_for_member(resolver, query, &host)
}

/// Resolve a member hostname while retaining the original question on the wire.
/// This is also used when a non-member QNAME aliases a member through CNAME.
fn smart_hosts_dns_response_for_member(
    resolver: &SharedResolver,
    query: &[u8],
    host: &str,
) -> Vec<u8> {
    let initial_snapshot = resolver
        .snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    resolver.smart_hosts.set_probe_scope(
        initial_snapshot.config_generation,
        initial_snapshot.selection_generation,
    );
    let initial_identity = current_smartdns_fallback_identity(&initial_snapshot);
    let fallback_hit = resolver
        .smart_hosts
        .fallback_for(host, initial_identity.as_ref())
        .is_some();

    // A matching fallback is served immediately while any due base checks
    // continue in the background; without it, wait at most 750 ms for base.
    let (addresses, mut lease, ready) = resolver.smart_hosts.resolve_a(host, !fallback_hit);
    if fallback_hit || ready && !addresses.is_empty() {
        resolver
            .route_smart_hosts_cache_hit
            .fetch_add(1, Ordering::Relaxed);
    } else {
        resolver
            .route_smart_hosts_cache_miss
            .fetch_add(1, Ordering::Relaxed);
    }
    if ready
        && let Some(response) =
            resolver
                .smart_hosts
                .with_base_response(lease, host, &addresses, |verified| {
                    crate::smart_hosts::build_a_response(query, verified)
                })
    {
        return response;
    }

    // The operation may finish just as the 750 ms wait expires. Recheck once
    // without waiting before falling back, matching the Go publication path.
    let (retry_addresses, retry_lease, retry_ready) = resolver.smart_hosts.resolve_a(host, false);
    if retry_ready {
        if let Some(response) = resolver.smart_hosts.with_base_response(
            retry_lease,
            host,
            &retry_addresses,
            |verified| crate::smart_hosts::build_a_response(query, verified),
        ) {
            return response;
        }
    } else {
        // Match Go: fallback publication is guarded by the lease from the
        // final non-waiting lookup, not by a stale lease from before a reload.
        lease = retry_lease;
    }

    // Hold the selection snapshot read lease through fallback response creation
    // so a concurrent ActiveDoH generation change cannot publish a stale IP.
    let current_snapshot = resolver
        .snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let identity = current_smartdns_fallback_identity(&current_snapshot);
    let Some(identity) = identity else {
        resolver.smart_hosts.fallback_for(host, None);
        return dns_server::servfail_response(query);
    };
    if resolver
        .smart_hosts
        .fallback_for(host, Some(&identity))
        .is_none()
        && !resolver.smart_hosts.store_fallback(host, &identity)
    {
        return dns_server::servfail_response(query);
    }
    if let Some(response) =
        resolver
            .smart_hosts
            .with_fallback_response(lease, host, &identity, |ip| {
                crate::smart_hosts::build_a_response(query, &[ip.to_owned()])
            })
    {
        return response;
    }
    dns_server::servfail_response(query)
}

fn smart_hosts_candidate_https_ip(candidate_ip: IpAddr, answers: &[IpAddr]) -> Option<IpAddr> {
    let IpAddr::V4(candidate_v4) = candidate_ip else {
        return None;
    };
    let has_public_a = answers.iter().any(|answer| {
        matches!(
            answer,
            IpAddr::V4(value) if crate::smart_hosts::is_public_ipv4(value)
        )
    });
    if !crate::smart_hosts::is_public_ipv4(&candidate_v4) || !has_public_a {
        return None;
    }
    Some(candidate_ip)
}

fn probe_smart_hosts_pair(
    resolver: &SharedResolver,
    endpoint_ip: &str,
    domain: &str,
    timeout: Duration,
) -> bool {
    let Ok(ip) = endpoint_ip.parse::<IpAddr>() else {
        return false;
    };
    if !ip.is_ipv4() || timeout.is_zero() {
        return false;
    }
    let snapshot = resolver
        .snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(selected) = snapshot.selected.as_ref() else {
        return false;
    };
    let mut candidates = Vec::new();
    candidates.push(selected.clone());
    for candidate in &snapshot.candidates {
        if candidate.server_id == selected.server_id
            || candidate.config_generation != selected.config_generation
        {
            continue;
        }
        let required = snapshot
            .probe_results
            .iter()
            .filter(|result| result.server_id == candidate.server_id && result.required)
            .collect::<Vec<_>>();
        if required.is_empty() || required.iter().any(|result| !result.success) {
            continue;
        }
        candidates.push(candidate.clone());
    }

    let started = std::time::Instant::now();
    for candidate in candidates {
        if !candidate
            .endpoint_probes
            .iter()
            .any(|probe| probe.success && probe.ip == endpoint_ip)
        {
            continue;
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        let Ok(query) = crate::bootstrap_resolver::build_query(domain, 1) else {
            return false;
        };
        let Ok(response) = doh_client::send_dns_query(&candidate.url, ip, &query, remaining) else {
            continue;
        };
        if response.len() < 12
            || response[2] & 0x02 != 0
            || response[3] & 0x0f != 0
            || u16::from_be_bytes([response[6], response[7]]) == 0
        {
            continue;
        }
        let Ok(answers) = crate::bootstrap_resolver::parse_response(&query, &response, 1) else {
            continue;
        };
        let Some(https_peer_ip) = smart_hosts_candidate_https_ip(ip, &answers) else {
            continue;
        };
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return false;
        }
        let url = format!("https://{domain}/");
        // AUTO-CACHE must verify the exact Source candidate returned to the
        // client, not a separate A record for the website.
        let Ok(response) = doh_client::send_pinned_https_get_detailed(
            &url,
            domain,
            https_peer_ip,
            remaining,
            doh_client::MAX_HTTPS_RESPONSE,
        ) else {
            continue;
        };
        let is_gemini = domain.eq_ignore_ascii_case("gemini.google.com");
        let reachable = if is_gemini {
            !crate::smart_hosts_builder::gemini_region_blocked(&response.body)
                && ((200..300).contains(&response.status)
                    || crate::smart_hosts_builder::gemini_redirect_allowed(
                        response.status,
                        response.location.as_deref(),
                    ))
        } else {
            (200..400).contains(&response.status)
        };
        if reachable {
            return true;
        }
    }
    false
}

fn verified_endpoint_ip(candidate: &Candidate, want_ipv6: bool) -> Option<String> {
    let matches_family = |raw: &str| {
        raw.parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv6() == want_ipv6)
    };
    let is_verified = |raw: &str| {
        candidate
            .endpoint_probes
            .iter()
            .any(|probe| probe.success && probe.ip == raw)
    };
    if let Some(selected) = candidate.selected_endpoint_ip.as_deref()
        && matches_family(selected)
        && is_verified(selected)
    {
        return Some(selected.to_owned());
    }
    candidate
        .endpoint_probes
        .iter()
        .filter(|probe| probe.success && matches_family(&probe.ip))
        .min_by(|a, b| a.duration.cmp(&b.duration).then_with(|| a.ip.cmp(&b.ip)))
        .map(|probe| probe.ip.clone())
}

fn build_smartdns_address(
    candidate: &Candidate,
    selection_generation: u64,
    ipv6_enabled: bool,
    previous: Option<&SmartDnsAddress>,
    now: SystemTime,
) -> Option<SmartDnsAddress> {
    let ipv4 = verified_endpoint_ip(candidate, false);
    let ipv6 = if ipv6_enabled {
        verified_endpoint_ip(candidate, true)
    } else {
        None
    };
    if ipv4.is_none() && ipv6.is_none() {
        if let Some(previous) = previous
            && previous.generation == selection_generation
            && now
                .duration_since(previous.updated_at)
                .is_ok_and(|age| age < SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE)
        {
            let mut retained = previous.clone();
            retained.last_known_good = true;
            return Some(retained);
        }
        return None;
    }
    let since = previous
        .filter(|old| {
            old.generation == selection_generation && old.ipv4 == ipv4 && old.ipv6 == ipv6
        })
        .map_or(now, |old| old.since);
    Some(SmartDnsAddress {
        ipv4,
        ipv6,
        generation: selection_generation,
        since,
        updated_at: now,
        last_known_good: false,
    })
}

fn smartdns_status_json(
    settings: &ResolverSettings,
    address: Option<&SmartDnsAddress>,
    now: SystemTime,
) -> String {
    let inactive = format!(
        "{{\"enabled\":true,\"ipv6_enabled\":{},\"active\":false,\"endpoint_health\":\"unavailable\",\"last_known_good\":false,\"answer_ttl_seconds\":{}}}",
        settings.ipv6_enabled, SMARTDNS_ANSWER_TTL_SECONDS,
    );
    let Some(address) = address.filter(|active| {
        !active.last_known_good
            || now
                .duration_since(active.updated_at)
                .is_ok_and(|age| age < SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE)
    }) else {
        return inactive;
    };
    let ipv4 = address
        .ipv4
        .as_ref()
        .map(|value| format!(",\"ipv4\":{}", json_quote(value)))
        .unwrap_or_default();
    let ipv6 = address
        .ipv6
        .as_ref()
        .map(|value| format!(",\"ipv6\":{}", json_quote(value)))
        .unwrap_or_default();
    let age_seconds = now
        .duration_since(address.updated_at)
        .unwrap_or_default()
        .as_secs();
    let endpoint_health = if address.last_known_good {
        "degraded"
    } else {
        "healthy"
    };
    format!(
        "{{\"enabled\":true,\"ipv6_enabled\":{},\"active\":true,\"endpoint_health\":{}{}{},\"generation\":{},\"since\":{},\"updated_at\":{},\"age_seconds\":{},\"last_known_good\":{},\"answer_ttl_seconds\":{}}}",
        settings.ipv6_enabled,
        json_quote(endpoint_health),
        ipv4,
        ipv6,
        address.generation,
        json_quote(&rfc3339_utc(address.since)),
        json_quote(&rfc3339_utc(address.updated_at)),
        age_seconds,
        address.last_known_good,
        SMARTDNS_ANSWER_TTL_SECONDS,
    )
}

pub(crate) fn rfc3339_utc(value: SystemTime) -> String {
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
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn smart_dns_response(
    query: &[u8],
    address: Option<&SmartDnsAddress>,
    ipv6_enabled: bool,
) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let Some((_, qtype, qclass, question_end)) = question_info(query) else {
        return dns_error_response(query, 1);
    };
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    if query_flags & 0x8000 != 0 {
        return dns_error_response(query, 1);
    }
    if extract_edns_opt(query).is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0)) {
        return crate::smart_hosts::badvers_response(query);
    }
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((query_flags & 0x7910) | 0x8080).to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);
    response.extend_from_slice(&query[12..question_end]);
    if qclass != 1 || !matches!(qtype, 1 | 28) || (qtype == 28 && !ipv6_enabled) {
        crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
        return response;
    }
    let now = SystemTime::now();
    let current = address.filter(|active| {
        !active.last_known_good
            || now
                .duration_since(active.updated_at)
                .is_ok_and(|age| age < SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE)
    });
    let Some(current) = current else {
        return crate::dns_server::servfail_response(query);
    };
    let raw_ip = if qtype == 1 {
        current.ipv4.as_deref()
    } else {
        current.ipv6.as_deref()
    };
    let Some(raw_ip) = raw_ip else {
        crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
        return response;
    };
    let Ok(ip) = raw_ip.parse::<IpAddr>() else {
        return crate::dns_server::servfail_response(query);
    };
    let rdata = match (qtype, ip) {
        (1, IpAddr::V4(ip)) => ip.octets().to_vec(),
        (28, IpAddr::V6(ip)) if ip.to_ipv4_mapped().is_none() => ip.octets().to_vec(),
        _ => {
            crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
            return response;
        }
    };
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&qtype.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&SMARTDNS_ANSWER_TTL_SECONDS.to_be_bytes());
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

fn dns_error_response(query: &[u8], rcode: u16) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8080 | (rcode & 0x000f)).to_be_bytes());
    response[4..12].fill(0);
    if let Some((_, _, _, end)) = question_info(query) {
        response.extend_from_slice(&query[12..end]);
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
    }
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

fn endpoint_hostname(url: &str) -> String {
    let authority = url
        .strip_prefix("https://")
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("");
    if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
            .to_string()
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
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| json_quote(value))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn build_runtime_inputs(
    config: &Config,
    doh_urls: &BTreeMap<String, String>,
) -> Result<(Vec<UpstreamEndpoint>, Vec<ProbeTarget>), String> {
    let endpoints = config
        .upstreams
        .iter()
        .filter_map(|upstream| {
            doh_urls.get(&upstream.id).map(|url| UpstreamEndpoint {
                server_id: upstream.id.clone(),
                url: url.clone(),
            })
        })
        .collect::<Vec<_>>();
    if endpoints.is_empty() {
        return Err("no configured DoH endpoints are available".into());
    }
    let group = config
        .groups
        .iter()
        .find(|group| group.id == "google")
        .ok_or("config.json has no Google group")?;
    let targets = group
        .checks
        .iter()
        .map(|check| ProbeTarget {
            domain: check.domain.clone(),
            qtypes: check.qtypes.clone(),
            required: check.required,
            http_url: check.http_url.clone(),
            expected_status: check.expected_status.clone(),
            verify_oidc: check.verify_oidc,
        })
        .collect();
    Ok((endpoints, targets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::LocalHost;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn a_query_routing_uses_src_membership_and_only_smart_hosts_toggle() {
        assert_eq!(route_a_query(Some(true), true), AQueryRoute::SmartHosts);
        assert_eq!(route_a_query(Some(true), false), AQueryRoute::SmartDns);
        assert_eq!(route_a_query(Some(false), true), AQueryRoute::QuadDoh);
        assert_eq!(route_a_query(Some(false), false), AQueryRoute::QuadDoh);
        assert_eq!(route_a_query(None, true), AQueryRoute::Unavailable);
    }

    #[test]
    fn local_and_reserved_names_receive_local_nxdomain() {
        for name in [
            "localhost",
            "api.localhost",
            "printer.local",
            "router.lan",
            "nas.home.arpa",
            "service.internal",
            "bad.invalid",
            "fixture.test",
            "docs.example",
            "hidden.onion",
            "singlelabel",
        ] {
            let query = smartdns_query(name, 1, false);
            let response = reserved_name_response(&query)
                .unwrap_or_else(|| panic!("{name} should be classified as local/reserved"));
            assert_eq!(
                u16::from_be_bytes([response[2], response[3]]) & 0x000f,
                3,
                "{name} must receive NXDOMAIN"
            );
        }

        for name in [
            "example.com",
            "notlocal.example.com",
            "local.attacker.example.com",
            "in-addr.arpa.example.com",
        ] {
            let query = smartdns_query(name, 1, false);
            assert!(
                reserved_name_response(&query).is_none(),
                "{name} must remain eligible for ordinary routing"
            );
        }
    }

    #[test]
    fn dns_explain_reports_membership_branch_and_cache_namespace() {
        assert_eq!(
            dns_explain_route(
                &SrcMembershipState::Member {
                    generation: "g1".into()
                },
                true
            ),
            ("smart_hosts", "smart_hosts_runtime")
        );
        assert_eq!(
            dns_explain_route(
                &SrcMembershipState::Member {
                    generation: "g1".into()
                },
                false
            ),
            ("smartdns", "smartdns_list")
        );
        assert_eq!(
            dns_explain_route(
                &SrcMembershipState::NonMember {
                    generation: "g1".into()
                },
                true
            ),
            ("quad_doh", "quad_runtime_dns_cache")
        );
        assert_eq!(
            dns_explain_route(&SrcMembershipState::SrcUnavailable, true),
            ("unavailable", "none")
        );
    }

    #[test]
    fn dns_query_routing_matrix_keeps_src_membership_a_only() {
        for membership in [Some(true), Some(false), None] {
            for smart_hosts_enabled in [false, true] {
                assert_eq!(
                    route_dns_query(1, 1, membership, smart_hosts_enabled),
                    DnsQueryRoute::A(route_a_query(membership, smart_hosts_enabled))
                );
                for qtype in [0, 2, 5, 15, 16, 28, 33, 64, 65, 255, u16::MAX] {
                    assert_eq!(
                        route_dns_query(qtype, 1, membership, smart_hosts_enabled),
                        DnsQueryRoute::DisabledNodata,
                        "qtype {qtype}, membership {membership:?}, Smart Hosts {smart_hosts_enabled}"
                    );
                }
            }
        }
        // Non-IN classes are refused locally and never enter an upstream route.
        for qclass in [0, 2, 3, 4, u16::MAX] {
            for qtype in [1, 16, 28, 64, 65, u16::MAX] {
                assert_eq!(
                    route_dns_query(qtype, qclass, Some(true), true),
                    DnsQueryRoute::Refused
                );
            }
        }
    }

    #[test]
    fn quad_doh_shutdown_returns_servfail_without_active_doh_fallback() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let query = smartdns_query("www.example", 1, false);
        let settings = service
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let src_generation = "a".repeat(64);
        let shutdown = AtomicBool::new(true);

        let response = quad_doh_dns_response(
            &service.resolver,
            &query,
            &src_generation,
            &settings,
            Instant::now() + settings.dns_query_timeout,
            Some(&shutdown),
        );

        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(
            u16::from_be_bytes([response[2], response[3]]) & 0x000f,
            2,
            "Quad DoH transport errors must become SERVFAIL"
        );
        assert_eq!(
            service
                .resolver
                .quad_doh
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .counters()
                .0,
            0,
            "shutdown must be observed before dispatching a Quad transport request"
        );
    }

    #[test]
    fn quad_coalescing_wait_uses_the_original_runtime_deadline() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let query = smartdns_query("outside.example", 1, false);
        let settings = service
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let src_generation = "b".repeat(64);
        let runtime = service
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let cache_key =
            quad_runtime_cache_key(&query, &src_generation, runtime.generation()).unwrap();
        let flight_key = format!("quad-flight:{cache_key}");
        let _owner = service
            .resolver
            .acquire_dns_flight(&flight_key, Instant::now() + Duration::from_secs(1), None)
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(80);
        let started = Instant::now();
        let response = quad_doh_dns_response(
            &service.resolver,
            &query,
            &src_generation,
            &settings,
            deadline,
            None,
        );
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(
            u16::from_be_bytes([response[2], response[3]]) & 0x000f,
            2,
            "Quad coalescing must time out within the DNS Runtime budget"
        );
    }
    #[test]
    fn quad_cname_into_src_uses_active_doh_answer_for_original_qname() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut settings = service
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        settings.smart_hosts_enabled = false;
        settings.cache_limits.enabled = true;
        let now = SystemTime::now();
        service
            .resolver
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .smartdns = Some(SmartDnsAddress {
            ipv4: Some("1.2.3.4".into()),
            ipv6: None,
            generation: 1,
            since: now,
            updated_at: now,
            last_known_good: false,
        });

        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let provenance = BTreeMap::from([("member.com".to_owned(), vec!["source-a".to_owned()])]);
        service
            .resolver
            .smart_hosts
            .publish_src_snapshot(&dir, b"member.com\n", &provenance)
            .unwrap();
        let (_, src_generation) = service
            .resolver
            .smart_hosts
            .src_membership_with_generation("alias.com")
            .unwrap();
        let query = smartdns_query("alias.com", 1, false);
        let mut quad_answer = query.clone();
        quad_answer[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        quad_answer[6..8].copy_from_slice(&2u16.to_be_bytes());
        // alias.com CNAME member.com
        quad_answer.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1]);
        quad_answer.extend_from_slice(&30u32.to_be_bytes());
        let target = [
            6, b'm', b'e', b'm', b'b', b'e', b'r', 3, b'c', b'o', b'm', 0,
        ];
        quad_answer.extend_from_slice(&(target.len() as u16).to_be_bytes());
        quad_answer.extend_from_slice(&target);
        // Quad's terminal A is deliberately different and must not be returned.
        quad_answer.extend_from_slice(&target);
        quad_answer.extend_from_slice(&1u16.to_be_bytes());
        quad_answer.extend_from_slice(&1u16.to_be_bytes());
        quad_answer.extend_from_slice(&30u32.to_be_bytes());
        quad_answer.extend_from_slice(&4u16.to_be_bytes());
        quad_answer.extend_from_slice(&[203, 0, 113, 9]);

        let response = quad_doh_dns_response_with_transport(
            &service.resolver,
            &query,
            &src_generation,
            &settings,
            Instant::now() + Duration::from_secs(2),
            None,
            move |_runtime, _query, _deadline, _shutdown, _bulkhead| Ok(quad_answer),
        );
        assert_eq!(question_info(&response).unwrap().0, "alias.com");
        assert_eq!(u16::from_be_bytes(response[6..8].try_into().unwrap()), 1);
        assert_eq!(&response[response.len() - 4..], &[1, 2, 3, 4]);
        let runtime_generation = service
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation();
        let key = quad_runtime_cache_key(&query, &src_generation, runtime_generation).unwrap();
        assert!(
            service
                .resolver
                .quad_cache
                .get(&key, 0x1234, Duration::ZERO)
                .is_none(),
            "a CNAME redirected to SRC must not be cached as a Quad answer"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn quad_runtime_cache_key_is_isolated_by_src_generation() {
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        let generation_a = "a".repeat(64);
        let generation_b = "b".repeat(64);
        let key_a = quad_runtime_cache_key(&query, &generation_a, 1).unwrap();
        let key_b = quad_runtime_cache_key(&query, &generation_b, 1).unwrap();

        let same_src_new_quad_runtime = quad_runtime_cache_key(&query, &generation_a, 2).unwrap();

        assert!(key_a.starts_with("quad:"));
        assert_ne!(
            key_a, key_b,
            "SRC generation changes must isolate cache entries"
        );
        assert_ne!(
            key_a, same_src_new_quad_runtime,
            "changing the Quad DoH endpoint/runtime must invalidate prior answers"
        );
        assert!(quad_runtime_cache_key(&query, "", 1).is_none());
    }

    #[test]
    fn concurrent_src_generation_change_isolates_inflight_quad_responses() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut settings = service
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        settings.cache_limits.enabled = true;
        settings.smart_hosts_enabled = true;
        let query = smartdns_query("outside.example", 1, false);
        let runtime_generation = service
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation();
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();

        let src_a = b"member.com\n";
        let provenance_a = BTreeMap::from([("member.com".to_owned(), vec!["source-a".to_owned()])]);
        service
            .resolver
            .smart_hosts
            .publish_src_snapshot(&dir, src_a, &provenance_a)
            .unwrap();
        let (member_a, generation_a) = service
            .resolver
            .smart_hosts
            .src_membership_with_generation("outside.example")
            .unwrap();
        let route_a = route_a_query(Some(member_a), settings.smart_hosts_enabled);
        assert!(!member_a);
        assert_eq!(route_a, AQueryRoute::QuadDoh);

        let make_answer = |address: [u8; 4]| {
            let mut response = query.clone();
            response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            response.extend_from_slice(&30u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&address);
            response
        };
        let old_answer = make_answer([203, 0, 113, 10]);
        let new_answer = make_answer([203, 0, 113, 20]);

        std::thread::scope(|scope| {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let old_resolver = &service.resolver;
            let old_settings = settings.clone();
            let old_generation = generation_a.clone();
            let old_query = query.clone();
            let old_answer_for_transport = old_answer.clone();
            let old_request = scope.spawn(move || {
                quad_doh_dns_response_with_transport(
                    old_resolver,
                    &old_query,
                    &old_generation,
                    &old_settings,
                    Instant::now() + Duration::from_secs(3),
                    None,
                    move |_runtime, _query, _deadline, _shutdown, _bulkhead| {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(old_answer_for_transport)
                    },
                )
            });

            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("old SRC generation request must enter transport");

            // Publish a new SRC generation while the old Quad request is blocked.
            let src_b = b"member.com\nother.example\n";
            let provenance_b = BTreeMap::from([
                ("member.com".to_owned(), vec!["source-a".to_owned()]),
                ("other.example".to_owned(), vec!["source-b".to_owned()]),
            ]);
            service
                .resolver
                .smart_hosts
                .publish_src_snapshot(&dir, src_b, &provenance_b)
                .unwrap();
            let (member_b, generation_b) = service
                .resolver
                .smart_hosts
                .src_membership_with_generation("outside.example")
                .unwrap();
            let route_b = route_a_query(Some(member_b), settings.smart_hosts_enabled);
            assert!(!member_b);
            assert_eq!(route_b, AQueryRoute::QuadDoh);
            assert_ne!(generation_a, generation_b);

            // A second request overlaps the old one and must use the newly published SRC identity.
            let new_answer_for_transport = new_answer.clone();
            let new_response = quad_doh_dns_response_with_transport(
                &service.resolver,
                &query,
                &generation_b,
                &settings,
                Instant::now() + Duration::from_secs(3),
                None,
                move |_runtime, _query, _deadline, _shutdown, _bulkhead| {
                    Ok(new_answer_for_transport)
                },
            );
            assert_eq!(&new_response[new_response.len() - 4..], &[203, 0, 113, 20]);

            // Change membership while request A is still in flight. Its captured route remains Quad.
            let src_c = b"member.com\nother.example\noutside.example\n";
            let provenance_c = BTreeMap::from([
                ("member.com".to_owned(), vec!["source-a".to_owned()]),
                ("other.example".to_owned(), vec!["source-b".to_owned()]),
                ("outside.example".to_owned(), vec!["source-c".to_owned()]),
            ]);
            service
                .resolver
                .smart_hosts
                .publish_src_snapshot(&dir, src_c, &provenance_c)
                .unwrap();
            let (member_c, generation_c) = service
                .resolver
                .smart_hosts
                .src_membership_with_generation("outside.example")
                .unwrap();
            let route_c = route_a_query(Some(member_c), settings.smart_hosts_enabled);
            assert!(member_c);
            assert_eq!(route_c, AQueryRoute::SmartHosts);
            assert_eq!(route_a, AQueryRoute::QuadDoh);

            // Complete the old Quad exchange only after the SRC membership and route changed.
            release_tx.send(()).unwrap();
            let old_response = old_request.join().unwrap();
            assert_eq!(&old_response[old_response.len() - 4..], &[203, 0, 113, 10]);

            let key_a = quad_runtime_cache_key(&query, &generation_a, runtime_generation).unwrap();
            let key_b = quad_runtime_cache_key(&query, &generation_b, runtime_generation).unwrap();
            assert_ne!(key_a, key_b);
            assert_ne!(
                key_b,
                quad_runtime_cache_key(&query, &generation_c, runtime_generation).unwrap()
            );

            let cached_a = service
                .resolver
                .quad_cache
                .get(&key_a, 0x1234, Duration::ZERO)
                .expect("late old response may only populate its captured old-generation key");
            let cached_b = service
                .resolver
                .quad_cache
                .get(&key_b, 0x1234, Duration::ZERO)
                .expect("the newer request must retain its own generation cache entry");
            assert_eq!(&cached_a[cached_a.len() - 4..], &[203, 0, 113, 10]);
            assert_eq!(&cached_b[cached_b.len() - 4..], &[203, 0, 113, 20]);

            // A request using the latest membership no longer selects Quad at all.
            assert_eq!(route_c, AQueryRoute::SmartHosts);
        });

        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn late_quad_transport_response_is_never_cached() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut settings = service
            .resolver
            .settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        settings.cache_limits.enabled = true;
        let query = smartdns_query("late.example", 1, false);
        let src_generation = "c".repeat(64);
        let runtime_generation = service
            .resolver
            .quad_doh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation();
        let deadline = Instant::now() + Duration::from_millis(80);
        let mut late_answer = query.clone();
        late_answer[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        late_answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        late_answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        late_answer.extend_from_slice(&30u32.to_be_bytes());
        late_answer.extend_from_slice(&4u16.to_be_bytes());
        late_answer.extend_from_slice(&[203, 0, 113, 30]);

        let response = std::thread::scope(|scope| {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let resolver = &service.resolver;
            let query_ref = &query;
            let generation_ref = &src_generation;
            let settings_ref = &settings;
            let worker = scope.spawn(move || {
                quad_doh_dns_response_with_transport(
                    resolver,
                    query_ref,
                    generation_ref,
                    settings_ref,
                    deadline,
                    None,
                    move |_runtime, _query, _deadline, _shutdown, _bulkhead| {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(late_answer)
                    },
                )
            });
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("controlled Quad transport must start");
            while Instant::now() < deadline {
                thread::yield_now();
            }
            release_tx.send(()).unwrap();
            worker.join().unwrap()
        });

        assert_eq!(
            u16::from_be_bytes([response[2], response[3]]) & 0x000f,
            2,
            "a response arriving after the DNS deadline must become SERVFAIL"
        );
        let key = quad_runtime_cache_key(&query, &src_generation, runtime_generation).unwrap();
        assert!(
            service
                .resolver
                .quad_cache
                .get(&key, 0x1234, Duration::ZERO)
                .is_none(),
            "a late transport response must never populate the Quad cache"
        );
    }

    #[test]
    fn quad_runtime_cache_is_src_and_transport_scoped_and_never_serves_stale_answers() {
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        let key_a = quad_runtime_cache_key(&query, &"a".repeat(64), 1).unwrap();
        let key_b = quad_runtime_cache_key(&query, &"b".repeat(64), 1).unwrap();
        let cache = DnsCache::default();
        let limits = CacheLimits {
            enabled: true,
            max_entries: 8,
            max_bytes: 4096,
        };
        let mut response = query.clone();
        response[2] |= 0x80;
        assert!(cache.store_with_ttl(&key_a, &response, Duration::from_secs(1), limits,));

        assert!(cache.get(&key_a, 0x1234, Duration::ZERO).is_some());
        assert!(cache.get(&key_b, 0x1234, Duration::ZERO).is_none());
        std::thread::sleep(Duration::from_millis(1100));
        assert!(
            cache.get(&key_a, 0x1234, Duration::ZERO).is_none(),
            "expired Quad answers must not be served as stale on upstream failure"
        );
    }

    fn forwarding_candidate() -> Candidate {
        Candidate {
            server_id: "resolver-a".into(),
            url: "https://dns.example/dns-query".into(),
            hostname: "dns.example".into(),
            ipv4: vec!["192.0.2.1".into(), "192.0.2.2".into()],
            ipv6: Vec::new(),
            endpoint_probes: vec![
                crate::active_doh_selector::EndpointProbe {
                    ip: "192.0.2.1".into(),
                    success: true,
                    duration: Duration::from_millis(10),
                    source: "dns".into(),
                    error: None,
                },
                crate::active_doh_selector::EndpointProbe {
                    ip: "192.0.2.2".into(),
                    success: true,
                    duration: Duration::from_millis(10),
                    source: "dns".into(),
                    error: None,
                },
            ],
            selected_endpoint_ip: Some("192.0.2.1".into()),
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: Some(UNIX_EPOCH),
            resolution_error: None,
            resolved_at: UNIX_EPOCH,
            config_generation: 1,
        }
    }

    #[test]
    fn servfail_refused_and_truncated_responses_try_the_next_upstream() {
        let mut servfail = vec![0u8; 12];
        servfail[2] = 0x80;
        servfail[3] = 2;
        assert!(should_try_next_candidate(&servfail, true));
        assert!(!should_try_next_candidate(&servfail, false));

        let mut refused = servfail.clone();
        refused[3] = 5;
        assert!(should_try_next_candidate(&refused, true));

        let mut truncated = vec![0u8; 12];
        truncated[2] = 0x82;
        assert!(should_try_next_candidate(&truncated, true));

        let mut successful = vec![0u8; 12];
        successful[2] = 0x80;
        assert!(!should_try_next_candidate(&successful, true));
    }

    #[test]
    fn forwarding_retry_errors_are_classified_without_exposing_details() {
        assert_eq!(
            doh_retry_error_category(&doh_client::DohError::Transport),
            Some("transport")
        );
        assert_eq!(
            doh_retry_error_category(&doh_client::DohError::HttpStatus(503)),
            Some("http")
        );
        assert_eq!(
            doh_retry_error_category(&doh_client::DohError::PeerMismatch),
            Some("invalid_response")
        );
        assert_eq!(
            doh_retry_error_category(&doh_client::DohError::Cancelled),
            None
        );
    }

    #[test]
    fn candidate_diagnostics_separate_bootstrap_and_probe_failures() {
        let mut candidate = forwarding_candidate();
        candidate.candidate_source = "cache".into();
        candidate.resolution_error = Some("transport".into());
        candidate.resolved_at = SystemTime::now();
        candidate.endpoint_probes[1].success = false;
        let snapshot = ResolverSnapshot {
            candidates: vec![candidate],
            probe_results: vec![ProbeResult {
                server_id: "resolver-a".into(),
                domain: "health.example".into(),
                success: false,
                required: true,
                checked_at: UNIX_EPOCH,
                duration: Duration::from_millis(1),
                addresses: Vec::new(),
                dns_ok: false,
                http_checked: false,
                http_ok: false,
                http_status: None,
                error: String::new(),
            }],
            ..ResolverSnapshot::default()
        };
        assert_eq!(
            candidate_diagnostic_counts(&snapshot),
            (0, 0, 1, 0, 0, 1, 1)
        );
    }

    #[test]
    fn delayed_hedge_cancels_the_losing_bootstrap_request() {
        let candidate = forwarding_candidate();
        let losing_request_cancelled = Arc::new(AtomicBool::new(false));
        let observed_cancel = Arc::clone(&losing_request_cancelled);
        let outcome = forward_candidate_hedged_with(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(1),
            None,
            move |ip, _query, _timeout, cancellation| {
                if ip == "192.0.2.1".parse::<IpAddr>().unwrap() {
                    while !cancellation.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    observed_cancel.store(true, Ordering::Release);
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
                let mut response = vec![0; 12];
                response[2] = 0x80;
                Ok(response)
            },
        );
        assert!(outcome.response.is_some());
        assert!(outcome.hedge_win);
        assert!(outcome.attempts >= 2);
        for _ in 0..20 {
            if losing_request_cancelled.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(losing_request_cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn daemon_shutdown_cancels_an_inflight_dns_forwarding_attempt() {
        let candidate = forwarding_candidate();
        let shutdown = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&shutdown);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let setter = thread::spawn(move || {
            started_rx.recv().unwrap();
            trigger.store(true, Ordering::Release);
        });
        let request_cancelled = Arc::new(AtomicBool::new(false));
        let observed_cancel = Arc::clone(&request_cancelled);
        let started = Instant::now();
        let outcome = forward_candidate_hedged_with(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(1),
            Some(&shutdown),
            move |_ip, _query, _timeout, cancellation| {
                started_tx.send(()).unwrap();
                while !cancellation.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(2));
                }
                observed_cancel.store(true, Ordering::Release);
                Err(doh_client::DohError::Cancelled)
            },
        );
        setter.join().unwrap();
        let cancellation_deadline = Instant::now() + Duration::from_secs(1);
        while !request_cancelled.load(Ordering::Acquire) && Instant::now() < cancellation_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(outcome.response.is_none());
        assert!(request_cancelled.load(Ordering::Acquire));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn daemon_shutdown_cancels_many_concurrent_dns_forwarding_attempts() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        const REQUESTS: usize = 24;
        let mut candidate = forwarding_candidate();
        // One endpoint per request keeps the test focused on shutdown
        // cancellation rather than hedge arbitration.
        candidate.endpoint_probes.truncate(1);
        let gate: &'static DnsRequestGate = Box::leak(Box::new(DnsRequestGate::new(REQUESTS)));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cancellations = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(REQUESTS));
        let (started_tx, started_rx) = mpsc::channel();

        let workers = (0..REQUESTS)
            .map(|_| {
                let candidate = candidate.clone();
                let shutdown = Arc::clone(&shutdown);
                let cancellations = Arc::clone(&cancellations);
                let start = Arc::clone(&start);
                let started_tx = started_tx.clone();
                thread::spawn(move || {
                    start.wait();
                    forward_candidate_hedged_with_gate(
                        &candidate,
                        &[0; 12],
                        Instant::now() + Duration::from_secs(3),
                        Duration::from_secs(3),
                        Some(&shutdown),
                        gate,
                        move |_ip, _query, _timeout, cancellation| {
                            started_tx.send(()).unwrap();
                            while !cancellation.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(1));
                            }
                            cancellations.fetch_add(1, Ordering::AcqRel);
                            Err(doh_client::DohError::Cancelled)
                        },
                    )
                })
            })
            .collect::<Vec<_>>();

        let started_deadline = Instant::now() + Duration::from_secs(2);
        for _ in 0..REQUESTS {
            let remaining = started_deadline.saturating_duration_since(Instant::now());
            assert!(
                started_rx.recv_timeout(remaining).is_ok(),
                "all concurrent DoH attempts must start before shutdown"
            );
        }

        let shutdown_started = Instant::now();
        shutdown.store(true, Ordering::Release);
        for worker in workers {
            let outcome = worker.join().expect("forwarding worker must not panic");
            assert!(
                outcome.response.is_none(),
                "shutdown must not return a response from an in-flight request"
            );
            assert_eq!(outcome.attempts, 1);
        }

        let forwarding_elapsed = shutdown_started.elapsed();
        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        while (cancellations.load(Ordering::Acquire) < REQUESTS || gate.active() > 0)
            && Instant::now() < cleanup_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(cancellations.load(Ordering::Acquire), REQUESTS);
        assert_eq!(gate.active(), 0, "all attempt permits must be released");
        assert!(
            forwarding_elapsed < Duration::from_secs(1),
            "concurrent in-flight forwarding must stop promptly"
        );
    }

    #[test]
    fn daemon_shutdown_cancels_concurrent_hedged_dns_forwarding_attempts() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        const REQUESTS: usize = 24;
        const ATTEMPTS: usize = REQUESTS * 2;
        let mut candidate = forwarding_candidate();
        // Use the deterministic fallback hedge delay and keep both probed IPs.
        candidate.url = "not-an-https-endpoint".into();
        let gate: &'static DnsRequestGate = Box::leak(Box::new(DnsRequestGate::new(ATTEMPTS)));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cancellations = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(REQUESTS));
        let (started_tx, started_rx) = mpsc::channel();

        let workers = (0..REQUESTS)
            .map(|_| {
                let candidate = candidate.clone();
                let shutdown = Arc::clone(&shutdown);
                let cancellations = Arc::clone(&cancellations);
                let start = Arc::clone(&start);
                let started_tx = started_tx.clone();
                thread::spawn(move || {
                    start.wait();
                    forward_candidate_hedged_with_gate(
                        &candidate,
                        &[0; 12],
                        Instant::now() + Duration::from_secs(4),
                        Duration::from_secs(4),
                        Some(&shutdown),
                        gate,
                        move |_ip, _query, _timeout, cancellation| {
                            started_tx.send(()).unwrap();
                            while !cancellation.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(1));
                            }
                            cancellations.fetch_add(1, Ordering::AcqRel);
                            Err(doh_client::DohError::Cancelled)
                        },
                    )
                })
            })
            .collect::<Vec<_>>();

        let started_deadline = Instant::now() + Duration::from_secs(3);
        for _ in 0..ATTEMPTS {
            let remaining = started_deadline.saturating_duration_since(Instant::now());
            assert!(
                started_rx.recv_timeout(remaining).is_ok(),
                "both concurrent hedge attempts must start before shutdown"
            );
        }

        let shutdown_started = Instant::now();
        shutdown.store(true, Ordering::Release);
        for worker in workers {
            let outcome = worker
                .join()
                .expect("hedged forwarding worker must not panic");
            assert!(
                outcome.response.is_none(),
                "shutdown must not return a response from an in-flight hedge"
            );
            assert_eq!(outcome.attempts, 2);
        }

        let forwarding_elapsed = shutdown_started.elapsed();
        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        while (cancellations.load(Ordering::Acquire) < ATTEMPTS || gate.active() > 0)
            && Instant::now() < cleanup_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(cancellations.load(Ordering::Acquire), ATTEMPTS);
        assert_eq!(
            gate.active(),
            0,
            "all hedged attempt permits must be released"
        );
        assert!(
            forwarding_elapsed < Duration::from_secs(1),
            "concurrent hedged forwarding must stop promptly"
        );
    }

    #[test]
    fn hedge_retries_after_attempt_gate_capacity_is_released() {
        let gate: &'static DnsRequestGate = Box::leak(Box::new(DnsRequestGate::new(2)));
        let blocker = gate.try_acquire().unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            drop(blocker);
        });
        let mut candidate = forwarding_candidate();
        // Force the deterministic fallback hedge delay rather than any
        // adaptive latency sample left by unrelated tests.
        candidate.url = "not-an-https-endpoint".into();
        let outcome = forward_candidate_hedged_with_gate(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(3),
            Duration::from_secs(2),
            None,
            gate,
            |ip, _query, _timeout, cancellation| {
                if ip == "192.0.2.1".parse::<IpAddr>().unwrap() {
                    while !cancellation.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(2));
                    }
                    return Err(doh_client::DohError::Cancelled);
                }
                let mut response = vec![0; 12];
                response[2] = 0x80;
                Ok(response)
            },
        );
        release.join().unwrap();
        assert!(outcome.response.is_some());
        assert!(outcome.hedge_win);
        assert_eq!(outcome.attempts, 2);
        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        while gate.active() > 0 && Instant::now() < cleanup_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(gate.active(), 0);
    }

    #[test]
    fn fast_first_bootstrap_response_does_not_launch_a_hedge() {
        let candidate = forwarding_candidate();
        let outcome = forward_candidate_hedged_with(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(1),
            None,
            |_ip, _query, _timeout, _cancel| {
                let mut response = vec![0; 12];
                response[2] = 0x80;
                Ok(response)
            },
        );
        assert!(outcome.response.is_some());
        assert!(!outcome.hedge_win);
        assert_eq!(outcome.attempts, 1);
    }

    #[test]
    fn concurrent_hedged_forwarding_cancels_losers_and_releases_attempt_permits() {
        const REQUESTS: usize = 48;
        use std::sync::{Arc, Barrier};

        let gate: &'static DnsRequestGate =
            Box::leak(Box::new(DnsRequestGate::new(DOH_FORWARD_ATTEMPT_LIMIT)));
        let start = Arc::new(Barrier::new(REQUESTS));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let workers = (0..REQUESTS)
            .map(|_| {
                let start = Arc::clone(&start);
                let active = Arc::clone(&active);
                let maximum = Arc::clone(&maximum);
                let finished = Arc::clone(&finished);
                thread::spawn(move || {
                    let candidate = forwarding_candidate();
                    start.wait();
                    let outcome = forward_candidate_hedged_with_gate(
                        &candidate,
                        &[0; 12],
                        Instant::now() + Duration::from_secs(3),
                        Duration::from_secs(2),
                        None,
                        gate,
                        move |ip, _query, _timeout, cancellation| {
                            let now_active = active.fetch_add(1, Ordering::AcqRel) + 1;
                            maximum.fetch_max(now_active, Ordering::Relaxed);
                            if ip == "192.0.2.1".parse::<IpAddr>().unwrap() {
                                while !cancellation.load(Ordering::Acquire) {
                                    thread::sleep(Duration::from_millis(1));
                                }
                            }
                            let mut response = vec![0; 12];
                            response[2] = 0x80;
                            active.fetch_sub(1, Ordering::AcqRel);
                            finished.fetch_add(1, Ordering::Release);
                            Ok(response)
                        },
                    );
                    assert!(outcome.response.is_some());
                    assert!(outcome.hedge_win);
                    assert_eq!(outcome.attempts, 2);
                })
            })
            .collect::<Vec<_>>();

        for worker in workers {
            worker
                .join()
                .expect("concurrent forwarding worker must not panic");
        }

        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        while (finished.load(Ordering::Acquire) < REQUESTS * 2 || gate.active() > 0)
            && Instant::now() < cleanup_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(finished.load(Ordering::Acquire), REQUESTS * 2);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(maximum.load(Ordering::Relaxed) <= DOH_FORWARD_ATTEMPT_LIMIT);
        assert_eq!(gate.active(), 0);
    }

    #[test]
    fn truncated_response_uses_alternate_bootstrap_ip() {
        let candidate = forwarding_candidate();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let outcome = forward_candidate_hedged_with(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(1),
            None,
            move |_ip, _query, _timeout, _cancel| {
                let call = observed.fetch_add(1, Ordering::Relaxed);
                let mut response = vec![0; 12];
                response[2] = if call == 0 { 0x82 } else { 0x80 };
                Ok(response)
            },
        );
        assert!(outcome.response.is_some());
        assert_eq!(outcome.quality_rejections, 1);
        assert_eq!(outcome.attempts, 2);
    }

    #[test]
    fn servfail_uses_one_alternate_bootstrap_ip_before_returning_provider_response() {
        let candidate = forwarding_candidate();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let outcome = forward_candidate_hedged_with(
            &candidate,
            &[0; 12],
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(1),
            None,
            move |_ip, _query, _timeout, _cancel| {
                let call = observed.fetch_add(1, Ordering::Relaxed);
                let mut response = vec![0; 12];
                response[2] = 0x80;
                if call == 0 {
                    response[3] = 2;
                }
                Ok(response)
            },
        );
        assert!(outcome.response.is_some());
        assert_eq!(outcome.quality_rejections, 1);
        assert_eq!(outcome.attempts, 2);
    }

    #[test]
    fn doh_forward_latency_histogram_reports_bounded_percentiles() {
        let histogram = FixedLatencyHistogram::default();
        for sample in [
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(90),
            Duration::from_millis(150),
            Duration::from_millis(300),
            Duration::from_millis(900),
            Duration::from_secs(2),
            Duration::from_secs(5),
        ] {
            histogram.record(sample);
        }
        assert_eq!(histogram.percentile_ms(50), 200);
        assert_eq!(histogram.percentile_ms(95), 60_000);
        assert_eq!(histogram.sample_count(), 8);
    }

    #[test]
    fn dns_single_flight_wait_respects_query_deadline() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let key = "single-flight-deadline.example A";
        let owner_deadline = Instant::now() + Duration::from_secs(1);
        let owner = service
            .resolver
            .acquire_dns_flight(key, owner_deadline, None)
            .expect("first request must become the flight owner");

        let started = Instant::now();
        let waiter_deadline = Instant::now() + Duration::from_millis(40);
        let waiter = service
            .resolver
            .acquire_dns_flight(key, waiter_deadline, None);
        let elapsed = started.elapsed();

        assert!(
            waiter.is_none(),
            "duplicate request must time out while owner is active"
        );
        assert!(
            elapsed >= Duration::from_millis(35),
            "single-flight wait returned too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "single-flight wait exceeded the query deadline: {elapsed:?}"
        );
        assert_eq!(service.resolver.dns_coalesced.load(Ordering::Relaxed), 1);
        drop(owner);
    }

    #[test]
    fn daemon_shutdown_releases_concurrent_dns_single_flight_waiters() {
        use std::sync::{Arc, Barrier};

        const WAITERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let key = "single-flight-shutdown.example A";
        let owner = resolver
            .acquire_dns_flight(key, Instant::now() + Duration::from_secs(3), None)
            .expect("first request must own the single flight");
        let shutdown = Arc::new(AtomicBool::new(false));
        let start = Arc::new(Barrier::new(WAITERS + 1));
        let initial_coalesced = resolver.dns_coalesced.load(Ordering::Relaxed);

        let waiters = (0..WAITERS)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let shutdown = Arc::clone(&shutdown);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let flight = resolver.acquire_dns_flight(
                        key,
                        Instant::now() + Duration::from_secs(3),
                        Some(&shutdown),
                    );
                    let acquired = flight.is_some();
                    drop(flight);
                    acquired
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        let waiting_deadline = Instant::now() + Duration::from_secs(1);
        while resolver.dns_coalesced.load(Ordering::Relaxed) < initial_coalesced + WAITERS as u64
            && Instant::now() < waiting_deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            resolver.dns_coalesced.load(Ordering::Relaxed),
            initial_coalesced + WAITERS as u64,
            "all waiters must be blocked behind the owner before shutdown"
        );

        let shutdown_started = Instant::now();
        shutdown.store(true, Ordering::Release);
        for waiter in waiters {
            assert!(
                !waiter.join().expect("single-flight waiter must not panic"),
                "shutdown must release a waiter without granting flight ownership"
            );
        }
        assert!(
            shutdown_started.elapsed() < Duration::from_millis(250),
            "single-flight waiters must observe shutdown promptly"
        );
        drop(owner);
    }

    #[test]
    fn dropping_dns_single_flight_owner_releases_all_concurrent_waiters() {
        use std::sync::{Arc, Barrier};

        const WAITERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let key = "single-flight-owner-release.example A";
        let owner = resolver
            .acquire_dns_flight(key, Instant::now() + Duration::from_secs(3), None)
            .expect("first request must own the single flight");
        let start = Arc::new(Barrier::new(WAITERS + 1));
        let initial_coalesced = resolver.dns_coalesced.load(Ordering::Relaxed);

        let waiters = (0..WAITERS)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let flight = resolver.acquire_dns_flight(
                        key,
                        Instant::now() + Duration::from_secs(3),
                        None,
                    );
                    let acquired = flight.is_some();
                    drop(flight);
                    acquired
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        let waiting_deadline = Instant::now() + Duration::from_secs(1);
        while resolver.dns_coalesced.load(Ordering::Relaxed) < initial_coalesced + WAITERS as u64
            && Instant::now() < waiting_deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            resolver.dns_coalesced.load(Ordering::Relaxed),
            initial_coalesced + WAITERS as u64,
            "all waiters must be queued behind the owner before it is dropped"
        );

        drop(owner);
        for waiter in waiters {
            assert!(
                waiter.join().expect("single-flight waiter must not panic"),
                "dropping the owner must allow every waiter to acquire and release the flight"
            );
        }
        assert!(
            !resolver
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(key),
            "all single-flight ownership must be released"
        );
    }

    #[test]
    fn process_status_parser_converts_memory_and_thread_metrics() {
        let status = "Name:\ttest\nVmSize:\t2048 kB\nVmRSS:\t512 kB\nThreads:\t7\n";
        assert_eq!(
            parse_process_status(status),
            Some(ParsedProcessStatus {
                threads: 7,
                rss_bytes: 512 * 1024,
                virtual_bytes: 2048 * 1024,
            })
        );
        assert_eq!(parse_process_status("Name:\ttest\n"), None);
    }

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
        assert_eq!(service.endpoints().len(), 5);
        assert_eq!(service.targets().len(), 2);
        assert_eq!(service.targets()[0].qtypes, vec![28]);
        assert!(service.targets()[0].required);
        assert_eq!(service.targets()[1].qtypes, vec![1, 65]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dns_handler_returns_servfail_until_a_candidate_is_published() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let handler = service.dns_handler();
        let mut query = vec![0u8; 12];
        query[2] = 1;
        query[5] = 1;
        query.extend_from_slice(&[
            1, b'x', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0,
            1,
        ]);
        assert!(question_info(&query).is_some());
        assert!(crate::dns_cache::validate_dns_sections(&query));
        let response = handler(&query);
        assert_eq!(response.len(), query.len());
        assert_eq!(&response[12..], &query[12..]);
        assert_eq!(response[2] & 0x80, 0x80);
        assert_eq!(response[3] & 0x0f, 2);
        let status = (service.status_handler())();
        assert!(status.contains("\"queries\":1"));
        assert!(status.contains("\"failures\":1"));
        assert!(status.contains("\"bootstrap_extra_attempts\":0"));
        assert!(status.contains("\"dns_quality_rejections\":0"));
        assert!(status.contains("\"doh_forward_p50_ms\":0"));
        assert!(status.contains("\"doh_forward_p95_ms\":0"));
        assert!(status.contains("\"doh_forward_samples\":0"));
        assert!(status.contains("\"process\":"));
        assert!(!status.contains("\"heap_alloc_bytes\""));
        assert!(!status.contains("\"goroutines\""));
        assert!(status.contains("\"started_at\":\"20"));
        assert!(status.contains("\"updated_at\":\"20"));
        assert!(status.contains("\"hedge_wins\":0"));
        assert!(status.contains("\"doh_bootstrap\":{}"));
        assert!(status.contains("\"last_reload\":null"));
        assert!(status.contains("\"last_error\":null"));
        assert!(status.contains("\"active_udp\":0"));
        assert!(status.contains("\"udp_queue_depth\":0"));
        assert!(status.contains("\"active_tcp\":0"));
    }

    fn failure_test_service() -> ActiveDohService {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        ActiveDohService::from_snapshot(config, urls).unwrap()
    }

    fn failure_query(name_labels: &[&str]) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name_labels {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        query
    }

    #[test]
    fn in_flight_response_cannot_repopulate_cache_after_resolver_scope_changes() {
        let service = failure_test_service();
        let mut query = failure_query(&["race", "scope", "test"]);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&[0, 4, 192, 0, 2, 44]);
        query[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        let key = cache_key(&query).expect("valid cache key");
        let settings = ResolverSettings::from_config(service.config());
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        {
            let mut snapshot = service.resolver.snapshot.write().unwrap();
            snapshot.config_generation = 1;
            snapshot.selection_generation = 3;
        }
        assert!(
            !service
                .resolver
                .store_response_if_scope_current(&settings, &key, &key, None, &response, old_scope),
            "a changed selection generation rejects the old response"
        );
        assert_eq!(service.resolver.cache.stats().entries, 0);

        {
            let mut snapshot = service.resolver.snapshot.write().unwrap();
            snapshot.config_generation = 2;
        }
        let stale_config_scope = FailureScope {
            config_generation: 1,
            selection_generation: 3,
        };
        assert!(
            !service.resolver.store_response_if_scope_current(
                &settings,
                &key,
                &key,
                None,
                &response,
                stale_config_scope
            ),
            "a changed config generation rejects the old response"
        );
        assert_eq!(service.resolver.cache.stats().entries, 0);

        let current_scope = FailureScope {
            config_generation: 2,
            selection_generation: 3,
        };
        let cache_keys = ResolverCacheKeys::new(&key, current_scope);
        assert!(service.resolver.store_response_if_scope_current(
            &settings,
            &key,
            &cache_keys.fresh,
            Some(&cache_keys.stale),
            &response,
            current_scope
        ));
        assert_eq!(service.resolver.cache.stats().entries, 2);
        assert!(
            service
                .resolver
                .cached_response_if_scope_current(
                    &settings,
                    Some(&cache_keys.fresh),
                    0x1234,
                    current_scope
                )
                .is_some()
        );
        {
            let mut snapshot = service.resolver.snapshot.write().unwrap();
            snapshot.selection_generation = 4;
        }
        assert!(
            service
                .resolver
                .cached_response_if_scope_current(
                    &settings,
                    Some(&cache_keys.fresh),
                    0x1234,
                    current_scope
                )
                .is_none(),
            "fresh entries from an old selection are not served"
        );
    }

    #[test]
    fn concurrent_inflight_responses_cannot_write_after_selection_publication() {
        use std::sync::{Arc, Barrier};

        const WRITERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let settings = Arc::new(ResolverSettings::from_config(service.config()));
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let mut positive_response = failure_query(&["race", "publish", "test"]);
        positive_response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        positive_response[6..8].copy_from_slice(&1u16.to_be_bytes());
        positive_response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        positive_response.extend_from_slice(&60u32.to_be_bytes());
        positive_response.extend_from_slice(&[0, 4, 192, 0, 2, 44]);
        let response = Arc::new(positive_response);
        let start = Arc::new(Barrier::new(WRITERS + 1));

        // Hold the same lock used by selection publication while all simulated
        // in-flight requests reach their cache-write point. Once the new
        // snapshot is published and the lock is released, every old writer
        // must observe the generation change and discard its response.
        let publication_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let writers = (0..WRITERS)
            .map(|index| {
                let resolver = Arc::clone(&resolver);
                let settings = Arc::clone(&settings);
                let response = Arc::clone(&response);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    resolver.store_response_if_scope_current(
                        &settings,
                        &format!("failure-{index}"),
                        &format!("fresh-{index}"),
                        None,
                        response.as_slice(),
                        old_scope,
                    )
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        {
            let mut snapshot = resolver
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.config_generation = old_scope.config_generation;
            snapshot.selection_generation = old_scope.selection_generation + 1;
        }
        drop(publication_guard);

        for writer in writers {
            assert!(
                !writer
                    .join()
                    .expect("in-flight cache writer must not panic"),
                "an old-generation response must be rejected after publication"
            );
        }
        assert_eq!(
            resolver.cache.stats().entries,
            0,
            "no response from the previous selection may repopulate the cache"
        );
    }

    #[test]
    fn concurrent_inflight_responses_cannot_write_after_config_publication() {
        use std::sync::{Arc, Barrier};

        const WRITERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let settings = Arc::new(ResolverSettings::from_config(service.config()));
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let mut positive_response = failure_query(&["race", "config", "publish"]);
        positive_response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        positive_response[6..8].copy_from_slice(&1u16.to_be_bytes());
        positive_response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        positive_response.extend_from_slice(&60u32.to_be_bytes());
        positive_response.extend_from_slice(&[0, 4, 192, 0, 2, 45]);
        let response = Arc::new(positive_response);
        let start = Arc::new(Barrier::new(WRITERS + 1));

        // Hold the cache-scope lock while all simulated in-flight requests
        // reach their write point. Publish a new config generation before
        // releasing the lock; old responses must all be rejected.
        let publication_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let writers = (0..WRITERS)
            .map(|index| {
                let resolver = Arc::clone(&resolver);
                let settings = Arc::clone(&settings);
                let response = Arc::clone(&response);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    resolver.store_response_if_scope_current(
                        &settings,
                        &format!("config-failure-{index}"),
                        &format!("config-fresh-{index}"),
                        None,
                        response.as_slice(),
                        old_scope,
                    )
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        {
            let mut snapshot = resolver
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.config_generation = old_scope.config_generation + 1;
            snapshot.selection_generation = old_scope.selection_generation;
        }
        drop(publication_guard);

        for writer in writers {
            assert!(
                !writer
                    .join()
                    .expect("in-flight config cache writer must not panic"),
                "an old-config response must be rejected after publication"
            );
        }
        assert_eq!(
            resolver.cache.stats().entries,
            0,
            "no response from the previous config may repopulate the cache"
        );
    }

    #[test]
    fn concurrent_cache_readers_cannot_serve_after_selection_publication() {
        use std::sync::{Arc, Barrier};

        const READERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let settings = Arc::new(ResolverSettings::from_config(service.config()));
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let mut positive_response = failure_query(&["race", "read", "publish"]);
        positive_response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        positive_response[6..8].copy_from_slice(&1u16.to_be_bytes());
        positive_response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        positive_response.extend_from_slice(&60u32.to_be_bytes());
        positive_response.extend_from_slice(&[0, 4, 192, 0, 2, 46]);
        let cache_key = "concurrent-old-selection-fresh";
        {
            let mut snapshot = resolver.snapshot.write().unwrap();
            snapshot.config_generation = old_scope.config_generation;
            snapshot.selection_generation = old_scope.selection_generation;
        }
        assert!(resolver.store_response_if_scope_current(
            &settings,
            "concurrent-old-selection-failure",
            cache_key,
            None,
            &positive_response,
            old_scope,
        ));
        assert_eq!(resolver.cache.stats().entries, 1);

        let start = Arc::new(Barrier::new(READERS + 1));
        let publication_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let readers = (0..READERS)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let settings = Arc::clone(&settings);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    resolver.cached_response_if_scope_current(
                        &settings,
                        Some(cache_key),
                        0x1234,
                        old_scope,
                    )
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        {
            let mut snapshot = resolver
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.selection_generation = old_scope.selection_generation + 1;
        }
        drop(publication_guard);

        for reader in readers {
            assert!(
                reader
                    .join()
                    .expect("concurrent cache reader must not panic")
                    .is_none(),
                "an old-selection cache entry must not be served after publication"
            );
        }
        // Selection changes make the old key unreachable; they do not need
        // to synchronously evict the still-valid stale-window entry.
        assert_eq!(resolver.cache.stats().entries, 1);
    }

    #[test]
    fn concurrent_stale_readers_cannot_serve_after_config_publication() {
        use std::sync::{Arc, Barrier};

        const READERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let settings = Arc::new(ResolverSettings::from_config(service.config()));
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let mut positive_response = failure_query(&["race", "stale", "config"]);
        positive_response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        positive_response[6..8].copy_from_slice(&1u16.to_be_bytes());
        positive_response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        positive_response.extend_from_slice(&60u32.to_be_bytes());
        positive_response.extend_from_slice(&[0, 4, 192, 0, 2, 47]);
        let stale_key = ResolverCacheKeys::new("concurrent-old-config", old_scope).stale;
        assert!(resolver.cache.store_with_ttl(
            &stale_key,
            &positive_response,
            Duration::from_millis(10),
            settings.cache_limits,
        ));
        thread::sleep(Duration::from_millis(20));

        let start = Arc::new(Barrier::new(READERS + 1));
        let publication_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let readers = (0..READERS)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let settings = Arc::clone(&settings);
                let start = Arc::clone(&start);
                let stale_key = stale_key.clone();
                thread::spawn(move || {
                    start.wait();
                    resolver.stale_response_if_config_current(
                        &settings,
                        Some(&stale_key),
                        0x1234,
                        old_scope.config_generation,
                    )
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        {
            let mut snapshot = resolver
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.config_generation = old_scope.config_generation + 1;
            snapshot.selection_generation = old_scope.selection_generation;
        }
        drop(publication_guard);

        for reader in readers {
            assert!(
                reader
                    .join()
                    .expect("concurrent stale cache reader must not panic")
                    .is_none(),
                "a stale answer from the old config must not be served after publication"
            );
        }
        assert_eq!(
            resolver.cache.stats().entries,
            1,
            "the stale physical entry may remain but must be unreachable"
        );
    }

    #[test]
    fn concurrent_failure_cache_readers_cannot_serve_after_selection_publication() {
        use std::sync::{Arc, Barrier};

        const READERS: usize = 24;
        let service = failure_test_service();
        let resolver = Arc::clone(&service.resolver);
        let scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let query = failure_query(&["race", "failure", "cache"]);
        let response = dns_server::servfail_response(&query);
        resolver.store_failure(
            "concurrent-failure-cache",
            &response,
            scope,
            Duration::from_secs(5),
        );

        let start = Arc::new(Barrier::new(READERS + 1));
        let publication_guard = resolver
            .cache_scope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let readers = (0..READERS)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    resolver.cached_failure_if_scope_current(
                        "concurrent-failure-cache",
                        0x1234,
                        scope,
                    )
                })
            })
            .collect::<Vec<_>>();

        start.wait();
        {
            let mut snapshot = resolver
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.config_generation = scope.config_generation;
            snapshot.selection_generation = scope.selection_generation + 1;
        }
        drop(publication_guard);

        for reader in readers {
            assert!(
                reader
                    .join()
                    .expect("concurrent failure-cache reader must not panic")
                    .is_none(),
                "a failure response from the old selection must not be served"
            );
        }
    }

    #[test]
    fn resolver_cache_keys_keep_fresh_and_stale_entries_in_distinct_scopes() {
        let first = FailureScope {
            config_generation: 4,
            selection_generation: 7,
        };
        let switched = FailureScope {
            selection_generation: 8,
            ..first
        };
        let reconfigured = FailureScope {
            config_generation: 5,
            ..first
        };
        let first_keys = ResolverCacheKeys::new("dns-key", first);
        let switched_keys = ResolverCacheKeys::new("dns-key", switched);
        let reconfigured_keys = ResolverCacheKeys::new("dns-key", reconfigured);

        assert_ne!(first_keys.fresh, switched_keys.fresh);
        assert_ne!(first_keys.flight, switched_keys.flight);
        assert_eq!(first_keys.stale, switched_keys.stale);
        assert_ne!(first_keys.stale, reconfigured_keys.stale);
    }

    #[test]
    fn stale_recheck_suppression_is_key_scoped_and_expires() {
        let service = failure_test_service();
        let now = Instant::now();
        assert!(!service.resolver.stale_recheck_suppressed("stale-a", now));
        service.resolver.mark_stale_recheck("stale-a", now);
        assert!(
            service
                .resolver
                .stale_recheck_suppressed("stale-a", now + Duration::from_secs(1))
        );
        assert!(
            !service
                .resolver
                .stale_recheck_suppressed("stale-b", now + Duration::from_secs(1))
        );
        assert!(!service.resolver.stale_recheck_suppressed(
            "stale-a",
            now + STALE_RECHECK_INTERVAL + Duration::from_millis(1)
        ));
    }

    #[test]
    fn stale_dns_answer_survives_selection_change_but_not_config_reload() {
        let service = failure_test_service();
        let settings = ResolverSettings::from_config(service.config());
        let scope = FailureScope {
            config_generation: 1,
            selection_generation: 1,
        };
        let keys = ResolverCacheKeys::new("stale-key", scope);
        let mut response = failure_query(&["stale", "scope", "test"]);
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&[0, 4, 192, 0, 2, 55]);
        assert!(service.resolver.cache.store_with_ttl(
            &keys.stale,
            &response,
            Duration::from_millis(10),
            settings.cache_limits
        ));
        std::thread::sleep(Duration::from_millis(20));
        {
            let mut snapshot = service.resolver.snapshot.write().unwrap();
            snapshot.config_generation = 1;
            snapshot.selection_generation = 2;
        }
        let stale = service
            .resolver
            .stale_response_if_config_current(&settings, Some(&keys.stale), 0xBEEF, 1)
            .expect("stale answer remains available after selection withdrawal");
        assert_eq!(&stale[..2], &0xBEEFu16.to_be_bytes());
        let ttl_offset = question_info(&stale).unwrap().3 + 6;
        assert_eq!(
            u32::from_be_bytes(stale[ttl_offset..ttl_offset + 4].try_into().unwrap()),
            1
        );

        {
            let mut snapshot = service.resolver.snapshot.write().unwrap();
            snapshot.config_generation = 2;
        }
        assert!(
            service
                .resolver
                .stale_response_if_config_current(&settings, Some(&keys.stale), 0xCAFE, 1)
                .is_none(),
            "stale answer from a previous config generation is unreachable"
        );
    }

    #[test]
    fn cached_failure_is_served_only_within_the_scope_that_produced_it() {
        let service = failure_test_service();
        let scope = FailureScope {
            config_generation: 3,
            selection_generation: 7,
        };
        let response =
            dns_server::servfail_response(&failure_query(&["failure", "example", "com"]));
        service
            .resolver
            .store_failure("example.test A", &response, scope, Duration::from_secs(15));

        let hit = service
            .resolver
            .cached_failure("example.test A", 0xBEEF, scope)
            .expect("same scope is served");
        assert_eq!(
            &hit[..2],
            &0xBEEFu16.to_be_bytes(),
            "transaction id is restored"
        );
        for other in [
            FailureScope {
                selection_generation: 8,
                ..scope
            },
            FailureScope {
                config_generation: 4,
                ..scope
            },
        ] {
            assert!(
                service
                    .resolver
                    .cached_failure("example.test A", 1, other)
                    .is_none(),
                "{other:?} must not be answered from a failure of {scope:?}"
            );
        }
    }

    #[test]
    fn servfail_cache_honors_negative_ttl_with_five_second_cap() {
        let service = failure_test_service();
        let scope = FailureScope {
            config_generation: 1,
            selection_generation: 2,
        };
        let response = dns_server::servfail_response(&failure_query(&["ttl", "test"]));
        service
            .resolver
            .store_failure("ttl.test A", &response, scope, Duration::from_secs(15));
        let expires = service
            .resolver
            .failure_cache
            .lock()
            .unwrap()
            .get(&scope.failure_cache_key("ttl.test A"))
            .unwrap()
            .expires;
        let remaining = expires.saturating_duration_since(Instant::now());
        assert!(remaining <= Duration::from_secs(5));
        assert!(remaining >= Duration::from_secs(4));

        service
            .resolver
            .store_failure("disabled.test A", &response, scope, Duration::ZERO);
        assert!(
            service
                .resolver
                .cached_failure("disabled.test A", 1, scope)
                .is_none(),
            "negative_ttl=0 disables SERVFAIL caching"
        );
    }

    #[test]
    fn failure_scope_follows_the_published_selection() {
        let mut snapshot = ResolverSnapshot::default();
        let before = FailureScope::of(&snapshot);
        snapshot.selection_generation = 1;
        assert_ne!(FailureScope::of(&snapshot), before);
        let before_config = FailureScope::of(&snapshot);
        snapshot.config_generation = 1;
        assert_ne!(FailureScope::of(&snapshot), before_config);
    }

    #[test]
    fn failure_cache_scope_advances_when_the_selection_is_cleared() {
        use crate::active_doh_selector::{Policy, ProbeResult, Selector};

        let mut selector = Selector::new(Policy::default());
        let now = SystemTime::now();
        let mut candidate = log_candidate("resolver-a");
        candidate.resolved_at = now;
        let result = ProbeResult {
            server_id: candidate.server_id.clone(),
            domain: "health.example".into(),
            success: true,
            required: true,
            checked_at: now,
            duration: Duration::from_millis(1),
            addresses: vec!["192.0.2.10".into()],
            dns_ok: true,
            http_checked: false,
            http_ok: false,
            http_status: None,
            error: String::new(),
        };
        assert!(selector.select(&[candidate], &[result], now).is_some());
        let selected_generation = selector.generation();

        assert!(
            selector
                .select(&[], &[], now + Duration::from_secs(1))
                .is_none()
        );
        let cleared_generation = selector.generation();
        assert!(cleared_generation > selected_generation);

        let service = failure_test_service();
        let old_scope = FailureScope {
            config_generation: 1,
            selection_generation: selected_generation,
        };
        let response = dns_server::servfail_response(&failure_query(&["scope", "test"]));
        service.resolver.store_failure(
            "scope.test A",
            &response,
            old_scope,
            Duration::from_secs(15),
        );
        let new_scope = FailureScope {
            selection_generation: cleared_generation,
            ..old_scope
        };
        assert!(
            service
                .resolver
                .cached_failure("scope.test A", 1, new_scope)
                .is_none(),
            "a SERVFAIL cached before selection loss must not reappear after selection clears"
        );
    }

    #[test]
    fn cached_servfail_keeps_the_question_case_of_the_current_client() {
        let service = failure_test_service();
        let handler = service.dns_handler();
        // No selection is published, so both answers are local SERVFAILs and
        // the second one is served from the failure cache.
        let first = handler(&failure_query(&["example", "com"]));
        assert_eq!(first[3] & 0x0f, 2);
        let mixed = failure_query(&["FaIlUrE", "ExAmPlE", "CoM"]);
        let second = handler(&mixed);
        assert_eq!(second[3] & 0x0f, 2);
        assert_eq!(
            &second[12..mixed.len()],
            &mixed[12..],
            "the cached failure must echo this client's question verbatim"
        );
    }

    fn log_candidate(id: &str) -> Candidate {
        Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec!["192.0.2.1".into(), "192.0.2.2".into()],
            ipv6: vec![],
            endpoint_probes: vec![],
            selected_endpoint_ip: None,
            resolved_by: None,
            candidate_source: "dns".into(),
            last_probe_at: None,
            resolution_error: None,
            resolved_at: UNIX_EPOCH,
            config_generation: 1,
        }
    }

    fn log_snapshot(selected: Option<&str>, generation: u64) -> ResolverSnapshot {
        ResolverSnapshot {
            selected: selected.map(log_candidate),
            selection_generation: generation,
            score: 3,
            check_count: 4,
            latency_ms: 25,
            fresh_until: selected.map(|_| UNIX_EPOCH + Duration::from_secs(600)),
            candidates: vec![log_candidate("a"), log_candidate("b")],
            ..ResolverSnapshot::default()
        }
    }

    fn rendered(lines: &[(&'static str, String)]) -> Vec<String> {
        lines
            .iter()
            .map(|(level, text)| format!("{level} {text}"))
            .collect()
    }

    #[test]
    fn publication_logs_a_selection_change_once_and_stays_quiet_when_nothing_changed() {
        let before = log_snapshot(Some("a"), 1);
        let after = log_snapshot(Some("b"), 2);
        let lines = rendered(&publication_log_lines(&before, &after, "google", 5));
        assert_eq!(
            lines,
            vec![
                "INFO ACTIVE_DOH selected server=b endpoint_ip=none resolved_by=unknown source=dns score=3/4 latency=25ms ipv4=2 ipv6=0 generation=2 freshness_until=1970-01-01T00:10:00Z",
                "INFO DNS upstream selection changed group=google old=a new=b",
            ]
        );
        assert!(publication_log_lines(&after, &after.clone(), "google", 5).is_empty());
        let first = rendered(&publication_log_lines(
            &ResolverSnapshot::default(),
            &after,
            "google",
            5,
        ));
        assert!(
            first.last().unwrap().ends_with("old=none new=b"),
            "{first:?}"
        );
    }

    #[test]
    fn publication_logs_why_no_endpoint_is_usable() {
        let before = log_snapshot(Some("a"), 1);
        let none = log_snapshot(None, 0);
        let lines = rendered(&publication_log_lines(&before, &none, "google", 5));
        assert_eq!(
            lines,
            vec![
                "WARN ACTIVE_DOH no healthy endpoint selected candidates=2 successful_checks=0",
                "WARN DNS upstream selection cleared group=google old=a reason=no_usable_upstream",
            ]
        );
        let no_targets = rendered(&publication_log_lines(&none, &none, "google", 0));
        assert_eq!(
            no_targets,
            vec!["WARN ACTIVE_DOH no configured check domains are available"]
        );
        let mut empty = none.clone();
        empty.candidates.clear();
        let no_endpoints = rendered(&publication_log_lines(&none, &empty, "google", 5));
        assert_eq!(
            no_endpoints,
            vec![
                "INFO ACTIVE_DOH probe summary candidates=0 endpoint_probes=0 endpoint_probe_successes=0 endpoint_probe_failures=0 check_targets=5 check_successes=0 check_failures=0",
                "INFO ACTIVE_DOH candidate eligibility candidates=0 eligible=0 excluded=0 unresolved=0 stale=0 cached_ip_fallback=0 bootstrap_failed=0 endpoint_probe_failed=0 endpoint_probe_partial=0 required_check_failed=0",
                "WARN ACTIVE_DOH no fresh bootstrap endpoints are eligible",
            ]
        );
    }

    #[test]
    fn publication_logs_only_upstream_health_transitions() {
        let health = |state: &str, failures: u64, error: &str| UpstreamHealthStatus {
            state: state.into(),
            failure_streak: failures,
            last_error: error.into(),
            ..UpstreamHealthStatus::default()
        };
        let mut previous = log_snapshot(Some("a"), 1);
        previous
            .upstream_health
            .insert("a".into(), health("up", 0, ""));
        previous
            .upstream_health
            .insert("b".into(), health("up", 0, ""));
        let mut next = previous.clone();
        next.upstream_health
            .insert("a".into(), health("down", 2, "gemini.google.com: timeout"));
        next.upstream_health.insert("c".into(), health("up", 0, ""));
        let lines = rendered(&publication_log_lines(&previous, &next, "google", 5));
        assert_eq!(
            lines,
            vec![
                "WARN HEALTH upstream=a state=down previous=up failures=2 error=gemini.google.com: timeout",
                "INFO HEALTH upstream=c state=up previous=none failures=0",
            ],
            "unchanged upstream b must not be logged"
        );
    }

    #[test]
    fn doh_bootstrap_status_reports_endpoint_resolution_and_probe_state() {
        let candidate = Candidate {
            server_id: "resolver-a".into(),
            url: "https://dns.example/dns-query".into(),
            hostname: "dns.example".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec!["2606:4700:4700::1111".into()],
            endpoint_probes: vec![crate::active_doh_selector::EndpointProbe {
                ip: "1.1.1.1".into(),
                success: true,
                duration: Duration::from_millis(23),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some("1.1.1.1".into()),
            resolved_by: Some("1.1.1.1:53".into()),
            candidate_source: "dns".into(),
            last_probe_at: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_010)),
            resolution_error: None,
            resolved_at: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            config_generation: 7,
        };
        let fresh_until = UNIX_EPOCH + Duration::from_secs(1_700_000_600);
        let snapshot = ResolverSnapshot {
            candidates: vec![candidate.clone()],
            selected: Some(candidate),
            fresh_until: Some(fresh_until),
            ..ResolverSnapshot::default()
        };

        let status = doh_bootstrap_status_json(&snapshot);
        assert!(status.contains("\"resolver-a\":"));
        assert!(status.contains("\"hostname\":\"dns.example\""));
        assert!(status.contains("\"resolved_ips\":[\"1.1.1.1\",\"2606:4700:4700::1111\"]"));
        assert!(status.contains("\"selected_ip\":\"1.1.1.1\""));
        assert!(status.contains("\"last_probe_at\":\"2023-11-14T22:13:30Z\""));
        assert!(status.contains("\"candidate_source\":\"dns\""));
        assert!(status.contains("\"resolution_error\":null"));
        assert!(status.contains("\"source\":\"dns\""));
        assert!(status.contains("\"error\":null"));
        assert!(status.contains("\"resolved_by\":\"1.1.1.1:53\""));
        assert!(status.contains("\"selected_until\":\"2023-11-14T22:23:20Z\""));
        assert!(status.contains("\"result\":\"ok\""));
        assert!(status.contains("\"response_ms\":23"));
    }

    #[test]
    fn fresh_dns_cache_hit_restores_transaction_id_without_an_active_endpoint() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut query = vec![0xabu8, 0xcdu8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 16, 0, 1,
        ]);
        let key = cache_key(&query).unwrap();
        let snapshot = service.resolver.snapshot.read().unwrap().clone();
        let cache_keys = ResolverCacheKeys::new(&key, FailureScope::of(&snapshot));
        let ttl_offset = query.len() + 6;
        let mut response = query.clone();
        response[..2].copy_from_slice(&[0x12, 0x34]);
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1]);
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&[4, b't', b'e', b's', b't']);
        assert!(service.resolver.cache.store_with_ttl(
            &cache_keys.fresh,
            &response,
            Duration::from_secs(30),
            service.resolver.settings.read().unwrap().cache_limits,
        ));
        let handler = service.dns_handler();
        let answer = handler(&query);
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[answer.len() - 5..], &[4, b't', b'e', b's', b't']);

        assert!(service.resolver.cache.store_with_ttl(
            &cache_keys.fresh,
            &response,
            Duration::from_millis(10),
            service.resolver.settings.read().unwrap().cache_limits,
        ));
        assert!(service.resolver.cache.store_with_ttl(
            &cache_keys.stale,
            &response,
            Duration::from_millis(10),
            service.resolver.settings.read().unwrap().cache_limits,
        ));
        std::thread::sleep(Duration::from_millis(20));
        let stale = handler(&query);
        assert_eq!(&stale[..2], &[0xab, 0xcd]);
        assert_eq!(
            u32::from_be_bytes(stale[ttl_offset..ttl_offset + 4].try_into().unwrap()),
            1
        );
    }

    #[test]
    fn non_in_qclass_is_refused_before_a_fresh_dns_cache_hit() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut query = vec![0xabu8, 0xcdu8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 16, 0, 3,
        ]);
        let key = cache_key(&query).unwrap();
        let snapshot = service.resolver.snapshot.read().unwrap().clone();
        let cache_keys = ResolverCacheKeys::new(&key, FailureScope::of(&snapshot));
        let mut cached_response = query.clone();
        cached_response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        assert!(service.resolver.cache.store_with_ttl(
            &cache_keys.fresh,
            &cached_response,
            Duration::from_secs(30),
            service.resolver.settings.read().unwrap().cache_limits,
        ));

        let answer = (service.dns_handler())(&query);
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(answer[3] & 0x0f, 5);
        assert_eq!(service.resolver.route_refused.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn active_doh_a_cache_cannot_bypass_src_membership() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let mut query = vec![0xabu8, 0xcdu8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 1, 0, 1,
        ]);
        let key = cache_key(&query).unwrap();
        let snapshot = service.resolver.snapshot.read().unwrap().clone();
        let cache_keys = ResolverCacheKeys::new(&key, FailureScope::of(&snapshot));
        let mut response = query.clone();
        response[..2].copy_from_slice(&[0x12, 0x34]);
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 1, 1, 1]);
        assert!(service.resolver.cache.store_with_ttl(
            &cache_keys.fresh,
            &response,
            Duration::from_secs(30),
            service.resolver.settings.read().unwrap().cache_limits,
        ));

        let answer = service.dns_handler()(&query);
        assert_eq!(
            answer[3] & 0x0f,
            2,
            "unknown SRC membership must fail closed"
        );
        assert_ne!(&answer[answer.len() - 4..], &[1, 1, 1, 1]);
    }

    #[test]
    fn local_hosts_are_answered_before_cache_or_upstream_resolution() {
        let mut config = Config::default_config();
        config.local_hosts.insert(
            "manual.example".into(),
            LocalHost {
                ipv4: vec!["192.0.2.55".into()],
                ipv6: Vec::new(),
            },
        );
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/dns-query", upstream.id),
                )
            })
            .collect();
        config.dns_max_concurrent = 1;
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let _upstream_gate_saturated = service.resolver.dns_gate.try_acquire().unwrap();
        let handler = service.dns_handler();
        let mut query = vec![0x11, 0x22, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[
            6, b'm', b'a', b'n', b'u', b'a', b'l', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
            0, 1, 0, 1,
        ]);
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
        let cache_limits = CacheLimits {
            enabled: true,
            max_entries: 8,
            max_bytes: 4096,
        };
        assert!(service.resolver.cache.store_with_ttl(
            "before-reload.example A",
            &[0u8; 12],
            Duration::from_secs(60),
            cache_limits,
        ));
        service.resolver.snapshot.write().unwrap().score = 73;
        fs::write(
            dir.join("doh-servers.txt"),
            "# provider-id;https-url\ncustom;https://custom.example/dns-query\n",
        )
        .unwrap();
        assert!(service.reload_from_disk().unwrap());
        assert_eq!(service.endpoints().len(), 1);
        assert_eq!(service.endpoints()[0].server_id, "custom");
        assert_eq!(service.config_generation, generation + 1);
        assert_eq!(service.resolver.cache.stats().entries, 0);
        assert_eq!(service.resolver.snapshot.read().unwrap().score, 0);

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
        assert!(!service.reload_from_disk().unwrap());
        assert_eq!(service.config.dns_listen_udp.to_string(), "127.0.0.1:5355");
        assert_eq!(
            service.persisted_config.dns_listen_udp.to_string(),
            "127.0.0.1:5356"
        );
        assert_eq!(service.config_generation, original_generation);
        let persisted = Config::from_json(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(persisted.dns_listen_udp.to_string(), "127.0.0.1:5356");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn quad_bulkhead_is_separate_from_the_shared_dns_request_gate() {
        let service = failure_test_service();
        let runtime = service.resolver.quad_doh.read().unwrap().clone();
        let permits = (0..8)
            .map(|_| {
                runtime
                    .try_acquire_request()
                    .expect("Quad capacity is available")
            })
            .collect::<Vec<_>>();
        assert!(runtime.try_acquire_request().is_none());
        assert_eq!(runtime.bulkhead_status().active, 8);
        assert!(service.resolver.dns_gate.try_acquire().is_some());
        drop(permits);
        assert_eq!(runtime.bulkhead_status().active, 0);
    }

    #[test]
    fn quad_failure_cache_is_short_lived_and_scoped_by_runtime_generation() {
        let cache = QuadFailureCache::default();
        let now = Instant::now();
        let first = "quad:src-generation-a:transport-1:query";
        let second = "quad:src-generation-a:transport-2:query";

        cache.insert(first, now);
        assert!(cache.contains(first, now + Duration::from_millis(500)));
        assert!(!cache.contains(second, now + Duration::from_millis(500)));
        assert!(!cache.contains(first, now + Duration::from_secs(2)));

        cache.insert(second, now);
        assert!(cache.contains(second, now));
        cache.remove(second);
        assert!(!cache.contains(second, now));
    }

    #[test]
    fn dns_request_gate_rejects_overload_and_releases_capacity_on_drop() {
        let gate = DnsRequestGate::new(1);
        let first = gate.try_acquire().unwrap();
        assert_eq!(gate.active(), 1);
        assert!(gate.try_acquire().is_none());
        drop(first);
        assert_eq!(gate.active(), 0);
        assert!(gate.try_acquire().is_some());
    }

    #[test]
    fn dns_request_gate_stays_bounded_under_concurrent_contention() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        const LIMIT: usize = 8;
        const WORKERS: usize = 48;
        const ITERATIONS: usize = 128;

        let gate = Arc::new(DnsRequestGate::new(LIMIT));
        let start = Arc::new(Barrier::new(WORKERS));
        let maximum = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let workers = (0..WORKERS)
            .map(|_| {
                let gate = Arc::clone(&gate);
                let start = Arc::clone(&start);
                let maximum = Arc::clone(&maximum);
                let completed = Arc::clone(&completed);
                std::thread::spawn(move || {
                    start.wait();
                    for _ in 0..ITERATIONS {
                        let permit = loop {
                            if let Some(permit) = gate.try_acquire() {
                                break permit;
                            }
                            std::thread::yield_now();
                        };
                        let active = gate.active();
                        maximum.fetch_max(active, Ordering::Relaxed);
                        // Keep the permit live while other workers contend.
                        for _ in 0..4 {
                            std::thread::yield_now();
                        }
                        completed.fetch_add(1, Ordering::Relaxed);
                        drop(permit);
                    }
                })
            })
            .collect::<Vec<_>>();

        for worker in workers {
            worker.join().expect("gate stress worker must not panic");
        }

        assert_eq!(completed.load(Ordering::Relaxed), WORKERS * ITERATIONS);
        assert!(maximum.load(Ordering::Relaxed) <= LIMIT);
        assert_eq!(gate.active(), 0);
        assert!(gate.try_acquire().is_some());
    }

    #[test]
    fn dns_concurrency_changes_require_restart_and_do_not_partially_hot_reload_config() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        let mut service = ActiveDohService::load(&dir).unwrap();
        let original_generation = service.config_generation;
        let config_path = dir.join("config.json");
        let raw = fs::read_to_string(&config_path).unwrap();
        let changed = raw.replace("\"dns_max_concurrent\": 256", "\"dns_max_concurrent\": 512");
        assert_ne!(raw, changed);
        fs::write(&config_path, &changed).unwrap();

        assert!(!service.reload_from_disk().unwrap());
        assert_eq!(service.config.dns_max_concurrent, 256);
        assert_eq!(service.config_generation, original_generation);
        assert_eq!(fs::read_to_string(&config_path).unwrap(), changed);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unrelated_health_interval_reload_preserves_dns_cache_and_resolver_snapshot() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        let mut service = ActiveDohService::load(&dir).unwrap();
        let original_generation = service.config_generation;
        let config_path = dir.join("config.json");
        let raw = fs::read_to_string(&config_path).unwrap();
        let changed = if raw.contains(r#""interval_seconds": 1500"#) {
            raw.replace(r#""interval_seconds": 1500"#, r#""interval_seconds": 1200"#)
        } else {
            raw.replace(r#""interval_seconds":1500"#, r#""interval_seconds":1200"#)
        };
        assert_ne!(raw, changed, "the default health interval must be present");
        fs::write(&config_path, &changed).unwrap();

        let cache_limits = CacheLimits {
            enabled: true,
            max_entries: 8,
            max_bytes: 4096,
        };
        assert!(service.resolver.cache.store_with_ttl(
            "health-interval.example A",
            &[0u8; 12],
            Duration::from_secs(60),
            cache_limits,
        ));
        service.resolver.snapshot.write().unwrap().score = 91;

        assert!(service.reload_from_disk().unwrap());
        assert_eq!(service.config.health.interval_seconds, 1200);
        assert_eq!(service.config_generation, original_generation);
        assert_eq!(service.resolver.cache.stats().entries, 1);
        assert_eq!(service.resolver.snapshot.read().unwrap().score, 91);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_required_change_preserves_listeners_while_hot_reloading_other_fields() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        let mut service = ActiveDohService::load(&dir).unwrap();
        let original_generation = service.config_generation;
        let config_path = dir.join("config.json");
        let raw = fs::read_to_string(&config_path).unwrap();
        let changed = raw
            .replace("127.0.0.1:5355", "127.0.0.1:5356")
            .replace("\"timeout_seconds\":5", "\"timeout_seconds\":9");
        assert_ne!(raw, changed);
        fs::write(&config_path, &changed).unwrap();

        assert!(service.reload_from_disk().unwrap());
        assert_eq!(service.config.dns_listen_udp.to_string(), "127.0.0.1:5355");
        assert_eq!(service.config.health.timeout_seconds, 9);
        assert_eq!(
            service.persisted_config.dns_listen_udp.to_string(),
            "127.0.0.1:5356"
        );
        assert_eq!(service.config_generation, original_generation);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn group_active_upstream_uses_health_state_in_configured_order_not_global_selection() {
        let mut snapshot = ResolverSnapshot::default();
        snapshot.upstream_health.insert(
            "provider-a".into(),
            UpstreamHealthStatus {
                state: "up".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        snapshot.upstream_health.insert(
            "provider-b".into(),
            UpstreamHealthStatus {
                state: "up".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        let mut config = Config::default_config();
        config.groups[0].upstreams = vec!["provider-a".into(), "provider-b".into()];
        let settings = ResolverSettings::from_config(&config);

        // Global ActiveDoH may select provider-b; group health projection still
        // reports provider-a because it is the first healthy member in group order.
        assert_eq!(group_active_upstream(&snapshot, &settings), "provider-a");
    }

    #[test]
    fn group_active_upstream_falls_back_to_first_not_down_member() {
        let mut snapshot = ResolverSnapshot::default();
        snapshot.upstream_health.insert(
            "provider-a".into(),
            UpstreamHealthStatus {
                state: "down".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        snapshot.upstream_health.insert(
            "provider-b".into(),
            UpstreamHealthStatus {
                state: "unknown".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        snapshot.upstream_health.insert(
            "provider-c".into(),
            UpstreamHealthStatus {
                state: "up".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        let mut config = Config::default_config();
        config.groups[0].upstreams = vec![
            "provider-a".into(),
            "provider-b".into(),
            "provider-c".into(),
        ];
        let settings = ResolverSettings::from_config(&config);

        // Any "up" wins over earlier unknown states.
        assert_eq!(group_active_upstream(&snapshot, &settings), "provider-c");

        snapshot
            .upstream_health
            .get_mut("provider-c")
            .unwrap()
            .state = "down".into();
        assert_eq!(group_active_upstream(&snapshot, &settings), "provider-b");
    }

    #[test]
    fn group_active_upstream_is_empty_when_every_member_is_down() {
        let mut snapshot = ResolverSnapshot::default();
        snapshot.upstream_health.insert(
            "provider-a".into(),
            UpstreamHealthStatus {
                state: "down".into(),
                ..UpstreamHealthStatus::default()
            },
        );
        let mut config = Config::default_config();
        config.groups[0].upstreams = vec!["provider-a".into()];
        let settings = ResolverSettings::from_config(&config);

        assert!(group_active_upstream(&snapshot, &settings).is_empty());
    }

    #[test]
    fn groups_status_json_exposes_upstream_and_gemini_fields_expected_by_web_ui() {
        let mut snapshot = ResolverSnapshot::default();
        snapshot.upstream_health.insert(
            "provider-a".into(),
            UpstreamHealthStatus {
                state: "up".into(),
                success_streak: 3,
                failure_streak: 0,
                last_check_ms: 1_765_000_000_000,
                check_duration_ms: 125,
                last_error: String::new(),
                last_http_status: Some(204),
                checks_json: "[{\"domain\":\"google.com\",\"required\":true,\"dns_ok\":true,\"http_checked\":true,\"http_ok\":true,\"http_status\":204}]".into(),
                gemini_api_state: "ok".into(),
            },
        );
        let mut config = Config::default_config();
        config.groups[0].upstreams = vec!["provider-a".into()];
        let settings = ResolverSettings::from_config(&config);
        let groups = groups_status_json(&snapshot, &settings);
        assert!(crate::config::parse_json_value(&groups).is_ok());
        assert!(groups.contains("\"google\""));
        assert!(groups.contains("\"provider-a\""));
        assert!(groups.contains("\"state\":\"up\""));
        assert!(groups.contains("\"success_streak\":3"));
        assert!(groups.contains("\"gemini_api_state\":\"ok\""));
        assert!(groups.contains("\"last_http_status\":204"));
        assert!(groups.contains("\"domain\":\"google.com\""));
        assert!(groups.contains("\"http_status\":204"));
    }

    #[test]
    fn status_handler_omits_active_endpoint_until_selection_and_never_exposes_url() {
        let config = Config::default_config();
        let urls = config
            .upstreams
            .iter()
            .map(|upstream| {
                (
                    upstream.id.clone(),
                    format!("https://{}.example/private/dns-query?secret=x", upstream.id),
                )
            })
            .collect();
        let service = ActiveDohService::from_snapshot(config, urls).unwrap();
        let status = (service.status_handler())();
        assert!(!status.contains("\"dns_mode\""));
        assert!(status.contains("\"last_check\":null") || status.contains("\"last_check\":\""));
        assert!(status.contains("\"groups\":{\"google\":"));
        assert!(status.contains("\"upstreams\""));
        assert!(status.contains("\"src_updater\":{\"state\":\"pending\""));
        assert!(status.contains("\"smartdns_prewarmer\":{\"state\":\"disabled\""));
        assert!(status.contains("\"endpoint_health\":\"unavailable\""));
        assert!(crate::config::parse_json_value(&status).is_ok());
        assert!(!status.contains("\"active_doh\""));
        assert!(!status.contains("private"));
        assert!(!status.contains("secret"));
    }

    #[test]
    fn rejects_a_snapshot_without_any_provider_endpoint() {
        let config = Config::default_config();
        assert!(ActiveDohService::from_snapshot(config, BTreeMap::new()).is_err());
    }
    fn smartdns_candidate() -> Candidate {
        Candidate {
            server_id: "resolver".into(),
            url: "https://resolver.example/dns-query".into(),
            hostname: "resolver.example".into(),
            ipv4: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            ipv6: vec!["2606:4700:4700::1111".into()],
            endpoint_probes: vec![
                crate::active_doh_selector::EndpointProbe {
                    ip: "1.1.1.1".into(),
                    success: true,
                    duration: Duration::from_millis(20),
                    source: "dns".into(),
                    error: None,
                },
                crate::active_doh_selector::EndpointProbe {
                    ip: "8.8.8.8".into(),
                    success: true,
                    duration: Duration::from_millis(5),
                    source: "dns".into(),
                    error: None,
                },
                crate::active_doh_selector::EndpointProbe {
                    ip: "2606:4700:4700::1111".into(),
                    success: true,
                    duration: Duration::from_millis(10),
                    source: "dns".into(),
                    error: None,
                },
            ],
            selected_endpoint_ip: Some("1.1.1.1".into()),
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: Some(SystemTime::now()),
            resolution_error: None,
            resolved_at: SystemTime::now(),
            config_generation: 1,
        }
    }

    fn smartdns_query(name: &str, qtype: u16, with_opt: bool) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
        if with_opt {
            packet[10..12].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        }
        packet
    }

    #[test]
    fn smartdns_only_uses_successfully_probed_endpoint_addresses() {
        let candidate = smartdns_candidate();
        assert_eq!(
            verified_endpoint_ip(&candidate, false).as_deref(),
            Some("1.1.1.1")
        );
        assert_eq!(
            verified_endpoint_ip(&candidate, true).as_deref(),
            Some("2606:4700:4700::1111")
        );
        let mut failed = candidate;
        for probe in &mut failed.endpoint_probes {
            probe.success = false;
        }
        assert_eq!(verified_endpoint_ip(&failed, false), None);
        assert_eq!(verified_endpoint_ip(&failed, true), None);
    }

    #[test]
    fn smartdns_last_known_good_is_limited_to_same_generation_and_thirty_minutes() {
        let now = SystemTime::now();
        let previous = SmartDnsAddress {
            ipv4: Some("1.1.1.1".into()),
            ipv6: None,
            generation: 7,
            since: now - Duration::from_secs(900),
            updated_at: now - Duration::from_secs(900),
            last_known_good: false,
        };
        let mut candidate = smartdns_candidate();
        for probe in &mut candidate.endpoint_probes {
            probe.success = false;
        }
        assert!(
            build_smartdns_address(&candidate, 7, false, Some(&previous), now).is_some_and(
                |active| active.last_known_good && active.ipv4.as_deref() == Some("1.1.1.1")
            )
        );
        assert!(build_smartdns_address(&candidate, 8, false, Some(&previous), now).is_none());
        let expired = SmartDnsAddress {
            updated_at: now - SMARTDNS_LAST_KNOWN_GOOD_MAX_AGE - Duration::from_secs(1),
            ..previous
        };
        assert!(build_smartdns_address(&candidate, 7, false, Some(&expired), now).is_none());
    }

    #[test]
    fn smartdns_returns_same_global_a_for_different_qnames_and_nodata_for_missing_family() {
        let now = SystemTime::now();
        let active = SmartDnsAddress {
            ipv4: Some("1.1.1.1".into()),
            ipv6: None,
            generation: 3,
            since: now,
            updated_at: now,
            last_known_good: false,
        };
        let mut cd_query = smartdns_query("alpha.example", 1, false);
        cd_query[3] |= 0x10; // DNSSEC Checking Disabled.
        let first = smart_dns_response(&cd_query, Some(&active), true);
        assert_ne!(u16::from_be_bytes([first[2], first[3]]) & 0x0010, 0);
        let second = smart_dns_response(
            &smartdns_query("beta.example", 1, false),
            Some(&active),
            true,
        );
        assert_eq!(u16::from_be_bytes(first[6..8].try_into().unwrap()), 1);
        assert_eq!(&first[first.len() - 4..], &[1, 1, 1, 1]);
        assert_eq!(&second[second.len() - 4..], &[1, 1, 1, 1]);
        let ttl_offset = first.len() - 10;
        assert_eq!(
            u32::from_be_bytes(first[ttl_offset..ttl_offset + 4].try_into().unwrap()),
            60
        );
        let aaaa = smart_dns_response(
            &smartdns_query("alpha.example", 28, false),
            Some(&active),
            true,
        );
        assert_eq!(u16::from_be_bytes(aaaa[6..8].try_into().unwrap()), 0);
        assert_eq!(u16::from_be_bytes([aaaa[2], aaaa[3]]) & 0x000f, 0);

        let active_with_ipv6 = SmartDnsAddress {
            ipv6: Some("2606:4700:4700::1111".into()),
            ..active.clone()
        };
        let aaaa = smart_dns_response(
            &smartdns_query("alpha.example", 28, false),
            Some(&active_with_ipv6),
            true,
        );
        assert_eq!(u16::from_be_bytes(aaaa[6..8].try_into().unwrap()), 1);
        assert_eq!(
            &aaaa[aaaa.len() - 16..],
            &"2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        let unsupported =
            smart_dns_response(&smartdns_query("alpha.example", 16, false), None, true);
        assert_eq!(u16::from_be_bytes(unsupported[6..8].try_into().unwrap()), 0);
        assert_eq!(
            u16::from_be_bytes([unsupported[2], unsupported[3]]) & 0x000f,
            0
        );
    }

    #[test]
    fn smart_dns_error_reply_includes_minimal_opt_and_preserves_cd() {
        let mut query = smartdns_query("alpha.example", 16, true);
        query[3] |= 0x10; // DNSSEC Checking Disabled.
        let response = dns_error_response(&query, 1);
        let opt = extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 1);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0010, 0);
        assert_eq!(
            u16::from_be_bytes([opt[3], opt[4]]),
            crate::dns_server::SERVER_UDP_PAYLOAD_SIZE
        );
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn every_non_a_in_type_produces_nodata() {
        for qtype in [2, 5, 15, 16, 28, 33, 64, 65, 255, u16::MAX] {
            let query = smartdns_query("alpha.example", qtype, false);
            let response = dns_nodata_response(&query);
            assert_eq!(
                u16::from_be_bytes([response[2], response[3]]) & 0x000f,
                0,
                "qtype {qtype}"
            );
            assert_eq!(
                u16::from_be_bytes([response[6], response[7]]),
                0,
                "qtype {qtype} must not disclose answer records"
            );
            assert_eq!(
                u16::from_be_bytes([response[4], response[5]]),
                1,
                "qtype {qtype} must preserve the question"
            );
            assert!(crate::dns_cache::validate_dns_sections(&response));
        }
    }

    #[test]
    fn non_a_nodata_preserves_do_and_sanitizes_edns_flags() {
        let mut query = smartdns_query("alpha.example", 16, true);
        query[3] |= 0x10; // DNSSEC Checking Disabled.
        let opt_offset = query.len() - 11;
        query[opt_offset + 8] = 0xff; // Reserved flags must not be echoed.
        let response = dns_nodata_response(&query);
        let opt = extract_edns_opt(&response).unwrap();
        assert_eq!(opt[5], 0);
        assert_eq!(opt[6], 0);
        assert_eq!(opt[7], 0x80);
        assert_eq!(opt[8], 0);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0010, 0);
        assert!(crate::dns_cache::validate_dns_sections(&response));

        query[opt_offset + 6] = 1;
        let badvers = dns_nodata_response(&query);
        let opt = extract_edns_opt(&badvers).unwrap();
        assert_eq!(u16::from_be_bytes([badvers[2], badvers[3]]) & 0x000f, 0);
        assert_eq!(u16::from_be_bytes([badvers[6], badvers[7]]), 0);
        assert_eq!(opt[5], 1);
        assert_eq!(opt[6], 0);
        assert_eq!(opt[7], 0x80);
        assert_eq!(opt[8], 0);
        assert!(crate::dns_cache::validate_dns_sections(&badvers));
    }

    #[test]
    fn dns_error_response_clears_reserved_query_header_bit() {
        let mut query = smartdns_query("alpha.example", 1, false);
        query[3] |= 0x40;
        let response = dns_error_response(&query, 1);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 1);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x0040, 0);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn smartdns_returns_badvers_for_unsupported_edns_version() {
        let mut query = smartdns_query("alpha.example", 1, true);
        let opt_offset = query.len() - 11;
        query[opt_offset + 6] = 1;
        let response = smart_dns_response(&query, None, true);
        let opt = extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
        assert_eq!(opt[5], 1);
        assert_eq!(opt[6], 0);
        assert_eq!(opt[7], 0x80);
        assert_eq!(opt[8], 0);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn smartdns_servfails_without_verified_address_and_nodatas_when_ipv6_is_disabled() {
        let a = smart_dns_response(&smartdns_query("alpha.example", 1, false), None, true);
        assert_eq!(u16::from_be_bytes([a[2], a[3]]) & 0x000f, 2);
        let aaaa_without_endpoint =
            smart_dns_response(&smartdns_query("alpha.example", 28, false), None, true);
        assert_eq!(
            u16::from_be_bytes([aaaa_without_endpoint[2], aaaa_without_endpoint[3]]) & 0x000f,
            2
        );
        let aaaa = smart_dns_response(&smartdns_query("alpha.example", 28, false), None, false);
        assert_eq!(u16::from_be_bytes([aaaa[2], aaaa[3]]) & 0x000f, 0);
        assert_eq!(u16::from_be_bytes(aaaa[6..8].try_into().unwrap()), 0);
    }

    #[test]
    fn smartdns_status_and_minimized_edns_reflect_active_state() {
        let now = SystemTime::now();
        let active = SmartDnsAddress {
            ipv4: Some("8.8.8.8".into()),
            ipv6: Some("2606:4700:4700::1111".into()),
            generation: 9,
            since: now,
            updated_at: now,
            last_known_good: true,
        };
        let mut settings = ResolverSettings::from_config(&Config::default_config());
        settings.ipv6_enabled = true;
        let status = smartdns_status_json(&settings, Some(&active), now);
        assert!(status.contains("\"active\":true"));
        assert!(status.contains("\"endpoint_health\":\"degraded\""));
        assert!(status.contains("\"generation\":9"));
        assert!(status.contains("\"last_known_good\":true"));
        assert!(status.contains("\"ipv4\":\"8.8.8.8\""));
        let response = smart_dns_response(
            &smartdns_query("alpha.example", 1, true),
            Some(&active),
            true,
        );
        assert_eq!(u16::from_be_bytes([response[10], response[11]]), 1);
        assert_eq!(
            &response[response.len() - 11..],
            &[
                0,
                0,
                41,
                (crate::dns_server::SERVER_UDP_PAYLOAD_SIZE >> 8) as u8,
                crate::dns_server::SERVER_UDP_PAYLOAD_SIZE as u8,
                0,
                0,
                0x80,
                0,
                0,
                0
            ]
        );
    }

    #[test]
    fn auto_cache_pins_https_to_source_candidate_not_website_a_record() {
        let candidate: IpAddr = "8.8.8.8".parse().unwrap();
        let website_a: IpAddr = "93.184.216.34".parse().unwrap();
        let answers = vec![website_a];

        let pinned = smart_hosts_candidate_https_ip(candidate, &answers);
        assert_eq!(pinned, Some(candidate));
        assert_ne!(pinned, Some(website_a));

        assert_eq!(
            smart_hosts_candidate_https_ip("192.168.1.10".parse().unwrap(), &answers),
            None,
            "non-public Source candidates must not become verified",
        );
        assert_eq!(
            smart_hosts_candidate_https_ip(candidate, &[]),
            None,
            "a candidate without a valid public website A answer must not be verified",
        );
    }

    #[test]
    fn smartdns_status_timestamp_is_rfc3339_utc() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }
}
