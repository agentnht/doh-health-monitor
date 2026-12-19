//! SRC membership and Smart Hosts Runtime/AUTO-CACHE state.
//!
//! SRC membership is retained independently of the Smart Hosts enable switch.
//! Smart Hosts owns only derived SmartDNS candidate validation, generation
//! leases, and its runtime cache; SRC generations are published independently.

use crate::config::{self, Json};
use crate::dns_cache::{extract_edns_opt, question_info};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SOURCE_FILE: &str = "smart-hosts-source.txt"; // legacy combined format
const SRC_FILE: &str = "smart-hosts-src.txt"; // compatibility input
const SMARTDNS_LIST_FILE: &str = "smartdns-list.txt"; // compatibility input
const SRC_GENERATIONS_DIR: &str = "smart-hosts-src-generations";
const SRC_CURRENT_FILE: &str = "smart-hosts-src-current";
const SMARTDNS_LIST_GENERATIONS_DIR: &str = "smartdns-list-generations";
const SMARTDNS_LIST_CURRENT_FILE: &str = "smartdns-list-current";
const LEGACY_CACHE_FILE: &str = "smart-hosts-cache.txt";
const RUNTIME_CACHE_FILE: &str = "smart-hosts-runtime-cache.json";
const RUNTIME_CACHE_VERSION: i64 = 2;
const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;
const MAX_DOMAINS: usize = 100_000;
const MAX_IPS_PER_DOMAIN: usize = 16;
const MAX_CACHE_DOMAINS: usize = 20_000;
const MAX_IN_FLIGHT: usize = 64;
const MAX_PROBE_WORKERS: usize = 32;
const MAX_NEGATIVE_ENTRIES: usize = 16_384;
const NEGATIVE_TTL: Duration = Duration::from_secs(60);
const WAIT_BUDGET: Duration = Duration::from_millis(750);
const PROBE_TIMEOUT: Duration = Duration::from_secs(9);
const SUCCESS_RECHECK: Duration = Duration::from_secs(10 * 60);
const ANSWER_TTL: u32 = 60;
const PERSIST_DEBOUNCE: Duration = Duration::from_secs(1);
const CACHE_REFRESH_INTERVAL: Duration = Duration::from_secs(3 * 60 * 60);
const CACHE_REFRESH_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_CONSECUTIVE_FAILURES: u32 = 3;
const BACKGROUND_POLL_INTERVAL: Duration = Duration::from_secs(30);
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub type PairProbe = dyn Fn(&str, &str, Duration) -> bool + Send + Sync + 'static;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmartHostsSource {
    pub domains: BTreeSet<String>,
    pub suffixes: BTreeSet<String>,
    pub hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmartDnsList {
    pub domains: BTreeMap<String, Vec<String>>,
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PairKey {
    host: String,
    ip: String,
}

#[derive(Clone, Debug, Default)]
struct PairState {
    last_checked: Option<SystemTime>,
    next_probe_at: Option<SystemTime>,
    consecutive_failures: u32,
    verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartDnsFallbackIdentity {
    pub server_id: String,
    pub active_doh_generation: u64,
    pub selection_generation: u64,
    pub ipv4: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SmartDnsFallbackEntry {
    host: String,
    ipv4: String,
    server_id: String,
    active_doh_generation: u64,
    selection_generation: u64,
    created_at: String,
}

impl SmartDnsFallbackEntry {
    fn matches(&self, identity: &SmartDnsFallbackIdentity) -> bool {
        self.server_id == identity.server_id
            && self.active_doh_generation == identity.active_doh_generation
            && self.selection_generation == identity.selection_generation
            && self.ipv4 == identity.ipv4
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmartHostsLease {
    generation: u64,
    source_generation: u64,
    active_doh_generation: u64,
    selection_generation: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SmartHostsStatus {
    pub enabled: bool,
    pub source_sha256: String,
    pub source_domains: usize,
    pub smartdns_list_sha256: String,
    pub smartdns_list_generation: String,
    pub smartdns_list_domains: usize,
    pub smartdns_candidate_domains: usize,
    pub smartdns_sentinel_domains: usize,
    pub source_ipv4_candidates: usize,
    pub cache_domains: usize,
    pub cache_ipv4: usize,
    pub probe_successes: u64,
    pub probe_failures: u64,
    pub active_operations: usize,
    pub active_probes: usize,
    pub last_error: String,
}

#[derive(Default)]
struct OperationResult {
    successes: Vec<String>,
    finished: bool,
}

struct DomainOperation {
    result: Mutex<OperationResult>,
    changed: Condvar,
}

impl DomainOperation {
    fn new() -> Self {
        Self {
            result: Mutex::new(OperationResult::default()),
            changed: Condvar::new(),
        }
    }

    fn publish_success(&self, ip: &str) {
        let mut result = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if !result.successes.iter().any(|value| value == ip) {
            result.successes.push(ip.to_owned());
            result.successes.sort();
        }
        self.changed.notify_all();
    }

    fn finish(&self) {
        let mut result = self.result.lock().unwrap_or_else(|p| p.into_inner());
        result.finished = true;
        self.changed.notify_all();
    }
}

#[derive(Default)]
struct RuntimeState {
    enabled: bool,
    generation: u64,
    source_generation: u64,
    active_doh_generation: u64,
    selection_generation: u64,
    source: SmartHostsSource,
    smartdns_list: SmartDnsList,
    cache: BTreeMap<String, Vec<String>>,
    fallbacks: BTreeMap<String, SmartDnsFallbackEntry>,
    probe_states: BTreeMap<PairKey, PairState>,
    operations: BTreeMap<String, Arc<DomainOperation>>,
    negative: BTreeMap<String, SystemTime>,
    probe_successes: u64,
    probe_failures: u64,
    last_error: String,
}

/// SRC lookup result keeps an unavailable catalog distinct from a name that
/// cannot be represented by the SRC hostname matcher.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SrcMembershipState {
    Member { generation: String },
    NonMember { generation: String },
    SrcUnavailable,
}

pub struct SmartHostsRuntime {
    data_dir: Mutex<Option<PathBuf>>,
    catalog_lock: Mutex<()>,
    src_snapshot: RwLock<Arc<SmartHostsSource>>,
    state: Mutex<RuntimeState>,
    probe: Arc<PairProbe>,
    active_probes: AtomicUsize,
    persist_pending: AtomicBool,
    persist_revision: AtomicU64,
    cache_refresh_started_generation: AtomicU64,
    legacy_migration_pending: AtomicBool,
}

impl SmartHostsRuntime {
    pub fn new(probe: Arc<PairProbe>) -> Arc<Self> {
        Arc::new(Self {
            data_dir: Mutex::new(None),
            catalog_lock: Mutex::new(()),
            src_snapshot: RwLock::new(Arc::new(SmartHostsSource::default())),
            state: Mutex::new(RuntimeState::default()),
            probe,
            active_probes: AtomicUsize::new(0),
            persist_pending: AtomicBool::new(false),
            persist_revision: AtomicU64::new(0),
            cache_refresh_started_generation: AtomicU64::new(0),
            legacy_migration_pending: AtomicBool::new(false),
        })
    }

    /// Always load SRC membership. Only the derived SmartDNS list and AUTO-CACHE
    /// are activated when Smart Hosts is enabled; persisted IPs are not live proofs.
    pub fn reload(self: &Arc<Self>, data_dir: &Path, enabled: bool) -> Result<bool, String> {
        let _catalog_guard = self
            .catalog_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reload_with_catalog_lock(data_dir, enabled)
    }

    fn reload_with_catalog_lock(
        self: &Arc<Self>,
        data_dir: &Path,
        enabled: bool,
    ) -> Result<bool, String> {
        let source = read_src_snapshot(data_dir)?;
        if !enabled {
            self.legacy_migration_pending
                .store(false, Ordering::Release);
            let mut dir = self.data_dir.lock().unwrap_or_else(|p| p.into_inner());
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let same_dir = dir.as_deref() == Some(data_dir);
            let changed = !same_dir || state.enabled || state.source.hash != source.hash;
            let previous_domains = state.source.domains.len();
            let previous_cache = state.cache.values().map(Vec::len).sum::<usize>();
            if changed {
                state.enabled = false;
                state.generation = state.generation.saturating_add(1);
                if state.source.hash != source.hash {
                    state.source_generation = state.source_generation.saturating_add(1);
                }
                // SRC membership remains resident while Smart Hosts is disabled.
                state.source = source;
                *self.src_snapshot.write().unwrap_or_else(|p| p.into_inner()) =
                    Arc::new(state.source.clone());
                state.smartdns_list = SmartDnsList::default();
                state.cache.clear();
                state.fallbacks.clear();
                state.probe_states.clear();
                state.operations.clear();
                state.negative.clear();
                *dir = Some(data_dir.to_path_buf());
            }
            drop(state);
            drop(dir);
            if changed {
                crate::logging::emit(
                    "INFO",
                    format_args!(
                        "SMART_HOSTS disabled; SRC membership retained previous_source_domains={} current_source_domains={} previous_cache_ipv4={}",
                        previous_domains,
                        self.status().source_domains,
                        previous_cache
                    ),
                );
            }
            return Ok(changed);
        }

        let smartdns_list = read_smartdns_list_snapshot(data_dir, &source)?;

        let typed_path = data_dir.join(RUNTIME_CACHE_FILE);
        let mut cache = BTreeMap::new();
        let mut fallbacks = BTreeMap::new();
        let mut typed_present = false;
        let mut cache_load_outcome = "empty";
        match read_regular_file(&typed_path, MAX_CACHE_BYTES) {
            Ok(bytes) => {
                typed_present = true;
                match parse_typed_cache(&bytes, &source, &smartdns_list) {
                    Ok((base, fallback)) => {
                        cache = base;
                        fallbacks = fallback;
                        cache_load_outcome = "typed_loaded";
                    }
                    Err(_) => {
                        // Invalid cache is disposable; Source remains authoritative.
                        fallbacks.clear();
                        cache.clear();
                        cache_load_outcome = "typed_rejected";
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let legacy = data_dir.join(LEGACY_CACHE_FILE);
                if let Ok(bytes) = read_regular_file(&legacy, MAX_CACHE_BYTES) {
                    cache = parse_legacy_cache(&bytes, &source, &smartdns_list);
                    cache_load_outcome = "legacy_loaded";
                }
            }
            Err(_) => {
                // A symlink, oversized or unreadable typed cache must not be trusted.
                cache.clear();
                fallbacks.clear();
                typed_present = true;
                cache_load_outcome = "typed_unreadable";
            }
        }

        let mut dir = self.data_dir.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let same_dir = dir.as_deref() == Some(data_dir);
        if !same_dir {
            self.legacy_migration_pending
                .store(false, Ordering::Release);
        }
        if same_dir
            && state.enabled
            && state.source.hash == source.hash
            && state.smartdns_list.hash == smartdns_list.hash
        {
            return Ok(false);
        }
        let source_changed = same_dir
            && (state.source.hash != source.hash || state.smartdns_list.hash != smartdns_list.hash);
        let source_domains = source.domains.len();
        let source_candidates = smartdns_list.domains.values().map(Vec::len).sum::<usize>();
        let source_fingerprint = source.hash.chars().take(12).collect::<String>();
        let cache_domains = cache.values().filter(|ips| !ips.is_empty()).count();
        let cache_ipv4 = cache.values().map(Vec::len).sum::<usize>();
        *dir = Some(data_dir.to_path_buf());
        state.enabled = true;
        state.generation = state.generation.saturating_add(1);
        state.source_generation = state.source_generation.saturating_add(1);
        state.source = source;
        *self.src_snapshot.write().unwrap_or_else(|p| p.into_inner()) =
            Arc::new(state.source.clone());
        state.smartdns_list = smartdns_list;
        state.cache = cache;
        state.fallbacks = fallbacks;
        // A persisted IP is only a candidate, not a live verification proof.
        state.probe_states.clear();
        state.operations.clear();
        state.negative.clear();
        state.last_error.clear();
        drop(state);
        drop(dir);
        if cache_load_outcome == "legacy_loaded" {
            self.legacy_migration_pending.store(true, Ordering::Release);
            crate::logging::emit(
                "INFO",
                format_args!(
                    "SMART_HOSTS cache migration started from=legacy_text to=runtime_json version={} domains={} ipv4={} persistence=deferred_until_live_verification",
                    RUNTIME_CACHE_VERSION, cache_domains, cache_ipv4
                ),
            );
        }
        if cache_load_outcome != "legacy_loaded" && (!typed_present || source_changed) {
            self.schedule_persist();
        }
        crate::logging::emit(
            if source_changed {
                "INFO"
            } else if cache_load_outcome.contains("reject")
                || cache_load_outcome.contains("unreadable")
            {
                "WARN"
            } else {
                "INFO"
            },
            format_args!(
                "SMART_HOSTS runtime loaded source_changed={} source_sha256={} source_domains={} source_ipv4_candidates={} cache_load={} cache_domains={} cache_ipv4={}",
                source_changed,
                source_fingerprint,
                source_domains,
                source_candidates,
                cache_load_outcome,
                cache_domains,
                cache_ipv4
            ),
        );
        Ok(true)
    }

    /// Start the independent cache-only AUTO-CACHE loop for the current
    /// Runtime generation. It never scans Source and never downloads Builder data.
    pub fn start_background(self: &Arc<Self>) {
        let generation = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if !state.enabled {
                return;
            }
            state.generation
        };
        if self
            .cache_refresh_started_generation
            .swap(generation, Ordering::AcqRel)
            == generation
        {
            return;
        }
        let manager = Arc::clone(self);
        thread::spawn(move || manager.cache_refresh_loop(generation));
    }

    fn cache_refresh_loop(self: Arc<Self>, generation: u64) {
        loop {
            let mut remaining = CACHE_REFRESH_INTERVAL;
            while !remaining.is_zero() {
                if !self.generation_enabled(generation) {
                    return;
                }
                let slice = remaining.min(BACKGROUND_POLL_INTERVAL);
                thread::sleep(slice);
                remaining = remaining.saturating_sub(slice);
            }
            let started = std::time::Instant::now();
            self.refresh_verified_cache(generation, started);
            if !self.generation_enabled(generation) {
                return;
            }
            // The next three-hour interval starts only after this refresh ends.
        }
    }

    fn generation_enabled(&self, generation: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.enabled && state.generation == generation
    }

    fn refresh_verified_cache(&self, generation: u64, started: std::time::Instant) {
        let cycle_started_at = SystemTime::now();
        let (lease, pairs) = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if !state.enabled || state.generation != generation {
                return;
            }
            let mut pairs = Vec::new();
            for (host, addresses) in &state.cache {
                for ip in addresses {
                    if state
                        .smartdns_list
                        .domains
                        .get(host)
                        .is_some_and(|source| source.iter().any(|value| value == ip))
                    {
                        pairs.push(PairKey {
                            host: host.clone(),
                            ip: ip.clone(),
                        });
                    }
                }
            }
            (
                SmartHostsLease {
                    generation: state.generation,
                    source_generation: state.source_generation,
                    active_doh_generation: state.active_doh_generation,
                    selection_generation: state.selection_generation,
                },
                pairs,
            )
        };
        if pairs.is_empty() {
            crate::logging::emit(
                "INFO",
                format_args!("SMART_HOSTS cache refresh skipped reason=no_verified_source_pairs"),
            );
            return;
        }
        let mut pairs = pairs;
        pairs.sort();
        let next = AtomicUsize::new(0);
        let results = Mutex::new(BTreeMap::<PairKey, bool>::new());
        let workers = MAX_PROBE_WORKERS.min(pairs.len());
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if started.elapsed() >= CACHE_REFRESH_TIMEOUT || !self.lease_current(lease)
                        {
                            break;
                        }
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(pair) = pairs.get(index).cloned() else {
                            break;
                        };
                        if !self.acquire_probe_slot(lease) {
                            break;
                        }
                        let remaining = CACHE_REFRESH_TIMEOUT.saturating_sub(started.elapsed());
                        if remaining.is_zero() {
                            self.active_probes.fetch_sub(1, Ordering::Relaxed);
                            break;
                        }
                        let timeout = PROBE_TIMEOUT.min(remaining);
                        let verified =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                (self.probe)(&pair.ip, &pair.host, timeout)
                            }))
                            .unwrap_or(false);
                        self.active_probes.fetch_sub(1, Ordering::Relaxed);
                        if !self.lease_current(lease) {
                            break;
                        }
                        results
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .insert(pair, verified);
                    }
                });
            }
        });
        if started.elapsed() >= CACHE_REFRESH_TIMEOUT || !self.lease_current(lease) {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SMART_HOSTS cache refresh incomplete reason=timeout_or_generation_changed checked={} total={}",
                    results.lock().unwrap_or_else(|p| p.into_inner()).len(),
                    pairs.len()
                ),
            );
            return;
        }
        let results = results.into_inner().unwrap_or_else(|p| p.into_inner());
        if results.len() != pairs.len() {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SMART_HOSTS cache refresh incomplete checked={} total={} reason=probe_results_missing; last_known_good_retained=true",
                    results.len(),
                    pairs.len()
                ),
            );
            return;
        }

        let directory_guard = self.data_dir.lock().unwrap_or_else(|p| p.into_inner());
        let Some(directory) = directory_guard.as_deref() else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled
            || state.generation != lease.generation
            || state.source_generation != lease.source_generation
        {
            return;
        }
        let now = SystemTime::now();
        let mut next_states = state.probe_states.clone();
        let mut next_cache = BTreeMap::<String, Vec<String>>::new();
        let mut successes = 0u64;
        let mut failures = 0u64;
        let mut checked = BTreeSet::new();
        let all_probes_failed = results.values().all(|verified| !*verified);
        for pair in &pairs {
            checked.insert(pair.clone());
            let verified_now = results.get(pair).copied().unwrap_or(false);
            let current = next_states.get(pair).cloned().unwrap_or_default();
            let verified = if current
                .last_checked
                .is_some_and(|checked_at| checked_at > cycle_started_at)
            {
                current.verified
            } else {
                let mut next = current;
                next.last_checked = Some(now);
                if verified_now {
                    next.consecutive_failures = 0;
                    next.verified = true;
                    next.next_probe_at = now.checked_add(SUCCESS_RECHECK);
                    successes = successes.saturating_add(1);
                } else {
                    next.consecutive_failures = next.consecutive_failures.saturating_add(1);
                    // A periodic sweep with zero successes is treated as a possible
                    // resolver/network outage: retain the complete last-known-good
                    // snapshot. In a mixed-result sweep, retire only this pair after
                    // the configured consecutive-failure threshold.
                    let was_verified = next.verified;
                    next.verified = was_verified
                        && (all_probes_failed
                            || next.consecutive_failures < MAX_CONSECUTIVE_FAILURES);
                    next.next_probe_at = now.checked_add(retry_delay(next.consecutive_failures));
                    failures = failures.saturating_add(1);
                }
                let is_verified = next.verified;
                next_states.insert(pair.clone(), next);
                is_verified
            };
            if verified {
                next_cache
                    .entry(pair.host.clone())
                    .or_default()
                    .push(pair.ip.clone());
            }
        }
        if all_probes_failed {
            // Do not publish a reduced cache during a total refresh failure. Persist
            // the failure counters, but keep the last-known-good addresses available.
            if write_runtime_cache(
                directory,
                &state.source,
                &state.smartdns_list,
                &state.cache,
                &next_states,
                &state.fallbacks,
            )
            .is_err()
            {
                state.last_error = "could not persist AUTO-CACHE outage failure counters".into();
                crate::logging::emit(
                    "ERROR",
                    format_args!(
                        "SMART_HOSTS cache refresh persist_failed reason=all_probes_failed checked={} failures={} last_known_good_retained=true",
                        pairs.len(),
                        failures
                    ),
                );
                return;
            }
            state.probe_states = next_states;
            state.probe_successes = state.probe_successes.saturating_add(successes);
            state.probe_failures = state.probe_failures.saturating_add(failures);
            state.last_error.clear();
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SMART_HOSTS cache refresh rejected reason=all_probes_failed checked={} failures={} last_known_good_retained=true",
                    pairs.len(),
                    failures
                ),
            );
            return;
        }

        // Preserve client pairs added or revalidated after this sweep snapshot.
        for (host, addresses) in &state.cache {
            for ip in addresses {
                let pair = PairKey {
                    host: host.clone(),
                    ip: ip.clone(),
                };
                if checked.contains(&pair) {
                    continue;
                }
                if next_states.get(&pair).is_some_and(|item| item.verified)
                    && state
                        .smartdns_list
                        .domains
                        .get(host)
                        .is_some_and(|source| source.iter().any(|value| value == ip))
                {
                    next_cache.entry(host.clone()).or_default().push(ip.clone());
                }
            }
        }
        if next_cache.is_empty() {
            // A full outage must not erase the only last-known cache snapshot.
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SMART_HOSTS cache refresh rejected reason=no_verified_addresses checked={} successes={} failures={} last_known_good_retained=true",
                    pairs.len(),
                    successes,
                    failures
                ),
            );
            return;
        }
        for addresses in next_cache.values_mut() {
            addresses.sort();
            addresses.dedup();
        }
        let next_fallbacks = state
            .fallbacks
            .iter()
            .filter(|(host, _)| {
                state.source.domains.contains(*host) && !next_cache.contains_key(*host)
            })
            .map(|(host, entry)| (host.clone(), entry.clone()))
            .collect::<BTreeMap<_, _>>();
        if write_runtime_cache(
            directory,
            &state.source,
            &state.smartdns_list,
            &next_cache,
            &next_states,
            &next_fallbacks,
        )
        .is_err()
        {
            state.last_error = "could not persist periodically verified Smart Hosts cache".into();
            crate::logging::emit(
                "ERROR",
                format_args!(
                    "SMART_HOSTS cache refresh persist_failed checked={} successes={} failures={} last_known_good_retained=true",
                    pairs.len(),
                    successes,
                    failures
                ),
            );
            return;
        }
        let published_domains = next_cache.values().filter(|ips| !ips.is_empty()).count();
        let published_ipv4 = next_cache.values().map(Vec::len).sum::<usize>();
        state.cache = next_cache;
        state.probe_states = next_states;
        state.fallbacks = next_fallbacks;
        state.probe_successes = state.probe_successes.saturating_add(successes);
        state.probe_failures = state.probe_failures.saturating_add(failures);
        state.last_error.clear();
        drop(state);
        crate::logging::emit(
            "INFO",
            format_args!(
                "SMART_HOSTS cache refresh published checked={} successes={} failures={} cache_domains={} cache_ipv4={}",
                pairs.len(),
                successes,
                failures,
                published_domains,
                published_ipv4
            ),
        );
    }

    /// Return SRC membership independently of the optional Smart Hosts
    /// candidate feature. None means no valid SRC snapshot is loaded yet.
    pub fn src_membership(&self, raw_host: &str) -> Option<bool> {
        self.src_membership_with_generation(raw_host)
            .map(|(member, _generation)| member)
    }

    /// Read membership and its immutable SRC identity under the same lock.
    /// A DNS-valid name outside the SRC matcher's hostname syntax is a
    /// non-member, not evidence that the SRC snapshot is unavailable.
    pub fn src_membership_state_with_generation(&self, raw_host: &str) -> SrcMembershipState {
        let host = normalize_host(raw_host);
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.source.hash.is_empty() {
            return SrcMembershipState::SrcUnavailable;
        }
        let generation = state.source.hash.clone();
        if !valid_host(&host) {
            return SrcMembershipState::NonMember { generation };
        }
        if state.source.domains.contains(&host)
            || state.source.suffixes.iter().any(|suffix| {
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
            })
        {
            SrcMembershipState::Member { generation }
        } else {
            SrcMembershipState::NonMember { generation }
        }
    }

    /// Compatibility helper for callers that only need conventional hostname
    /// membership. The DNS routing path uses the explicit three-state API.
    pub fn src_membership_with_generation(&self, raw_host: &str) -> Option<(bool, String)> {
        match self.src_membership_state_with_generation(raw_host) {
            SrcMembershipState::Member { generation } => Some((true, generation)),
            SrcMembershipState::NonMember { generation }
                if valid_host(&normalize_host(raw_host)) =>
            {
                Some((false, generation))
            }
            SrcMembershipState::NonMember { .. } | SrcMembershipState::SrcUnavailable => None,
        }
    }

    pub fn is_member(&self, raw_host: &str) -> bool {
        self.src_membership(raw_host) == Some(true)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn publish_src_snapshot(
        self: &Arc<Self>,
        data_dir: &Path,
        src: &[u8],
        provenance: &BTreeMap<String, Vec<String>>,
    ) -> Result<bool, String> {
        self.publish_src_snapshot_with_suffixes(data_dir, src, provenance, &BTreeSet::new())
    }

    pub fn publish_src_snapshot_with_suffixes(
        self: &Arc<Self>,
        data_dir: &Path,
        src: &[u8],
        provenance: &BTreeMap<String, Vec<String>>,
        suffixes: &BTreeSet<String>,
    ) -> Result<bool, String> {
        let mut source = parse_source(src)?;
        if suffixes
            .iter()
            .any(|suffix| !source.domains.contains(suffix))
        {
            return Err("SRC suffix rules must reference exact catalogue roots".into());
        }
        source.suffixes = suffixes.clone();
        source.hash = source_hash_with_suffixes(&source.hash, suffixes);
        if provenance.len() != source.domains.len()
            || provenance.iter().any(|(domain, source_ids)| {
                !source.domains.contains(domain)
                    || source_ids.is_empty()
                    || source_ids
                        .iter()
                        .any(|source_id| source_id.trim().is_empty())
            })
        {
            return Err("SRC provenance does not match the published membership catalog".into());
        }
        let metadata = serialize_src_provenance(provenance, suffixes);
        let _catalog_guard = self
            .catalog_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        publish_src_generation(data_dir, &source, src, &metadata)?;

        // SRC publication updates membership only. It must not parse, wait for,
        // or fail because of the optional SmartDNS list or Smart Hosts cache.
        let mut dir = self.data_dir.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let same_dir = dir.as_deref() == Some(data_dir);
        let source_changed = !same_dir || state.source.hash != source.hash;
        if source_changed {
            state.generation = state.generation.saturating_add(1);
            state.source_generation = state.source_generation.saturating_add(1);
            state.source = source;
            *self.src_snapshot.write().unwrap_or_else(|p| p.into_inner()) =
                Arc::new(state.source.clone());
            state.smartdns_list = SmartDnsList::default();
            state.cache.clear();
            state.fallbacks.clear();
            state.probe_states.clear();
            state.operations.clear();
            state.negative.clear();
            *dir = Some(data_dir.to_path_buf());
        }
        let enabled = state.enabled;
        drop(state);
        drop(dir);
        if source_changed {
            self.legacy_migration_pending
                .store(false, Ordering::Release);
            if enabled {
                self.schedule_persist();
            }
            crate::logging::emit(
                "INFO",
                format_args!(
                    "SRC generation published source_domains={} smart_hosts_enabled={enabled}",
                    self.status().source_domains
                ),
            );
        }
        Ok(source_changed)
    }

    pub fn publish_smartdns_list(
        self: &Arc<Self>,
        data_dir: &Path,
        expected_src_hash: &str,
        list: &[u8],
    ) -> Result<bool, String> {
        if list.len() > MAX_SOURCE_BYTES {
            return Err("SmartDNS list is too large".into());
        }
        let _catalog_guard = self
            .catalog_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let source = read_src_snapshot(data_dir)?;
        if source.hash != expected_src_hash {
            return Err("SRC generation changed before SmartDNS list publication".into());
        }
        parse_smartdns_list(list, &source)?;
        let (generation_id, list_hash) =
            write_smartdns_list_generation(data_dir, expected_src_hash, list)?;
        if read_src_snapshot(data_dir)?.hash != expected_src_hash {
            return Err("SRC generation changed during SmartDNS list publication".into());
        }
        let pointer = format!("{generation_id}\n{expected_src_hash}\n{list_hash}\n");
        atomic_write(
            &data_dir.join(SMARTDNS_LIST_CURRENT_FILE),
            pointer.as_bytes(),
            256,
        )?;
        // Compatibility mirror is deliberately non-authoritative. The
        // immutable generation and pointer are already safely published.
        if let Err(error) = atomic_write(&data_dir.join(SMARTDNS_LIST_FILE), list, MAX_SOURCE_BYTES)
        {
            crate::logging::emit(
                "WARN",
                format_args!(
                    "SmartDNS list compatibility mirror update failed; immutable generation remains active: {error}"
                ),
            );
        }
        let enabled = self.status().enabled;
        self.reload_with_catalog_lock(data_dir, enabled)
    }

    pub fn src_snapshot(&self) -> Arc<SmartHostsSource> {
        let snapshot = self.src_snapshot.read().unwrap_or_else(|p| p.into_inner());
        Arc::clone(&*snapshot)
    }

    pub fn source_domains_snapshot(&self) -> Vec<String> {
        self.src_snapshot().domains.iter().cloned().collect()
    }

    pub fn source_hash(&self) -> String {
        self.src_snapshot().hash.clone()
    }

    pub fn domains_without_candidates(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled {
            return 0;
        }
        state
            .source
            .domains
            .iter()
            .filter(|host| {
                state
                    .smartdns_list
                    .domains
                    .get(*host)
                    .is_none_or(Vec::is_empty)
                    || state.cache.get(*host).is_none_or(Vec::is_empty)
            })
            .count()
    }

    pub fn status(&self) -> SmartHostsStatus {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let smartdns_candidate_domains = state
            .smartdns_list
            .domains
            .values()
            .filter(|ips| !ips.is_empty())
            .count();
        let smartdns_sentinel_domains = state
            .smartdns_list
            .domains
            .values()
            .filter(|ips| ips.is_empty())
            .count();
        let smartdns_list_generation = if state.source.hash.is_empty()
            || state.smartdns_list.hash.is_empty()
        {
            String::new()
        } else {
            sha256_hex(format!("{}\n{}", state.source.hash, state.smartdns_list.hash).as_bytes())
        };
        SmartHostsStatus {
            enabled: state.enabled,
            source_sha256: state.source.hash.clone(),
            source_domains: state.source.domains.len(),
            smartdns_list_sha256: state.smartdns_list.hash.clone(),
            smartdns_list_generation,
            smartdns_list_domains: state.smartdns_list.domains.len(),
            smartdns_candidate_domains,
            smartdns_sentinel_domains,
            source_ipv4_candidates: state.smartdns_list.domains.values().map(Vec::len).sum(),
            cache_domains: state.cache.values().filter(|ips| !ips.is_empty()).count(),
            cache_ipv4: state.cache.values().map(Vec::len).sum(),
            probe_successes: state.probe_successes,
            probe_failures: state.probe_failures,
            active_operations: state.operations.len(),
            active_probes: self.active_probes.load(Ordering::Relaxed),
            last_error: state.last_error.clone(),
        }
    }

    /// Start due per-IP checks, return currently verified addresses immediately,
    /// or wait up to 750 ms for the first successful result.
    pub fn resolve_a(
        self: &Arc<Self>,
        raw_host: &str,
        wait_for_base: bool,
    ) -> (Vec<String>, SmartHostsLease, bool) {
        let host = normalize_host(raw_host);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let lease = SmartHostsLease {
            generation: state.generation,
            source_generation: state.source_generation,
            active_doh_generation: state.active_doh_generation,
            selection_generation: state.selection_generation,
        };
        if !state.enabled || !valid_host(&host) || !state.source.domains.contains(&host) {
            return (Vec::new(), lease, false);
        }
        let now = SystemTime::now();
        if state.negative.get(&host).is_some_and(|until| *until > now) {
            return (Vec::new(), lease, false);
        }
        let Some(candidates) = state.smartdns_list.domains.get(&host).cloned() else {
            remember_negative(&mut state.negative, &host, now);
            return (Vec::new(), lease, false);
        };
        if candidates.is_empty() {
            remember_negative(&mut state.negative, &host, now);
            return (Vec::new(), lease, false);
        }

        let cached = state.cache.get(&host).cloned().unwrap_or_default();
        let mut ready = Vec::new();
        let mut due = Vec::new();
        for ip in &candidates {
            let key = PairKey {
                host: host.clone(),
                ip: ip.clone(),
            };
            match state.probe_states.get(&key) {
                Some(pair) if pair.next_probe_at.is_some_and(|next| next > now) => {
                    if pair.verified && cached.iter().any(|value| value == ip) {
                        ready.push(ip.clone());
                    }
                }
                _ => due.push(ip.clone()),
            }
        }

        let mut operation = state.operations.get(&host).cloned();
        if operation.is_none() && !due.is_empty() && state.operations.len() < MAX_IN_FLIGHT {
            let created = Arc::new(DomainOperation::new());
            state.operations.insert(host.clone(), Arc::clone(&created));
            operation = Some(Arc::clone(&created));
            let manager = Arc::clone(self);
            let op_host = host.clone();
            let op_lease = lease;
            thread::spawn(move || manager.run_operation(op_host, due, op_lease, created));
        }
        ready.sort();
        ready.dedup();
        if !ready.is_empty() {
            return (ready, lease, true);
        }
        let Some(operation) = operation else {
            return (Vec::new(), lease, false);
        };
        if !wait_for_base {
            return (Vec::new(), lease, false);
        }
        drop(state);

        let deadline = std::time::Instant::now() + WAIT_BUDGET;
        let mut result = operation.result.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if !result.successes.is_empty() {
                let addresses = result.successes.clone();
                drop(result);
                if self.lease_current(lease) {
                    return (addresses, lease, true);
                }
                return (Vec::new(), lease, false);
            }
            if result.finished {
                return (Vec::new(), lease, false);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return (Vec::new(), lease, false);
            }
            let remaining = deadline.saturating_duration_since(now);
            let waited = operation
                .changed
                .wait_timeout(result, remaining)
                .unwrap_or_else(|p| p.into_inner());
            result = waited.0;
            if waited.1.timed_out() && result.successes.is_empty() {
                return (Vec::new(), lease, false);
            }
        }
    }

    /// Update the resolver identity used by Smart Hosts pair probes. A failed
    /// check against an old ActiveDoH selection must not suppress a retry after
    /// the published resolver changes. Successful verification remains reusable.
    pub fn set_probe_scope(&self, active_doh_generation: u64, selection_generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled
            || (state.active_doh_generation == active_doh_generation
                && state.selection_generation == selection_generation)
        {
            return;
        }
        let previous_failed = state
            .probe_states
            .values()
            .filter(|pair| !pair.verified || pair.consecutive_failures > 0)
            .count();
        state.active_doh_generation = active_doh_generation;
        state.selection_generation = selection_generation;
        state.probe_states.retain(|_, pair| {
            if !pair.verified {
                return false;
            }
            if pair.consecutive_failures > 0 {
                pair.consecutive_failures = 0;
                pair.next_probe_at = None;
            }
            true
        });
        state.operations.clear();
        crate::logging::emit(
            "INFO",
            format_args!(
                "SMART_HOSTS probe scope changed active_doh_generation={} selection_generation={} invalidated_failures={}",
                active_doh_generation, selection_generation, previous_failed
            ),
        );
    }

    pub fn lease_current(&self, lease: SmartHostsLease) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.enabled
            && state.generation == lease.generation
            && state.source_generation == lease.source_generation
            && state.active_doh_generation == lease.active_doh_generation
            && state.selection_generation == lease.selection_generation
    }

    /// Build an A response while holding the source-generation read lease.
    pub fn with_base_response<F>(
        &self,
        lease: SmartHostsLease,
        host: &str,
        addresses: &[String],
        build: F,
    ) -> Option<Vec<u8>>
    where
        F: FnOnce(&[String]) -> Vec<u8>,
    {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let host = normalize_host(host);
        if !state.enabled
            || state.generation != lease.generation
            || state.source_generation != lease.source_generation
            || state.active_doh_generation != lease.active_doh_generation
            || state.selection_generation != lease.selection_generation
            || !state.source.domains.contains(&host)
            || addresses.is_empty()
        {
            return None;
        }
        let source = state.smartdns_list.domains.get(&host)?;
        if addresses.iter().any(|ip| {
            !source.iter().any(|candidate| candidate == ip)
                || ip
                    .parse::<Ipv4Addr>()
                    .map_or(true, |address| !is_public_ipv4(&address))
        }) {
            return None;
        }
        Some(build(addresses))
    }

    pub fn fallback_for(
        self: &Arc<Self>,
        raw_host: &str,
        identity: Option<&SmartDnsFallbackIdentity>,
    ) -> Option<String> {
        let host = normalize_host(raw_host);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled || !valid_host(&host) || !state.source.domains.contains(&host) {
            return None;
        }
        let entry = state.fallbacks.get(&host).cloned()?;
        if identity.is_some_and(|current| entry.matches(current)) {
            return Some(entry.ipv4);
        }
        state.fallbacks.remove(&host);
        drop(state);
        self.schedule_persist();
        None
    }

    pub fn store_fallback(
        self: &Arc<Self>,
        raw_host: &str,
        identity: &SmartDnsFallbackIdentity,
    ) -> bool {
        let host = normalize_host(raw_host);
        if !valid_host(&host)
            || !is_public_ipv4(
                &identity
                    .ipv4
                    .parse::<Ipv4Addr>()
                    .unwrap_or(Ipv4Addr::UNSPECIFIED),
            )
            || identity.server_id.trim().is_empty()
            || identity.active_doh_generation == 0
            || identity.selection_generation == 0
        {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled || !state.source.domains.contains(&host) {
            return false;
        }
        if !state.fallbacks.contains_key(&host) && state.fallbacks.len() >= MAX_CACHE_DOMAINS {
            return false;
        }
        state.fallbacks.insert(
            host.clone(),
            SmartDnsFallbackEntry {
                host,
                ipv4: identity.ipv4.clone(),
                server_id: identity.server_id.clone(),
                active_doh_generation: identity.active_doh_generation,
                selection_generation: identity.selection_generation,
                created_at: rfc3339_utc(SystemTime::now()),
            },
        );
        drop(state);
        self.schedule_persist();
        true
    }

    /// Recheck fallback identity and hold the runtime lock until response bytes
    /// are built, so disable/source transitions cannot publish stale results.
    pub fn with_fallback_response<F>(
        &self,
        lease: SmartHostsLease,
        host: &str,
        identity: &SmartDnsFallbackIdentity,
        build: F,
    ) -> Option<Vec<u8>>
    where
        F: FnOnce(&str) -> Vec<u8>,
    {
        let host = normalize_host(host);
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.enabled
            || state.generation != lease.generation
            || state.source_generation != lease.source_generation
            || state.active_doh_generation != lease.active_doh_generation
            || state.selection_generation != lease.selection_generation
            || !state.source.domains.contains(&host)
        {
            return None;
        }
        let entry = state.fallbacks.get(&host)?;
        if !entry.matches(identity) {
            return None;
        }
        Some(build(&entry.ipv4))
    }

    fn run_operation(
        self: Arc<Self>,
        host: String,
        candidates: Vec<String>,
        lease: SmartHostsLease,
        operation: Arc<DomainOperation>,
    ) {
        thread::scope(|scope| {
            for ip in candidates {
                let manager = Arc::clone(&self);
                let op = Arc::clone(&operation);
                let probe_host = host.clone();
                scope.spawn(move || {
                    if !manager.acquire_probe_slot(lease) {
                        return;
                    }
                    let success = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        (manager.probe)(&ip, &probe_host, PROBE_TIMEOUT)
                    }))
                    .unwrap_or(false);
                    manager.active_probes.fetch_sub(1, Ordering::Relaxed);
                    if manager.record_probe(&probe_host, &ip, lease, &op, success) && success {
                        op.publish_success(&ip);
                    }
                });
            }
        });

        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .operations
            .get(&host)
            .is_some_and(|current| Arc::ptr_eq(current, &operation))
        {
            state.operations.remove(&host);
        }
        drop(state);
        operation.finish();
    }

    fn acquire_probe_slot(&self, lease: SmartHostsLease) -> bool {
        loop {
            if !self.lease_current(lease) {
                return false;
            }
            let current = self.active_probes.load(Ordering::Relaxed);
            if current < MAX_PROBE_WORKERS {
                if self
                    .active_probes
                    .compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return true;
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn record_probe(
        self: &Arc<Self>,
        host: &str,
        ip: &str,
        lease: SmartHostsLease,
        operation: &Arc<DomainOperation>,
        success: bool,
    ) -> bool {
        let key = PairKey {
            host: host.to_owned(),
            ip: ip.to_owned(),
        };
        let now = SystemTime::now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let valid_lease = state.enabled
            && state.generation == lease.generation
            && state.source_generation == lease.source_generation
            && state
                .operations
                .get(host)
                .is_some_and(|current| Arc::ptr_eq(current, operation))
            && state
                .smartdns_list
                .domains
                .get(host)
                .is_some_and(|values| values.iter().any(|value| value == ip));
        if !valid_lease {
            return false;
        }

        let mut pair = state.probe_states.get(&key).cloned().unwrap_or_default();
        pair.last_checked = Some(now);
        if success {
            pair.consecutive_failures = 0;
            pair.verified = true;
            pair.next_probe_at = now.checked_add(SUCCESS_RECHECK);
            state.probe_successes = state.probe_successes.saturating_add(1);
            let already_cached = state
                .cache
                .get(host)
                .is_some_and(|values| values.iter().any(|value| value == ip));
            if already_cached || state.cache.len() < MAX_CACHE_DOMAINS {
                let addresses = state.cache.entry(host.to_owned()).or_default();
                if !addresses.iter().any(|value| value == ip) {
                    addresses.push(ip.to_owned());
                    addresses.sort();
                }
                state.fallbacks.remove(host);
                state.probe_states.insert(key, pair);
                drop(state);
                self.schedule_persist();
                return true;
            }
            // Cache capacity is full: the current request may still receive the
            // proven IP, but this pair is not marked fresh or persisted.
            return true;
        }

        pair.consecutive_failures = pair.consecutive_failures.saturating_add(1);
        let retire_pair = !pair.verified || pair.consecutive_failures >= MAX_CONSECUTIVE_FAILURES;
        pair.verified = !retire_pair;
        pair.next_probe_at = now.checked_add(retry_delay(pair.consecutive_failures));
        state.probe_failures = state.probe_failures.saturating_add(1);
        state.probe_states.insert(key, pair);
        if retire_pair && let Some(addresses) = state.cache.get_mut(host) {
            addresses.retain(|value| value != ip);
            if addresses.is_empty() {
                state.cache.remove(host);
            }
        }
        drop(state);
        self.schedule_persist();
        false
    }

    fn schedule_persist(self: &Arc<Self>) {
        self.persist_revision.fetch_add(1, Ordering::AcqRel);
        if self
            .persist_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let manager = Arc::clone(self);
        thread::spawn(move || manager.persist_loop());
    }

    fn persist_loop(self: Arc<Self>) {
        loop {
            thread::sleep(PERSIST_DEBOUNCE);
            let directory_guard = self.data_dir.lock().unwrap_or_else(|p| p.into_inner());
            let Some(directory) = directory_guard.as_deref() else {
                self.persist_pending.store(false, Ordering::Release);
                return;
            };
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let revision = self.persist_revision.load(Ordering::Acquire);
            let persist_result = write_runtime_cache(
                directory,
                &state.source,
                &state.smartdns_list,
                &state.cache,
                &state.probe_states,
                &state.fallbacks,
            );
            if persist_result.is_err() {
                state.last_error = "could not persist Smart Hosts runtime cache".into();
                if self.legacy_migration_pending.swap(false, Ordering::AcqRel) {
                    crate::logging::emit(
                        "ERROR",
                        format_args!(
                            "SMART_HOSTS cache migration failed from=legacy_text to=runtime_json version={}",
                            RUNTIME_CACHE_VERSION
                        ),
                    );
                }
            } else {
                if state.last_error.starts_with("could not persist") {
                    state.last_error.clear();
                }
                if self.legacy_migration_pending.swap(false, Ordering::AcqRel) {
                    crate::logging::emit(
                        "INFO",
                        format_args!(
                            "SMART_HOSTS cache migration completed from=legacy_text to=runtime_json version={}",
                            RUNTIME_CACHE_VERSION
                        ),
                    );
                }
            }
            drop(state);
            drop(directory_guard);
            if self.persist_revision.load(Ordering::Acquire) == revision {
                self.persist_pending.store(false, Ordering::Release);
                if self.persist_revision.load(Ordering::Acquire) == revision {
                    return;
                }
                if self
                    .persist_pending
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

pub fn build_a_response(query: &[u8], addresses: &[String]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let Some((_, qtype, qclass, question_end)) = question_info(query) else {
        return error_response(query, 1);
    };
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0x8000 != 0 || qtype != 1 || qclass != 1 {
        return error_response(query, 1);
    }
    if extract_edns_opt(query).is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0)) {
        return badvers_response(query);
    }
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8080).to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);
    response.extend_from_slice(&query[12..question_end]);
    let mut count = 0u16;
    for raw in addresses {
        let Ok(ip) = raw.parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_public_ipv4(&ip) {
            continue;
        }
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&ANSWER_TTL.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&ip.octets());
        count = count.saturating_add(1);
    }
    response[6..8].copy_from_slice(&count.to_be_bytes());
    append_minimal_opt(&mut response, query, 0);
    response
}

fn error_response(query: &[u8], rcode: u16) -> Vec<u8> {
    error_response_with_extended_rcode(query, rcode, 0)
}

fn error_response_with_extended_rcode(query: &[u8], rcode: u16, extended_rcode: u8) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8080 | (rcode & 0xf)).to_be_bytes());
    response[4..12].fill(0);
    if let Some((_, _, _, end)) = question_info(query) {
        response.extend_from_slice(&query[12..end]);
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
    }
    append_minimal_opt(&mut response, query, extended_rcode);
    response
}

pub(crate) fn badvers_response(query: &[u8]) -> Vec<u8> {
    error_response_with_extended_rcode(query, 0, 1)
}

pub(crate) fn append_minimal_opt(response: &mut Vec<u8>, query: &[u8], extended_rcode: u8) {
    let Some(opt) = extract_edns_opt(query) else {
        return;
    };
    if opt.len() < 11 {
        return;
    }
    response.extend_from_slice(&[
        0,
        0,
        41,
        (crate::dns_server::SERVER_UDP_PAYLOAD_SIZE >> 8) as u8,
        crate::dns_server::SERVER_UDP_PAYLOAD_SIZE as u8,
        extended_rcode,
        0,
        opt[7] & 0x80,
        0,
        0,
        0,
    ]);
    let count = u16::from_be_bytes([response[10], response[11]]).saturating_add(1);
    response[10..12].copy_from_slice(&count.to_be_bytes());
}

fn remember_negative(negative: &mut BTreeMap<String, SystemTime>, host: &str, now: SystemTime) {
    negative.retain(|_, expires| *expires > now);
    if !negative.contains_key(host)
        && negative.len() >= MAX_NEGATIVE_ENTRIES
        && let Some(oldest) = negative
            .iter()
            .min_by_key(|(_, expires)| *expires)
            .map(|(host, _)| host.clone())
    {
        negative.remove(&oldest);
    }
    negative.insert(
        host.to_owned(),
        now.checked_add(NEGATIVE_TTL).unwrap_or(now),
    );
}

fn retry_delay(failures: u32) -> Duration {
    let seconds = match failures {
        0 | 1 => 15,
        2 => 30,
        3 => 60,
        4 => 120,
        5 => 240,
        _ => 300,
    };
    Duration::from_secs(seconds)
}

fn serialize_src_provenance(
    provenance: &BTreeMap<String, Vec<String>>,
    suffixes: &BTreeSet<String>,
) -> Vec<u8> {
    let entries = provenance
        .iter()
        .map(|(domain, ids)| {
            let ids = ids
                .iter()
                .map(|id| config::json_quote(id))
                .collect::<Vec<_>>()
                .join(",");
            format!("{}:[{}]", config::json_quote(domain), ids)
        })
        .collect::<Vec<_>>()
        .join(",");
    let suffix_entries = suffixes
        .iter()
        .map(|value| config::json_quote(value))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"domains\":{{{entries}}},\"suffixes\":[{suffix_entries}]}}\n").into_bytes()
}

fn source_hash_with_suffixes(base_hash: &str, suffixes: &BTreeSet<String>) -> String {
    if suffixes.is_empty() {
        return base_hash.to_owned();
    }
    let suffix_text = suffixes
        .iter()
        .map(|value| format!("{value}\n"))
        .collect::<String>();
    sha256_hex(format!("{base_hash}\nsuffixes:\n{suffix_text}").as_bytes())
}

fn parse_src_suffixes(
    metadata: &[u8],
    domains: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    let text = std::str::from_utf8(metadata).map_err(|_| "SRC provenance is not UTF-8")?;
    let Json::Object(mut root) = config::parse_json_value(text)? else {
        return Err("SRC provenance root must be an object".into());
    };
    let suffixes = match root.remove("suffixes") {
        Some(Json::Array(values)) => values
            .into_iter()
            .map(|value| match value {
                Json::String(value) => Ok(value),
                _ => Err("SRC suffix entry must be a string".to_owned()),
            })
            .collect::<Result<BTreeSet<_>, _>>()?,
        None => BTreeSet::new(),
        Some(_) => return Err("SRC suffixes must be an array".into()),
    };
    let is_envelope = matches!(root.remove("domains"), Some(Json::Object(_)));
    if !is_envelope {
        for (domain, value) in &root {
            if !domains.contains(domain) || !matches!(value, Json::Array(_)) {
                return Err("legacy SRC provenance is invalid".into());
            }
        }
    }
    if suffixes
        .iter()
        .any(|suffix| !domains.contains(suffix) || !valid_host(suffix))
    {
        return Err("SRC suffix rule is not a valid catalogue root".into());
    }
    Ok(suffixes)
}

fn valid_generation_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_src_snapshot(data_dir: &Path) -> Result<SmartHostsSource, String> {
    match read_regular_file(&data_dir.join(SRC_CURRENT_FILE), 256) {
        Ok(pointer) => {
            let text = std::str::from_utf8(&pointer).map_err(|_| "SRC pointer is not UTF-8")?;
            let fields = text.lines().collect::<Vec<_>>();
            if fields.len() != 3
                || !valid_generation_id(fields[0])
                || !valid_generation_id(fields[1])
                || !valid_generation_id(fields[2])
            {
                return Err("SRC generation pointer is invalid".into());
            }
            let generation_id = sha256_hex(format!("{}\n{}", fields[1], fields[2]).as_bytes());
            if generation_id != fields[0] {
                return Err("SRC generation identity mismatch".into());
            }
            let generation_dir = data_dir.join(SRC_GENERATIONS_DIR).join(fields[0]);
            let directory_meta = fs::symlink_metadata(&generation_dir)
                .map_err(|error| format!("inspect SRC generation directory: {error}"))?;
            if directory_meta.file_type().is_symlink() || !directory_meta.is_dir() {
                return Err("SRC generation path must be a real directory".into());
            }
            let src = read_regular_file(&generation_dir.join("src.txt"), MAX_SOURCE_BYTES)
                .map_err(|error| format!("read immutable SRC generation: {error}"))?;
            let metadata =
                read_regular_file(&generation_dir.join("provenance.json"), MAX_CACHE_BYTES)
                    .map_err(|error| format!("read SRC provenance metadata: {error}"))?;
            if sha256_hex(&metadata) != fields[2] {
                return Err("SRC provenance metadata hash mismatch".into());
            }
            let mut source = parse_source(&src)?;
            source.suffixes = parse_src_suffixes(&metadata, &source.domains)?;
            source.hash = source_hash_with_suffixes(&source.hash, &source.suffixes);
            if source.hash != fields[1] {
                return Err("SRC generation content hash mismatch".into());
            }
            Ok(source)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match read_regular_file(&data_dir.join(SRC_FILE), MAX_SOURCE_BYTES) {
                Ok(bytes) => parse_source(&bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match read_regular_file(&data_dir.join(SOURCE_FILE), MAX_SOURCE_BYTES) {
                        Ok(bytes) => parse_legacy_source(&bytes).map(|(source, _)| source),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            Ok(SmartHostsSource::default())
                        }
                        Err(error) => Err(format!("read legacy Smart Hosts source: {error}")),
                    }
                }
                Err(error) => Err(format!("read compatibility SRC: {error}")),
            }
        }
        Err(error) => Err(format!("read SRC generation pointer: {error}")),
    }
}

fn read_smartdns_list_snapshot(
    data_dir: &Path,
    source: &SmartHostsSource,
) -> Result<SmartDnsList, String> {
    match read_regular_file(&data_dir.join(SMARTDNS_LIST_CURRENT_FILE), 256) {
        Ok(pointer) => {
            let text =
                std::str::from_utf8(&pointer).map_err(|_| "SmartDNS list pointer is not UTF-8")?;
            let fields = text.lines().collect::<Vec<_>>();
            match fields.as_slice() {
                [generation_id, source_hash, list_hash] => {
                    if !valid_generation_id(generation_id)
                        || !valid_generation_id(source_hash)
                        || !valid_generation_id(list_hash)
                        || *source_hash != source.hash
                    {
                        return Ok(SmartDnsList::default());
                    }
                    let expected_generation =
                        sha256_hex(format!("{source_hash}\n{list_hash}").as_bytes());
                    if expected_generation != *generation_id {
                        return Ok(SmartDnsList::default());
                    }
                    let generation_dir = data_dir
                        .join(SMARTDNS_LIST_GENERATIONS_DIR)
                        .join(generation_id);
                    let directory_meta = match fs::symlink_metadata(&generation_dir) {
                        Ok(meta) => meta,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(SmartDnsList::default());
                        }
                        Err(error) => {
                            return Err(format!("inspect SmartDNS list generation: {error}"));
                        }
                    };
                    if directory_meta.file_type().is_symlink() || !directory_meta.is_dir() {
                        return Ok(SmartDnsList::default());
                    }
                    let bytes =
                        match read_regular_file(&generation_dir.join("list.txt"), MAX_SOURCE_BYTES)
                        {
                            Ok(bytes) => bytes,
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                return Ok(SmartDnsList::default());
                            }
                            Err(error) => {
                                return Err(format!("read immutable SmartDNS list: {error}"));
                            }
                        };
                    if sha256_hex(&bytes) != *list_hash {
                        return Ok(SmartDnsList::default());
                    }
                    parse_smartdns_list(&bytes, source)
                }
                // Compatibility with the previous two-field pointer. The
                // mutable list file is trusted only when its hash still matches.
                [source_hash, list_hash]
                    if valid_generation_id(source_hash)
                        && valid_generation_id(list_hash)
                        && *source_hash == source.hash =>
                {
                    let bytes = match read_regular_file(
                        &data_dir.join(SMARTDNS_LIST_FILE),
                        MAX_SOURCE_BYTES,
                    ) {
                        Ok(bytes) => bytes,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(SmartDnsList::default());
                        }
                        Err(error) => return Err(format!("read legacy SmartDNS list: {error}")),
                    };
                    if sha256_hex(&bytes) != *list_hash {
                        return Ok(SmartDnsList::default());
                    }
                    parse_smartdns_list(&bytes, source)
                }
                _ => Ok(SmartDnsList::default()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Once generation-based SRC is active, an unbound legacy list is
            // stale by definition. Legacy list fallback is only for migration
            // installations that have not published an SRC generation pointer.
            match read_regular_file(&data_dir.join(SRC_CURRENT_FILE), 256) {
                Ok(_) => Ok(SmartDnsList::default()),
                Err(pointer_error) if pointer_error.kind() == std::io::ErrorKind::NotFound => {
                    match read_regular_file(&data_dir.join(SMARTDNS_LIST_FILE), MAX_SOURCE_BYTES) {
                        Ok(bytes) => parse_smartdns_list(&bytes, source),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            match read_regular_file(&data_dir.join(SOURCE_FILE), MAX_SOURCE_BYTES) {
                                Ok(legacy) => parse_legacy_source(&legacy).map(|(_, list)| list),
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    Ok(SmartDnsList::default())
                                }
                                Err(error) => {
                                    Err(format!("read legacy Smart Hosts source: {error}"))
                                }
                            }
                        }
                        Err(error) => Err(format!("read SmartDNS list: {error}")),
                    }
                }
                Err(error) => Err(format!("read SRC generation pointer: {error}")),
            }
        }
        Err(error) => Err(format!("read SmartDNS list pointer: {error}")),
    }
}

fn publish_src_generation(
    data_dir: &Path,
    source: &SmartHostsSource,
    src: &[u8],
    metadata: &[u8],
) -> Result<(), String> {
    let root = data_dir.join(SRC_GENERATIONS_DIR);
    match fs::symlink_metadata(&root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err("SRC generations path must be a real directory".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&root)
                .map_err(|error| format!("create SRC generations directory: {error}"))?;
        }
        Err(error) => return Err(format!("inspect SRC generations directory: {error}")),
    }

    let metadata_hash = sha256_hex(metadata);
    let generation_id = sha256_hex(format!("{}\n{}", source.hash, metadata_hash).as_bytes());
    let generation_dir = root.join(&generation_id);
    if generation_dir.exists() {
        let directory_meta = fs::symlink_metadata(&generation_dir)
            .map_err(|error| format!("inspect existing SRC generation: {error}"))?;
        if directory_meta.file_type().is_symlink() || !directory_meta.is_dir() {
            return Err("existing SRC generation must be a real directory".into());
        }
        let existing = read_regular_file(&generation_dir.join("src.txt"), MAX_SOURCE_BYTES)
            .map_err(|error| format!("verify existing SRC generation: {error}"))?;
        let existing_metadata =
            read_regular_file(&generation_dir.join("provenance.json"), MAX_CACHE_BYTES)
                .map_err(|error| format!("verify existing SRC metadata: {error}"))?;
        if existing != src || existing_metadata != metadata {
            return Err("immutable SRC generation already exists with different contents".into());
        }
    } else {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(
            ".{}.{}.{}.tmp",
            generation_id,
            std::process::id(),
            sequence
        ));
        fs::create_dir(&temporary)
            .map_err(|error| format!("create temporary SRC generation: {error}"))?;
        let result = (|| {
            atomic_write(&temporary.join("src.txt"), src, MAX_SOURCE_BYTES)?;
            atomic_write(
                &temporary.join("provenance.json"),
                metadata,
                MAX_CACHE_BYTES,
            )?;
            if let Ok(directory) = File::open(&temporary) {
                directory.sync_all().map_err(|error| error.to_string())?;
            }
            fs::rename(&temporary, &generation_dir)
                .map_err(|error| format!("publish immutable SRC generation: {error}"))?;
            if let Ok(directory) = File::open(&root) {
                directory.sync_all().map_err(|error| error.to_string())?;
            }
            Ok::<(), String>(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
            return result;
        }
    }
    let pointer = format!("{}\n{}\n{}\n", generation_id, source.hash, metadata_hash);
    atomic_write(&data_dir.join(SRC_CURRENT_FILE), pointer.as_bytes(), 256)?;
    // Keep the stage-1 filename current for rollback/older readers. The
    // generation pointer remains authoritative for this implementation.
    if let Err(error) = atomic_write(&data_dir.join(SRC_FILE), src, MAX_SOURCE_BYTES) {
        crate::logging::emit(
            "WARN",
            format_args!(
                "SRC compatibility mirror update failed; immutable generation remains active: {error}"
            ),
        );
    }
    Ok(())
}

fn write_smartdns_list_generation(
    data_dir: &Path,
    source_hash: &str,
    list: &[u8],
) -> Result<(String, String), String> {
    let root = data_dir.join(SMARTDNS_LIST_GENERATIONS_DIR);
    match fs::symlink_metadata(&root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err("SmartDNS list generations path must be a real directory".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&root)
                .map_err(|error| format!("create SmartDNS list generations directory: {error}"))?;
        }
        Err(error) => {
            return Err(format!(
                "inspect SmartDNS list generations directory: {error}"
            ));
        }
    }

    let list_hash = sha256_hex(list);
    let generation_id = sha256_hex(format!("{source_hash}\n{list_hash}").as_bytes());
    let generation_dir = root.join(&generation_id);
    if generation_dir.exists() {
        let directory_meta = fs::symlink_metadata(&generation_dir)
            .map_err(|error| format!("inspect existing SmartDNS list generation: {error}"))?;
        if directory_meta.file_type().is_symlink() || !directory_meta.is_dir() {
            return Err("existing SmartDNS list generation must be a real directory".into());
        }
        let existing = read_regular_file(&generation_dir.join("list.txt"), MAX_SOURCE_BYTES)
            .map_err(|error| format!("verify existing SmartDNS list generation: {error}"))?;
        if existing != list {
            return Err(
                "immutable SmartDNS list generation already exists with different contents".into(),
            );
        }
    } else {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(
            ".{}.{}.{}.tmp",
            generation_id,
            std::process::id(),
            sequence
        ));
        fs::create_dir(&temporary)
            .map_err(|error| format!("create temporary SmartDNS list generation: {error}"))?;
        let result = (|| {
            atomic_write(&temporary.join("list.txt"), list, MAX_SOURCE_BYTES)?;
            if let Ok(directory) = File::open(&temporary) {
                directory.sync_all().map_err(|error| error.to_string())?;
            }
            fs::rename(&temporary, &generation_dir)
                .map_err(|error| format!("publish immutable SmartDNS list generation: {error}"))?;
            if let Ok(directory) = File::open(&root) {
                directory.sync_all().map_err(|error| error.to_string())?;
            }
            Ok::<(), String>(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
            return result.map(|()| (generation_id, list_hash));
        }
    }
    Ok((generation_id, list_hash))
}

fn parse_source(data: &[u8]) -> Result<SmartHostsSource, String> {
    if data.is_empty() || data.len() > MAX_SOURCE_BYTES {
        return Err("Smart Hosts SRC size is invalid".into());
    }
    let text = std::str::from_utf8(data).map_err(|_| "Smart Hosts SRC is not UTF-8".to_owned())?;
    let mut domains = BTreeSet::new();
    for (index, raw) in text.lines().enumerate() {
        if raw.len() > (64 << 10) {
            return Err(format!("SRC line {} exceeds 64 KiB", index + 1));
        }
        let mut line = raw.trim();
        if index == 0 {
            line = line.trim_start_matches('\u{feff}');
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((head, _)) = line.split_once('#') {
            line = head.trim();
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 1 {
            return Err(format!("SRC line {} must contain one hostname", index + 1));
        }
        let host = normalize_host(fields[0]);
        if !valid_host(&host) {
            return Err(format!("SRC line {} has invalid hostname", index + 1));
        }
        domains.insert(host);
        if domains.len() > MAX_DOMAINS {
            return Err("SRC domain limit exceeded".into());
        }
    }
    if domains.is_empty() {
        return Err("SRC contains no valid hostnames".into());
    }
    let canonical = domains.iter().map(|h| format!("{h}\n")).collect::<String>();
    Ok(SmartHostsSource {
        domains,
        suffixes: BTreeSet::new(),
        hash: sha256_hex(canonical.as_bytes()),
    })
}

fn parse_smartdns_list(data: &[u8], source: &SmartHostsSource) -> Result<SmartDnsList, String> {
    if data.len() > MAX_SOURCE_BYTES {
        return Err("SmartDNS list is too large".into());
    }
    let text = std::str::from_utf8(data).map_err(|_| "SmartDNS list is not UTF-8".to_owned())?;
    let mut domains = BTreeMap::<String, Vec<String>>::new();
    for (index, raw) in text.lines().enumerate() {
        if raw.len() > (64 << 10) {
            return Err(format!("SmartDNS list line {} exceeds 64 KiB", index + 1));
        }
        let mut line = raw.trim();
        if index == 0 {
            line = line.trim_start_matches('\u{feff}');
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((head, _)) = line.split_once('#') {
            line = head.trim();
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            return Err(format!("SmartDNS list line {} has no hostname", index + 1));
        }
        let ip = fields[0]
            .parse::<IpAddr>()
            .map_err(|_| format!("SmartDNS list line {} has invalid IP", index + 1))?;
        let candidate = match ip {
            IpAddr::V4(v4) if is_public_ipv4(&v4) => Some(v4.to_string()),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .filter(is_public_ipv4)
                .map(|v| v.to_string()),
            _ => None,
        };
        for raw_host in fields.iter().skip(1) {
            let host = normalize_host(raw_host);
            if !valid_host(&host) {
                return Err(format!(
                    "SmartDNS list line {} has invalid hostname",
                    index + 1
                ));
            }
            // Stale list entries are harmless and ignored: SRC is authoritative
            // for membership, while SmartDNS list may be replaced independently.
            if !source.domains.contains(&host) {
                continue;
            }
            let values = domains.entry(host).or_default();
            if let Some(value) = &candidate
                && !values.contains(value)
            {
                if values.len() >= MAX_IPS_PER_DOMAIN {
                    return Err("SmartDNS list candidate limit exceeded".into());
                }
                values.push(value.clone());
            }
        }
    }
    for host in &source.domains {
        domains.entry(host.clone()).or_default();
    }
    let canonical = domains
        .iter()
        .map(|(h, ips)| format!("{h};{}\n", ips.join(",")))
        .collect::<String>();
    Ok(SmartDnsList {
        domains,
        hash: sha256_hex(canonical.as_bytes()),
    })
}

fn parse_legacy_source(data: &[u8]) -> Result<(SmartHostsSource, SmartDnsList), String> {
    if data.is_empty() || data.len() > MAX_SOURCE_BYTES {
        return Err("legacy source size is invalid".into());
    }
    let text = std::str::from_utf8(data).map_err(|_| "legacy source is not UTF-8".to_owned())?;
    let mut members = BTreeSet::new();
    let mut candidates = BTreeMap::<String, Vec<String>>::new();
    for (index, raw) in text.lines().enumerate() {
        if raw.len() > (64 << 10) {
            return Err(format!("legacy source line {} exceeds 64 KiB", index + 1));
        }
        let mut line = raw.trim();
        if index == 0 {
            line = line.trim_start_matches('\u{feff}');
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((head, _)) = line.split_once('#') {
            line = head.trim();
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            return Err(format!("legacy source line {} has no hostnames", index + 1));
        }
        let ip = fields[0]
            .parse::<IpAddr>()
            .map_err(|_| format!("legacy source line {} has invalid IP", index + 1))?;
        let candidate = match ip {
            IpAddr::V4(v4) if is_public_ipv4(&v4) => Some(v4.to_string()),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .filter(is_public_ipv4)
                .map(|v| v.to_string()),
            _ => None,
        };
        for raw_host in fields.iter().skip(1) {
            let host = normalize_host(raw_host);
            if !valid_host(&host) {
                return Err(format!(
                    "legacy source line {} has invalid hostname",
                    index + 1
                ));
            }
            members.insert(host.clone());
            if members.len() > MAX_DOMAINS {
                return Err("legacy source domain limit exceeded".into());
            }
            let values = candidates.entry(host).or_default();
            if let Some(value) = &candidate
                && !values.contains(value)
            {
                if values.len() >= MAX_IPS_PER_DOMAIN {
                    return Err("legacy source candidate limit exceeded".into());
                }
                values.push(value.clone());
            }
        }
    }
    if members.is_empty() {
        return Err("legacy source contains no valid hostnames".into());
    }
    let src_text = members.iter().map(|h| format!("{h}\n")).collect::<String>();
    let list_text = candidates
        .iter()
        .map(|(h, ips)| {
            if ips.is_empty() {
                format!("0.0.0.0 {h}\n")
            } else {
                ips.iter()
                    .map(|ip| format!("{ip} {h}\n"))
                    .collect::<String>()
            }
        })
        .collect::<String>();
    let source = SmartHostsSource {
        domains: members,
        suffixes: BTreeSet::new(),
        hash: sha256_hex(src_text.as_bytes()),
    };
    let list = parse_smartdns_list(list_text.as_bytes(), &source)?;
    Ok((source, list))
}

fn parse_legacy_cache(
    data: &[u8],
    source: &SmartHostsSource,
    list: &SmartDnsList,
) -> BTreeMap<String, Vec<String>> {
    let mut cache = BTreeMap::<String, BTreeSet<String>>::new();
    let Ok(text) = std::str::from_utf8(data) else {
        return BTreeMap::new();
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_host, raw_ips)) = line.split_once(';') else {
            continue;
        };
        let host = normalize_host(raw_host);
        if !source.domains.contains(&host) {
            continue;
        }
        let Some(source_ips) = list.domains.get(&host) else {
            continue;
        };
        for raw_ip in raw_ips.split(',') {
            let Ok(ip) = raw_ip.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            let value = ip.to_string();
            if is_public_ipv4(&ip) && source_ips.iter().any(|candidate| candidate == &value) {
                cache.entry(host.clone()).or_default().insert(value);
            }
        }
    }
    cache
        .into_iter()
        .map(|(host, ips)| (host, ips.into_iter().collect()))
        .collect()
}

type ParsedRuntimeCache = (
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, SmartDnsFallbackEntry>,
);

fn parse_typed_cache(
    data: &[u8],
    source: &SmartHostsSource,
    list: &SmartDnsList,
) -> Result<ParsedRuntimeCache, String> {
    if data.is_empty() || data.len() > MAX_CACHE_BYTES {
        return Err("typed cache size is invalid".into());
    }
    let Json::Object(mut root) = config::parse_json_value(
        std::str::from_utf8(data).map_err(|_| "typed cache is not UTF-8")?,
    )?
    else {
        return Err("typed cache root must be a JSON object".into());
    };
    let version = take_number(&mut root, "version")?;
    if version != RUNTIME_CACHE_VERSION {
        return Err("unsupported Smart Hosts cache version".into());
    }
    let base_values = take_array(&mut root, "base_verified")?;
    let fallback_values = take_array(&mut root, "smartdns_fallback")?;
    if !root.is_empty() {
        return Err("typed cache has unknown fields".into());
    }

    let mut base = BTreeMap::<String, BTreeSet<String>>::new();
    let mut seen_base = BTreeSet::new();
    for value in base_values {
        let Json::Object(mut entry) = value else {
            return Err("base_verified entry must be an object".into());
        };
        let host = normalize_host(&take_string(&mut entry, "hostname")?);
        let ip = take_string(&mut entry, "ipv4")?
            .parse::<Ipv4Addr>()
            .map_err(|_| "base_verified IPv4 is invalid")?;
        let source_hash = take_string(&mut entry, "source_hash")?;
        let verified_at = take_string(&mut entry, "verified_at")?;
        if !entry.is_empty()
            || !valid_host(&host)
            || !is_public_ipv4(&ip)
            || source_hash.is_empty()
            || !valid_timestamp(&verified_at)
        {
            return Err("base_verified entry failed validation".into());
        }
        let ip = ip.to_string();
        if source_hash == source.hash
            && source.domains.contains(&host)
            && list
                .domains
                .get(&host)
                .is_some_and(|values| values.iter().any(|candidate| candidate == &ip))
        {
            if !seen_base.insert((host.clone(), ip.clone())) {
                return Err("typed cache has duplicate base_verified entries".into());
            }
            base.entry(host).or_default().insert(ip);
        }
    }

    let mut fallbacks = BTreeMap::new();
    for value in fallback_values {
        let Json::Object(mut entry) = value else {
            return Err("smartdns_fallback entry must be an object".into());
        };
        let host = normalize_host(&take_string(&mut entry, "hostname")?);
        let ip = take_string(&mut entry, "ipv4")?
            .parse::<Ipv4Addr>()
            .map_err(|_| "fallback IPv4 is invalid")?;
        let server_id = take_string(&mut entry, "server_id")?;
        let active_doh_generation = take_number(&mut entry, "active_doh_generation")? as u64;
        let selection_generation = take_number(&mut entry, "selection_generation")? as u64;
        let created_at = take_string(&mut entry, "created_at")?;
        if !entry.is_empty()
            || !valid_host(&host)
            || !is_public_ipv4(&ip)
            || server_id.trim().is_empty()
            || active_doh_generation == 0
            || selection_generation == 0
            || !valid_timestamp(&created_at)
        {
            return Err("smartdns_fallback entry failed validation".into());
        }
        let record = SmartDnsFallbackEntry {
            host: host.clone(),
            ipv4: ip.to_string(),
            server_id,
            active_doh_generation,
            selection_generation,
            created_at,
        };
        if source.domains.contains(&host) && fallbacks.insert(host, record).is_some() {
            return Err("typed cache has duplicate smartdns_fallback entries".into());
        }
    }
    Ok((
        base.into_iter()
            .map(|(host, ips)| (host, ips.into_iter().collect()))
            .collect(),
        fallbacks,
    ))
}

fn take_number(object: &mut BTreeMap<String, Json>, field: &str) -> Result<i64, String> {
    match object.remove(field) {
        Some(Json::Number(value)) if value >= 0 => Ok(value),
        _ => Err(format!(
            "typed cache field {field} must be a non-negative integer"
        )),
    }
}

fn take_string(object: &mut BTreeMap<String, Json>, field: &str) -> Result<String, String> {
    match object.remove(field) {
        Some(Json::String(value)) => Ok(value),
        _ => Err(format!("typed cache field {field} must be a string")),
    }
}

fn take_array(object: &mut BTreeMap<String, Json>, field: &str) -> Result<Vec<Json>, String> {
    match object.remove(field) {
        Some(Json::Array(values)) => Ok(values),
        _ => Err(format!("typed cache field {field} must be an array")),
    }
}

fn valid_timestamp(value: &str) -> bool {
    value.len() >= 20
        && value.as_bytes().get(4) == Some(&b'-')
        && value.as_bytes().get(7) == Some(&b'-')
        && value.contains('T')
        && value.ends_with('Z')
}

fn write_runtime_cache(
    data_dir: &Path,
    source: &SmartHostsSource,
    list: &SmartDnsList,
    cache: &BTreeMap<String, Vec<String>>,
    states: &BTreeMap<PairKey, PairState>,
    fallbacks: &BTreeMap<String, SmartDnsFallbackEntry>,
) -> Result<(), String> {
    let mut base = Vec::new();
    for (host, ips) in cache {
        for ip in ips {
            let key = PairKey {
                host: host.clone(),
                ip: ip.clone(),
            };
            if !states
                .get(&key)
                .is_some_and(|pair| pair.verified && pair.last_checked.is_some())
            {
                continue;
            }
            if !source.domains.contains(host)
                || !list
                    .domains
                    .get(host)
                    .is_some_and(|values| values.iter().any(|value| value == ip))
            {
                continue;
            }
            let verified_at = states
                .get(&key)
                .and_then(|pair| pair.last_checked)
                .map(rfc3339_utc)
                .unwrap_or_default();
            base.push(format!(
                "{{\"hostname\":{},\"ipv4\":{},\"source_hash\":{},\"verified_at\":{}}}",
                config::json_quote(host),
                config::json_quote(ip),
                config::json_quote(&source.hash),
                config::json_quote(&verified_at)
            ));
        }
    }
    let fallback_json = fallbacks
        .values()
        .filter(|entry| source.domains.contains(&entry.host))
        .map(|entry| format!(
            "{{\"hostname\":{},\"ipv4\":{},\"server_id\":{},\"active_doh_generation\":{},\"selection_generation\":{},\"created_at\":{}}}",
            config::json_quote(&entry.host), config::json_quote(&entry.ipv4), config::json_quote(&entry.server_id),
            entry.active_doh_generation, entry.selection_generation, config::json_quote(&entry.created_at)
        ))
        .collect::<Vec<_>>();
    let json = format!(
        "{{\n  \"version\": {RUNTIME_CACHE_VERSION},\n  \"base_verified\": [\n    {}\n  ],\n  \"smartdns_fallback\": [\n    {}\n  ]\n}}\n",
        base.join(",\n    "),
        fallback_json.join(",\n    ")
    );
    if json.len() > MAX_CACHE_BYTES {
        return Err("typed runtime cache exceeds 16 MiB".into());
    }
    atomic_write(
        &data_dir.join(RUNTIME_CACHE_FILE),
        json.as_bytes(),
        MAX_CACHE_BYTES,
    )?;
    let mut legacy = String::from("# hostname;ipv4[,ipv4...]\n");
    for (host, ips) in cache {
        let verified = ips
            .iter()
            .filter(|ip| {
                let key = PairKey {
                    host: host.clone(),
                    ip: (*ip).clone(),
                };
                states
                    .get(&key)
                    .is_some_and(|pair| pair.verified && pair.last_checked.is_some())
                    && source.domains.contains(host)
                    && list
                        .domains
                        .get(host)
                        .is_some_and(|values| values.iter().any(|value| value == *ip))
            })
            .cloned()
            .collect::<Vec<_>>();
        if !verified.is_empty() {
            legacy.push_str(&format!("{host};{}\n", verified.join(",")));
        }
    }
    if legacy.len() <= MAX_CACHE_BYTES {
        let _ = atomic_write(
            &data_dir.join(LEGACY_CACHE_FILE),
            legacy.as_bytes(),
            MAX_CACHE_BYTES,
        );
    }
    Ok(())
}

fn read_regular_file(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file must be a regular non-symlink within size limit",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8], max_bytes: usize) -> Result<(), String> {
    if bytes.len() > max_bytes {
        return Err("atomic write exceeds size limit".into());
    }
    let parent = path.parent().ok_or("atomic write has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("atomic write has invalid filename")?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err("refusing to replace a non-regular Smart Hosts file".into());
    }
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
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
        .open(&temp)
        .map_err(|error| format!("create Smart Hosts cache temporary: {error}"))?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(format!("write Smart Hosts cache temporary: {error}"));
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("publish Smart Hosts cache: {error}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    Ok(())
}

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

pub fn is_public_ipv4(ip: &Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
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
        day_seconds / 3600,
        day_seconds % 3600 / 60,
        day_seconds % 60
    )
}

// Small dependency-free SHA-256 used for stable Source identity.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn temporary_directory() -> PathBuf {
        let suffix = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("smart-hosts-rust-{}-{suffix}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn status_reports_independent_src_and_smartdns_list_generations_and_sentinels() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| false));
        let src = b"alpha.example\nempty.example\n";
        let provenance = BTreeMap::from([
            ("alpha.example".to_string(), vec!["source-a".to_string()]),
            ("empty.example".to_string(), vec!["source-a".to_string()]),
        ]);
        manager
            .publish_src_snapshot(&dir, src, &provenance)
            .unwrap();
        manager.reload(&dir, true).unwrap();
        let src_generation = manager.source_hash();
        manager
            .publish_smartdns_list(
                &dir,
                &src_generation,
                b"1.1.1.1 alpha.example\n0.0.0.0 empty.example\n",
            )
            .unwrap();

        let status = manager.status();
        assert_eq!(status.source_sha256, src_generation);
        assert_eq!(status.source_domains, 2);
        assert_eq!(status.smartdns_list_domains, 2);
        assert_eq!(status.smartdns_candidate_domains, 1);
        assert_eq!(status.smartdns_sentinel_domains, 1);
        assert_eq!(status.source_ipv4_candidates, 1);
        assert_eq!(
            status.smartdns_list_generation,
            sha256_hex(
                format!("{}\n{}", status.source_sha256, status.smartdns_list_sha256).as_bytes()
            )
        );
        assert!(!status.smartdns_list_generation.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn retry_backoff_matches_go_active_doh_sequence() {
        let expected = [15, 30, 60, 120, 240, 300, 300];
        for (index, seconds) in expected.into_iter().enumerate() {
            assert_eq!(retry_delay(index as u32 + 1), Duration::from_secs(seconds));
        }
    }

    #[test]
    fn smart_hosts_response_preserves_only_the_edns_dnssec_ok_bit() {
        let mut query = vec![0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 1];
        query.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
        // The CD header bit and DO OPT bit must be preserved independently.
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0xff, 0xff, 0, 0]);

        let response = build_a_response(&query, &["1.1.1.1".into()]);
        let opt = extract_edns_opt(&response).unwrap();
        assert_eq!(
            u16::from_be_bytes([opt[3], opt[4]]),
            crate::dns_server::SERVER_UDP_PAYLOAD_SIZE
        );
        assert_eq!(opt[7], 0x80);
        assert_eq!(opt[8], 0);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0010, 0);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn smart_hosts_error_reply_includes_minimal_opt_and_preserves_cd() {
        let mut query = vec![0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 1];
        query.extend_from_slice(&[1, b'x', 0, 0, 28, 0, 1]);
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);

        let response = build_a_response(&query, &["1.1.1.1".into()]);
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
    fn smart_hosts_returns_badvers_for_unsupported_edns_version() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        query.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
        // EDNS version 1 with DO set; the server supports version 0 only.
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 1, 0x80, 0, 0, 0]);

        let response = build_a_response(&query, &["1.1.1.1".into()]);
        let opt = extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(opt[5], 1); // Extended RCODE 1 => BADVERS (16).
        assert_eq!(opt[6], 0); // Server's supported EDNS version.
        assert_eq!(opt[7], 0x80); // Preserve DO.
        assert_eq!(opt[8], 0);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn source_parser_keeps_domain_membership_but_filters_non_public_candidates() {
        let (source, list) = parse_legacy_source(
            b"1.1.1.1 alpha.example\n0.0.0.0 empty.example\n192.0.2.1 alpha.example\n",
        )
        .unwrap();
        assert!(source.domains.contains("alpha.example"));
        assert!(source.domains.contains("empty.example"));
        assert_eq!(list.domains["alpha.example"], vec!["1.1.1.1"]);
        assert!(list.domains["empty.example"].is_empty());
        assert_eq!(source.hash.len(), 64);
        let mapped = parse_legacy_source(b"::ffff:8.8.8.8 mapped.example\n").unwrap();
        assert_eq!(mapped.1.domains["mapped.example"], vec!["8.8.8.8"]);
        let src = parse_source(b"alpha.example\nempty.example\n").unwrap();
        assert_eq!(src.domains.len(), 2);
        assert!(parse_source(b"1.1.1.1 alpha.example\n").is_err());
    }

    #[test]
    fn src_membership_distinguishes_invalid_match_name_from_unavailable_snapshot() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));

        assert_eq!(
            manager.src_membership_state_with_generation("my_host.example"),
            SrcMembershipState::SrcUnavailable
        );

        let provenance =
            BTreeMap::from([("member.example".to_owned(), vec!["source-a".to_owned()])]);
        manager
            .publish_src_snapshot(&dir, b"member.example\n", &provenance)
            .unwrap();

        let generation = manager.source_hash();
        assert_eq!(
            manager.src_membership_state_with_generation("my_host.example"),
            SrcMembershipState::NonMember {
                generation: generation.clone()
            }
        );
        assert_eq!(
            manager.src_membership_state_with_generation("member.example"),
            SrcMembershipState::Member { generation }
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn suffix_membership_survives_reload_without_expanding_source_domains() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let provenance = BTreeMap::from([
            ("example.com".to_owned(), vec!["root-feed".to_owned()]),
            ("api.example.net".to_owned(), vec!["exact-feed".to_owned()]),
        ]);
        let exact_generation = manager
            .publish_src_snapshot(&dir, b"api.example.net\nexample.com\n", &provenance)
            .unwrap();
        assert!(exact_generation);
        let exact_hash = manager.source_hash();
        assert!(!manager.is_member("www.example.com"));

        let suffixes = BTreeSet::from(["example.com".to_owned()]);
        let suffix_generation = manager
            .publish_src_snapshot_with_suffixes(
                &dir,
                b"api.example.net\nexample.com\n",
                &provenance,
                &suffixes,
            )
            .unwrap();
        assert!(suffix_generation);
        assert_ne!(manager.source_hash(), exact_hash);
        assert_eq!(
            manager.source_domains_snapshot(),
            vec!["api.example.net".to_owned(), "example.com".to_owned()]
        );
        assert!(matches!(
            manager.src_membership_state_with_generation("example.com"),
            SrcMembershipState::Member { .. }
        ));
        assert!(matches!(
            manager.src_membership_state_with_generation("www.example.com"),
            SrcMembershipState::Member { .. }
        ));
        assert!(matches!(
            manager.src_membership_state_with_generation("a.b.example.com"),
            SrcMembershipState::Member { .. }
        ));
        assert!(matches!(
            manager.src_membership_state_with_generation("notexample.com"),
            SrcMembershipState::NonMember { .. }
        ));
        assert!(matches!(
            manager.src_membership_state_with_generation("example.net"),
            SrcMembershipState::NonMember { .. }
        ));
        assert!(matches!(
            manager.src_membership_state_with_generation("www.api.example.net"),
            SrcMembershipState::NonMember { .. }
        ));
        let before_reload = manager.source_hash();
        manager.reload(&dir, false).unwrap();
        assert_eq!(manager.source_hash(), before_reload);
        assert!(manager.is_member("deep.example.com"));
        assert!(!manager.is_member("deep.api.example.net"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn src_membership_is_independent_from_smart_hosts_enablement_and_cache() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "0.0.0.0 alpha.example\n").unwrap();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        manager.reload(&dir, true).unwrap();
        assert!(manager.is_member("alpha.example"));
        assert!(!manager.is_member("cache-only.example"));
        {
            let mut state = manager.state.lock().unwrap();
            state
                .cache
                .insert("cache-only.example".into(), vec!["8.8.8.8".into()]);
        }
        assert!(
            !manager.is_member("cache-only.example"),
            "a stale cache key must never create SRC membership"
        );
        let identity = SmartDnsFallbackIdentity {
            server_id: "resolver-a".into(),
            active_doh_generation: 1,
            selection_generation: 1,
            ipv4: "8.8.8.8".into(),
        };
        assert!(!manager.store_fallback("cache-only.example", &identity));
        assert!(
            manager
                .fallback_for("cache-only.example", Some(&identity))
                .is_none()
        );
        manager.reload(&dir, false).unwrap();
        assert!(
            manager.is_member("alpha.example"),
            "SRC membership must remain available while Smart Hosts is disabled"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resolve_a_rejects_nonmember_even_if_stale_cache_and_list_contain_it() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "0.0.0.0 alpha.example\n").unwrap();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        manager.reload(&dir, true).unwrap();
        {
            let mut state = manager.state.lock().unwrap();
            state
                .smartdns_list
                .domains
                .insert("outside.example".into(), vec!["8.8.8.8".into()]);
            state
                .cache
                .insert("outside.example".into(), vec!["8.8.8.8".into()]);
            state.probe_states.insert(
                PairKey {
                    host: "outside.example".into(),
                    ip: "8.8.8.8".into(),
                },
                PairState {
                    last_checked: Some(SystemTime::now()),
                    next_probe_at: Some(SystemTime::now() + SUCCESS_RECHECK),
                    consecutive_failures: 0,
                    verified: true,
                },
            );
        }
        let (addresses, _, ready) = manager.resolve_a("outside.example", false);
        assert!(addresses.is_empty());
        assert!(!ready);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn src_membership_is_independent_from_smartdns_candidates() {
        let dir = temporary_directory();
        fs::write(dir.join(SRC_FILE), "alpha.example\ncold.example\n").unwrap();
        fs::write(
            dir.join(SMARTDNS_LIST_FILE),
            "1.1.1.1 alpha.example\n0.0.0.0 cold.example\n",
        )
        .unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        assert_eq!(manager.status().source_domains, 2);
        assert_eq!(manager.status().source_ipv4_candidates, 1);
        assert!(manager.is_member("cold.example"));
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        let (cold, _, cold_ready) = manager.resolve_a("cold.example", false);
        assert!(cold.is_empty());
        assert!(!cold_ready);
        assert!(!cold.iter().any(|ip| ip == "0.0.0.0"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn src_and_smartdns_list_have_independent_canonical_hashes() {
        let first = parse_source(b"Alpha.Example.\nalpha.example\n").unwrap();
        let second = parse_source(b"alpha.example\n").unwrap();
        assert_eq!(first, second);
        let first_list = parse_smartdns_list(b"1.1.1.1 alpha.example\n", &first).unwrap();
        let second_list = parse_smartdns_list(b"8.8.8.8 alpha.example\n", &second).unwrap();
        assert_eq!(first.hash, second.hash);
        assert_ne!(first_list.hash, second_list.hash);
        assert!(
            parse_smartdns_list(b"0.0.0.0 alpha.example\n", &first)
                .unwrap()
                .domains["alpha.example"]
                .is_empty()
        );
    }

    #[test]
    fn source_parser_rejects_lines_beyond_the_go_scanner_limit() {
        let mut source = vec![b'a'; (64 << 10) + 1];
        source.push(b'\n');
        assert!(parse_source(&source).is_err());
    }

    #[test]
    fn typed_cache_round_trip_keeps_fallback_identity_separate_from_source_hash() {
        let (source, list) = parse_legacy_source(b"1.1.1.1 alpha.example\n").unwrap();
        let fallback = SmartDnsFallbackEntry {
            host: "alpha.example".into(),
            ipv4: "8.8.8.8".into(),
            server_id: "resolver-a".into(),
            active_doh_generation: 4,
            selection_generation: 7,
            created_at: "2026-12-10T00:00:00Z".into(),
        };
        let state = PairState {
            last_checked: Some(SystemTime::now()),
            next_probe_at: Some(SystemTime::now() + SUCCESS_RECHECK),
            consecutive_failures: 0,
            verified: true,
        };
        let mut cache = BTreeMap::new();
        cache.insert("alpha.example".into(), vec!["1.1.1.1".into()]);
        let mut states = BTreeMap::new();
        states.insert(
            PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into(),
            },
            state,
        );
        let mut fallbacks = BTreeMap::new();
        fallbacks.insert("alpha.example".into(), fallback);
        let dir = temporary_directory();
        write_runtime_cache(&dir, &source, &list, &cache, &states, &fallbacks).unwrap();
        let bytes = read_regular_file(&dir.join(RUNTIME_CACHE_FILE), MAX_CACHE_BYTES).unwrap();
        let (base, restored) = parse_typed_cache(&bytes, &source, &list).unwrap();
        assert_eq!(base["alpha.example"], vec!["1.1.1.1"]);
        assert_eq!(restored["alpha.example"].server_id, "resolver-a");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn typed_cache_discards_smartdns_fallback_for_nonmembers() {
        let (source, list) = parse_legacy_source(b"1.1.1.1 alpha.example\n").unwrap();
        let data = format!(
            "{{\"version\":{RUNTIME_CACHE_VERSION},\"base_verified\":[],\"smartdns_fallback\":[{{\"hostname\":\"outside.example\",\"ipv4\":\"8.8.8.8\",\"server_id\":\"resolver-a\",\"active_doh_generation\":4,\"selection_generation\":7,\"created_at\":\"2026-12-10T00:00:00Z\"}}]}}"
        );
        let (_, restored) = parse_typed_cache(data.as_bytes(), &source, &list).unwrap();
        assert!(
            restored.is_empty(),
            "a persisted fallback outside current SRC must not cross into the SmartDNS branch"
        );

        let fallback = SmartDnsFallbackEntry {
            host: "outside.example".into(),
            ipv4: "8.8.8.8".into(),
            server_id: "resolver-a".into(),
            active_doh_generation: 4,
            selection_generation: 7,
            created_at: "2026-12-10T00:00:00Z".into(),
        };
        let fallbacks = BTreeMap::from([("outside.example".into(), fallback)]);
        let dir = temporary_directory();
        write_runtime_cache(
            &dir,
            &source,
            &list,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &fallbacks,
        )
        .unwrap();
        let persisted = read_regular_file(&dir.join(RUNTIME_CACHE_FILE), MAX_CACHE_BYTES).unwrap();
        assert!(!String::from_utf8_lossy(&persisted).contains("outside.example"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_text_cache_is_migrated_to_typed_runtime_cache() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        fs::write(dir.join(LEGACY_CACHE_FILE), "alpha.example;1.1.1.1\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        assert_eq!(manager.status().cache_ipv4, 1);
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);

        let cache_path = dir.join(RUNTIME_CACHE_FILE);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !cache_path.exists() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        let bytes = read_regular_file(&cache_path, MAX_CACHE_BYTES).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("\"version\": 2"));
        let (base, _) = {
            let state = manager.state.lock().unwrap();
            parse_typed_cache(&bytes, &state.source, &state.smartdns_list).unwrap()
        };
        assert_eq!(base["alpha.example"], vec!["1.1.1.1"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn src_generation_pointer_binds_membership_and_provenance_atomically() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let src = b"alpha.example\n";
        let first = BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        manager.publish_src_snapshot(&dir, src, &first).unwrap();
        let pointer_one = fs::read(dir.join(SRC_CURRENT_FILE)).unwrap();
        let source = read_src_snapshot(&dir).unwrap();
        assert!(source.domains.contains("alpha.example"));
        let fields = std::str::from_utf8(&pointer_one)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[1], source.hash);
        assert!(
            dir.join(SRC_GENERATIONS_DIR)
                .join(&fields[0])
                .join("provenance.json")
                .is_file()
        );

        let second = BTreeMap::from([("alpha.example".to_owned(), vec!["source-b".to_owned()])]);
        manager.publish_src_snapshot(&dir, src, &second).unwrap();
        let pointer_two = fs::read(dir.join(SRC_CURRENT_FILE)).unwrap();
        assert_ne!(
            pointer_one, pointer_two,
            "provenance changes create a new immutable generation"
        );
        assert_eq!(manager.source_hash(), source.hash);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn immutable_src_and_bound_smartdns_list_restore_after_runtime_restart() {
        let dir = temporary_directory();
        let first = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let provenance =
            BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        first
            .publish_src_snapshot(&dir, b"alpha.example\n", &provenance)
            .unwrap();
        first.reload(&dir, true).unwrap();
        let source_hash = first.source_hash();
        first
            .publish_smartdns_list(&dir, &source_hash, b"1.1.1.1 alpha.example\n")
            .unwrap();
        drop(first);

        let restored = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        restored.reload(&dir, true).unwrap();
        assert!(restored.src_snapshot().domains.contains("alpha.example"));
        assert_eq!(restored.status().source_ipv4_candidates, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn immutable_smartdns_list_generation_preserves_previous_publication_until_pointer_swap() {
        let dir = temporary_directory();
        let first = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let provenance =
            BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        first
            .publish_src_snapshot(&dir, b"alpha.example\n", &provenance)
            .unwrap();
        first.reload(&dir, true).unwrap();
        let source_hash = first.source_hash();
        first
            .publish_smartdns_list(&dir, &source_hash, b"1.1.1.1 alpha.example\n")
            .unwrap();
        let previous_pointer = fs::read(dir.join(SMARTDNS_LIST_CURRENT_FILE)).unwrap();

        // Simulate a crash after materializing a new immutable generation but
        // before atomically switching the current pointer.
        let (orphan_generation, _) =
            write_smartdns_list_generation(&dir, &source_hash, b"8.8.8.8 alpha.example\n").unwrap();
        assert!(
            dir.join(SMARTDNS_LIST_GENERATIONS_DIR)
                .join(orphan_generation)
                .join("list.txt")
                .is_file()
        );
        assert_eq!(
            fs::read(dir.join(SMARTDNS_LIST_CURRENT_FILE)).unwrap(),
            previous_pointer
        );

        let restored = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        restored.reload(&dir, true).unwrap();
        assert_eq!(
            restored.state.lock().unwrap().smartdns_list.domains["alpha.example"],
            vec!["1.1.1.1".to_owned()]
        );

        first
            .publish_smartdns_list(&dir, &source_hash, b"8.8.8.8 alpha.example\n")
            .unwrap();
        let after_publish = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        after_publish.reload(&dir, true).unwrap();
        assert_eq!(
            after_publish.state.lock().unwrap().smartdns_list.domains["alpha.example"],
            vec!["8.8.8.8".to_owned()]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_two_field_smartdns_pointer_remains_readable() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let provenance =
            BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        manager
            .publish_src_snapshot(&dir, b"alpha.example\n", &provenance)
            .unwrap();
        let source = read_src_snapshot(&dir).unwrap();
        let list = b"1.1.1.1 alpha.example\n";
        fs::write(dir.join(SMARTDNS_LIST_FILE), list).unwrap();
        let pointer = format!("{}\n{}\n", source.hash, sha256_hex(list));
        fs::write(dir.join(SMARTDNS_LIST_CURRENT_FILE), pointer).unwrap();
        manager.reload(&dir, true).unwrap();
        assert_eq!(manager.status().source_ipv4_candidates, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn generation_based_src_rejects_unbound_legacy_smartdns_list() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let provenance =
            BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        manager
            .publish_src_snapshot(&dir, b"alpha.example\n", &provenance)
            .unwrap();
        fs::write(dir.join(SMARTDNS_LIST_FILE), b"1.1.1.1 alpha.example\n").unwrap();
        manager.reload(&dir, true).unwrap();
        assert_eq!(manager.status().source_ipv4_candidates, 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn smartdns_list_is_ignored_when_its_src_generation_is_stale() {
        let dir = temporary_directory();
        let manager = SmartHostsRuntime::new(Arc::new(|_, _, _| true));
        let first = BTreeMap::from([("alpha.example".to_owned(), vec!["source-a".to_owned()])]);
        manager
            .publish_src_snapshot(&dir, b"alpha.example\n", &first)
            .unwrap();
        manager.reload(&dir, true).unwrap();
        let first_hash = manager.source_hash();
        manager
            .publish_smartdns_list(&dir, &first_hash, b"1.1.1.1 alpha.example\n")
            .unwrap();
        assert_eq!(manager.status().source_ipv4_candidates, 1);

        let previous_snapshot = manager.src_snapshot();
        let second = BTreeMap::from([("beta.example".to_owned(), vec!["source-a".to_owned()])]);
        manager
            .publish_src_snapshot(&dir, b"beta.example\n", &second)
            .unwrap();
        assert!(previous_snapshot.domains.contains("alpha.example"));
        assert!(!previous_snapshot.domains.contains("beta.example"));
        assert!(manager.src_snapshot().domains.contains("beta.example"));
        assert!(manager.src_snapshot().domains.contains("beta.example"));
        assert!(!manager.src_snapshot().domains.contains("alpha.example"));
        assert_eq!(manager.status().source_ipv4_candidates, 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_runtime_retains_src_membership_without_enabling_smart_hosts() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, false).unwrap();
        assert!(!manager.status().enabled);
        assert_eq!(manager.status().source_domains, 1);
        assert!(manager.src_snapshot().domains.contains("alpha.example"));
        assert!(!manager.src_snapshot().domains.contains("unknown.example"));
        assert!(manager.resolve_a("alpha.example", false).0.is_empty());
        manager.reload(&dir, true).unwrap();
        assert_eq!(manager.status().source_domains, 1);
        manager.reload(&dir, false).unwrap();
        assert_eq!(manager.status().source_domains, 1);
        assert!(manager.src_snapshot().domains.contains("alpha.example"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn request_revalidates_persisted_addresses_before_returning_them() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let probe: Arc<PairProbe> = Arc::new(move |_, _, _| {
            seen.fetch_add(1, Ordering::Relaxed);
            true
        });
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, lease, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        assert!(manager.lease_current(lease));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn src_membership_tracks_source_domains_independent_of_smart_hosts_enablement() {
        let dir = temporary_directory();
        fs::write(
            dir.join(SOURCE_FILE),
            "0.0.0.0 empty.example\n1.1.1.1 alpha.example\n",
        )
        .unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        assert!(manager.is_member("empty.example"));
        assert!(manager.is_member("alpha.example"));
        assert!(!manager.is_member("outside.example"));
        manager.reload(&dir, false).unwrap();
        assert!(manager.is_member("alpha.example"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_pair_uses_retry_backoff_and_is_not_returned() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| false);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(!ready);
        assert!(addresses.is_empty());
        let state = manager.state.lock().unwrap();
        assert_eq!(
            state.probe_states[&PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into()
            }]
                .consecutive_failures,
            1
        );
        drop(state);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_pair_backoff_is_invalidated_when_active_doh_selection_changes() {
        let dir = temporary_directory();
        fs::write(
            dir.join(SOURCE_FILE),
            "1.1.1.1 alpha.example\n8.8.8.8 alpha.example\n",
        )
        .unwrap();
        let failed_probe_calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&failed_probe_calls);
        let probe: Arc<PairProbe> = Arc::new(move |ip, _, _| {
            if ip == "1.1.1.1" {
                observed.fetch_add(1, Ordering::Relaxed);
                false
            } else {
                true
            }
        });
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        manager.set_probe_scope(4, 10);

        let (addresses, old_lease, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["8.8.8.8"]);
        wait_until_idle(&manager);
        assert!(manager.lease_current(old_lease));
        assert_eq!(failed_probe_calls.load(Ordering::Relaxed), 1);

        manager.set_probe_scope(4, 11);
        assert!(!manager.lease_current(old_lease));
        {
            let state = manager.state.lock().unwrap();
            assert!(
                !state.probe_states.contains_key(&PairKey {
                    host: "alpha.example".into(),
                    ip: "1.1.1.1".into(),
                }),
                "failure backoff from the previous selection must be discarded"
            );
            assert!(
                state.probe_states.contains_key(&PairKey {
                    host: "alpha.example".into(),
                    ip: "8.8.8.8".into(),
                }),
                "successful verification can be retained across selection changes"
            );
        }

        let (addresses, new_lease, ready) = manager.resolve_a("alpha.example", false);
        assert!(ready);
        assert_eq!(addresses, vec!["8.8.8.8"]);
        wait_until_idle(&manager);
        assert!(manager.lease_current(new_lease));
        assert_eq!(
            failed_probe_calls.load(Ordering::Relaxed),
            2,
            "the failed pair is retried against the newly published resolver selection"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn active_doh_scope_change_resets_failure_backoff_for_a_retained_pair() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, lease, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        wait_until_idle(&manager);

        let operation = Arc::new(DomainOperation::new());
        manager
            .state
            .lock()
            .unwrap()
            .operations
            .insert("alpha.example".into(), Arc::clone(&operation));
        assert!(!manager.record_probe("alpha.example", "1.1.1.1", lease, &operation, false,));
        {
            let state = manager.state.lock().unwrap();
            let pair = &state.probe_states[&PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into(),
            }];
            assert!(pair.verified);
            assert_eq!(pair.consecutive_failures, 1);
            assert!(pair.next_probe_at.is_some());
            assert_eq!(state.cache["alpha.example"], vec!["1.1.1.1"]);
        }

        manager.set_probe_scope(4, 11);
        let state = manager.state.lock().unwrap();
        let pair = &state.probe_states[&PairKey {
            host: "alpha.example".into(),
            ip: "1.1.1.1".into(),
        }];
        assert!(pair.verified);
        assert_eq!(pair.consecutive_failures, 0);
        assert!(pair.next_probe_at.is_none());
        assert_eq!(state.cache["alpha.example"], vec!["1.1.1.1"]);
        drop(state);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_response_requires_the_current_runtime_and_source_lease() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "0.0.0.0 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| false);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (_, old_lease, _) = manager.resolve_a("alpha.example", false);
        let identity = SmartDnsFallbackIdentity {
            server_id: "resolver".into(),
            active_doh_generation: 2,
            selection_generation: 3,
            ipv4: "1.1.1.1".into(),
        };
        assert!(manager.store_fallback("alpha.example", &identity));
        assert_eq!(
            manager.with_fallback_response(old_lease, "alpha.example", &identity, |ip| ip
                .as_bytes()
                .to_vec()),
            Some(b"1.1.1.1".to_vec()),
        );

        fs::write(dir.join(SOURCE_FILE), "0.0.0.0 beta.example\n").unwrap();
        assert!(manager.reload(&dir, true).unwrap());
        assert!(!manager.store_fallback("alpha.example", &identity));
        assert!(
            manager
                .with_fallback_response(old_lease, "alpha.example", &identity, |ip| ip
                    .as_bytes()
                    .to_vec(),)
                .is_none()
        );

        let (_, new_lease, _) = manager.resolve_a("beta.example", false);
        assert!(
            manager
                .with_fallback_response(new_lease, "alpha.example", &identity, |ip| ip
                    .as_bytes()
                    .to_vec(),)
                .is_none(),
            "a fallback from the previous SRC membership must not cross branches"
        );
        assert!(manager.store_fallback("beta.example", &identity));
        assert_eq!(
            manager.with_fallback_response(new_lease, "beta.example", &identity, |ip| ip
                .as_bytes()
                .to_vec()),
            Some(b"1.1.1.1".to_vec()),
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_is_invalidated_when_identity_changes() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "0.0.0.0 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let first = SmartDnsFallbackIdentity {
            server_id: "resolver".into(),
            active_doh_generation: 2,
            selection_generation: 3,
            ipv4: "1.1.1.1".into(),
        };
        assert!(manager.store_fallback("alpha.example", &first));
        assert_eq!(
            manager
                .fallback_for("alpha.example", Some(&first))
                .as_deref(),
            Some("1.1.1.1")
        );
        let changed = SmartDnsFallbackIdentity {
            ipv4: "8.8.8.8".into(),
            ..first
        };
        assert!(
            manager
                .fallback_for("alpha.example", Some(&changed))
                .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn wait_until_idle(manager: &SmartHostsRuntime) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let active = manager
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .operations
                .len();
            if active == 0 {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "Smart Hosts operation did not finish"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn auto_cache_partial_success_retires_only_the_pair_after_three_failures() {
        let dir = temporary_directory();
        fs::write(
            dir.join(SOURCE_FILE),
            "1.1.1.1 alpha.example\n8.8.8.8 alpha.example\n",
        )
        .unwrap();
        let fail_first = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fail_first);
        let probe: Arc<PairProbe> =
            Arc::new(move |ip, _, _| !(flag.load(Ordering::Relaxed) && ip == "1.1.1.1"));
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert!(!addresses.is_empty());
        wait_until_idle(&manager);
        assert_eq!(
            manager.state.lock().unwrap().cache["alpha.example"].len(),
            2
        );

        fail_first.store(true, Ordering::Relaxed);
        let generation = manager.state.lock().unwrap().generation;
        for failure_number in 1..=3 {
            manager.refresh_verified_cache(generation, std::time::Instant::now());
            let state = manager.state.lock().unwrap();
            let first_pair = &state.probe_states[&PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into(),
            }];
            assert_eq!(first_pair.consecutive_failures, failure_number);
            if failure_number < MAX_CONSECUTIVE_FAILURES {
                assert!(first_pair.verified);
                assert_eq!(state.cache["alpha.example"].len(), 2);
            } else {
                assert!(!first_pair.verified);
                assert_eq!(state.cache["alpha.example"], vec!["8.8.8.8"]);
            }
            assert_eq!(state.probe_failures, u64::from(failure_number));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn auto_cache_total_failure_retains_last_known_good_and_counts_failures() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fail);
        let probe: Arc<PairProbe> = Arc::new(move |_, _, _| !flag.load(Ordering::Relaxed));
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        wait_until_idle(&manager);
        fail.store(true, Ordering::Relaxed);

        let generation = manager.state.lock().unwrap().generation;
        for failure_number in 1..=3 {
            manager.refresh_verified_cache(generation, std::time::Instant::now());
            let state = manager.state.lock().unwrap();
            assert_eq!(state.cache["alpha.example"], vec!["1.1.1.1"]);
            assert_eq!(state.probe_failures, u64::from(failure_number));
            let pair = &state.probe_states[&PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into(),
            }];
            assert_eq!(pair.consecutive_failures, failure_number);
            assert!(pair.verified, "a total outage must retain the LKG pair");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn request_path_retires_previously_verified_pair_after_three_failures() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, lease, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        wait_until_idle(&manager);

        let operation = Arc::new(DomainOperation::new());
        manager
            .state
            .lock()
            .unwrap()
            .operations
            .insert("alpha.example".into(), Arc::clone(&operation));

        for failure_number in 1..=3 {
            assert!(!manager.record_probe("alpha.example", "1.1.1.1", lease, &operation, false,));
            let state = manager.state.lock().unwrap();
            let pair = &state.probe_states[&PairKey {
                host: "alpha.example".into(),
                ip: "1.1.1.1".into(),
            }];
            assert_eq!(pair.consecutive_failures, failure_number);
            if failure_number < MAX_CONSECUTIVE_FAILURES {
                assert!(pair.verified);
                assert_eq!(state.cache["alpha.example"], vec!["1.1.1.1"]);
            } else {
                assert!(!pair.verified);
                assert!(!state.cache.contains_key("alpha.example"));
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn source_change_invalidates_generation_leases_and_base_cache() {
        let dir = temporary_directory();
        let source = dir.join(SOURCE_FILE);
        fs::write(&source, "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| true);
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, lease, ready) = manager.resolve_a("alpha.example", true);
        assert!(ready);
        assert_eq!(addresses, vec!["1.1.1.1"]);
        wait_until_idle(&manager);

        fs::write(&source, "8.8.8.8 alpha.example\n").unwrap();
        assert!(manager.reload(&dir, true).unwrap());
        assert!(!manager.lease_current(lease));
        assert_eq!(manager.status().cache_ipv4, 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_same_domain_requests_share_one_probe_operation() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let probe: Arc<PairProbe> = Arc::new(move |_, _, _| {
            seen.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(80));
            true
        });
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let mut requests = Vec::new();
        for _ in 0..12 {
            let manager = Arc::clone(&manager);
            requests.push(thread::spawn(move || {
                manager.resolve_a("alpha.example", true)
            }));
        }
        for request in requests {
            let (addresses, lease, ready) = request.join().unwrap();
            assert!(ready);
            assert_eq!(addresses, vec!["1.1.1.1"]);
            assert!(manager.lease_current(lease));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_panicking_pair_probe_releases_its_slot_and_finishes_singleflight() {
        let dir = temporary_directory();
        fs::write(dir.join(SOURCE_FILE), "1.1.1.1 alpha.example\n").unwrap();
        let probe: Arc<PairProbe> = Arc::new(|_, _, _| panic!("probe panic"));
        let manager = SmartHostsRuntime::new(probe);
        manager.reload(&dir, true).unwrap();
        let (addresses, _, ready) = manager.resolve_a("alpha.example", true);
        assert!(!ready);
        assert!(addresses.is_empty());
        wait_until_idle(&manager);
        assert_eq!(manager.active_probes.load(Ordering::Relaxed), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
