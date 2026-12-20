//! Independent Quad DoH transport for DNS names outside the published SRC.
//!
//! This module owns its endpoint configuration, bootstrap resolver, bootstrap
//! address cache, pinned HTTP clients and transport counters. DNS answer caching
//! belongs to the branch-aware DNS Runtime, not this transport. It never
//! reads or calls the ActiveDoH selector or its resolver/cache state.

use crate::bootstrap_resolver::BootstrapResolver;
use crate::doh_client;
use reqwest::Url;
use reqwest::blocking::{Client, Response};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_RESPONSE_BYTES: usize = 65_535;
const BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(300);
const BOOTSTRAP_CACHE_MAX_STALE: Duration = Duration::from_secs(6 * 60 * 60);
const BOOTSTRAP_CACHE_FILE: &str = "quad-doh-bootstrap-cache.json";
const MAX_BOOTSTRAP_CACHE_ENTRIES: usize = 256;
const MAX_HTTP_CLIENTS: usize = 32;
const QUAD_MAX_IN_FLIGHT: usize = 8;
const QUAD_MAX_QUEUED: usize = 32;
const QUAD_ADMISSION_MAX_WAIT: Duration = Duration::from_millis(50);
const QUAD_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
const QUAD_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(5);
const QUAD_LATENCY_BOUNDS_MS: [u64; 8] = [25, 50, 100, 200, 400, 800, 1600, 60_000];

#[derive(Default)]
struct QuadLatencyHistogram {
    buckets: [AtomicU64; 8],
    samples: AtomicU64,
}

impl QuadLatencyHistogram {
    fn record(&self, elapsed: Duration) {
        let bucket = QUAD_LATENCY_BOUNDS_MS
            .iter()
            .position(|bound| elapsed <= Duration::from_millis(*bound))
            .unwrap_or(QUAD_LATENCY_BOUNDS_MS.len() - 1);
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
                return QUAD_LATENCY_BOUNDS_MS[index];
            }
        }
        QUAD_LATENCY_BOUNDS_MS[QUAD_LATENCY_BOUNDS_MS.len() - 1]
    }

    fn status(&self) -> QuadLatencyStatus {
        QuadLatencyStatus {
            p50_ms: self.percentile_ms(50),
            p95_ms: self.percentile_ms(95),
            samples: self.samples.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct QuadLatencyStatus {
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub samples: u64,
}
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static NOT_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuadDohError {
    InvalidQuery,
    Bootstrap,
    Transport,
    Connection,
    ResponseRead,
    PeerMismatch,
    HttpStatus(u16),
    InvalidContentType,
    ResponseTooLarge,
    InvalidDnsResponse,
    Timeout,
    Cancelled,
}

struct Endpoint {
    url: Url,
    host: String,
    port: u16,
    literal_ip: Option<IpAddr>,
}

struct BootstrapCacheEntry {
    addresses: Vec<IpAddr>,
    fetched_at_unix: u64,
    expires: Instant,
    stale_until: Instant,
}

fn should_invalidate_bootstrap_cache(error: &QuadDohError) -> bool {
    matches!(error, QuadDohError::Connection | QuadDohError::PeerMismatch)
}

fn is_dns_message_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/dns-message")
}

fn peer_matches(peer: Option<SocketAddr>, expected_ip: IpAddr) -> bool {
    peer.map(|address| address.ip().to_canonical()) == Some(expected_ip.to_canonical())
}

fn validate_dns_body(query: &[u8], body: &[u8]) -> Result<(), QuadDohError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(QuadDohError::ResponseTooLarge);
    }
    if !doh_client::validate_dns_response(query, body) {
        return Err(QuadDohError::InvalidDnsResponse);
    }
    Ok(())
}

fn exchange_addresses_until<F>(
    addresses: &[IpAddr],
    deadline: Instant,
    shutdown: &AtomicBool,
    mut exchange: F,
) -> Result<Vec<u8>, QuadDohError>
where
    F: FnMut(IpAddr, Duration) -> Result<Vec<u8>, QuadDohError>,
{
    let mut last_error = QuadDohError::Transport;
    for (index, ip) in addresses.iter().enumerate() {
        if shutdown.load(Ordering::Acquire) {
            return Err(QuadDohError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(QuadDohError::Timeout);
        }
        // Divide the still-available shared budget among the addresses that
        // have not yet been attempted. A silent first peer must not consume
        // the entire deadline and prevent trying a healthy secondary address.
        let attempts_left = u32::try_from(addresses.len() - index)
            .unwrap_or(u32::MAX)
            .max(1);
        let attempt_budget = remaining / attempts_left;
        if attempt_budget.is_zero() {
            return Err(QuadDohError::Timeout);
        }
        match exchange(*ip, attempt_budget) {
            Ok(response) if Instant::now() < deadline => return Ok(response),
            Ok(_) => return Err(QuadDohError::Timeout),
            Err(error) => {
                last_error = error;
                if Instant::now() >= deadline {
                    return Err(QuadDohError::Timeout);
                }
            }
        }
    }
    Err(last_error)
}

#[derive(Clone, Copy)]
enum CircuitMode {
    Closed,
    Open { retry_at: Instant },
    HalfOpen,
}

struct CircuitState {
    mode: CircuitMode,
    consecutive_failures: u32,
    open_transitions: u64,
    half_open_transitions: u64,
    close_transitions: u64,
    epoch: u64,
}

struct QuadCircuitBreaker {
    state: Mutex<CircuitState>,
    failure_threshold: u32,
    cooldown: Duration,
}

impl QuadCircuitBreaker {
    fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            state: Mutex::new(CircuitState {
                mode: CircuitMode::Closed,
                consecutive_failures: 0,
                open_transitions: 0,
                half_open_transitions: 0,
                close_transitions: 0,
                epoch: 0,
            }),
            failure_threshold: failure_threshold.max(1),
            cooldown,
        }
    }

    fn try_acquire(&self, now: Instant) -> Option<QuadCircuitPermit<'_>> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let half_open = match state.mode {
            CircuitMode::Closed => false,
            CircuitMode::Open { retry_at } if now < retry_at => return None,
            CircuitMode::Open { .. } => {
                state.mode = CircuitMode::HalfOpen;
                state.half_open_transitions = state.half_open_transitions.saturating_add(1);
                state.epoch = state.epoch.wrapping_add(1);
                true
            }
            CircuitMode::HalfOpen => return None,
        };
        Some(QuadCircuitPermit {
            breaker: self,
            epoch: state.epoch,
            half_open,
            completed: false,
        })
    }

    fn status(&self, now: Instant) -> QuadCircuitStatus {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (mode, retry_in_ms) = match state.mode {
            CircuitMode::Closed => ("closed", 0),
            CircuitMode::Open { retry_at } => (
                "open",
                retry_at
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(u64::MAX as u128) as u64,
            ),
            CircuitMode::HalfOpen => ("half_open", 0),
        };
        QuadCircuitStatus {
            mode,
            consecutive_failures: state.consecutive_failures,
            retry_in_ms,
            open_transitions: state.open_transitions,
            half_open_transitions: state.half_open_transitions,
            close_transitions: state.close_transitions,
        }
    }
}

pub(crate) struct QuadCircuitPermit<'a> {
    breaker: &'a QuadCircuitBreaker,
    epoch: u64,
    half_open: bool,
    completed: bool,
}

impl QuadCircuitPermit<'_> {
    pub(crate) fn finish(&mut self, success: bool, count_failure: bool, now: Instant) {
        let mut state = self.breaker.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.epoch != self.epoch {
            self.completed = true;
            return;
        }

        if self.half_open {
            if success {
                state.mode = CircuitMode::Closed;
                state.close_transitions = state.close_transitions.saturating_add(1);
                state.consecutive_failures = 0;
            } else {
                state.mode = CircuitMode::Open {
                    retry_at: now + self.breaker.cooldown,
                };
                state.open_transitions = state.open_transitions.saturating_add(1);
                state.consecutive_failures = if count_failure {
                    self.breaker.failure_threshold
                } else {
                    0
                };
            }
            state.epoch = state.epoch.wrapping_add(1);
        } else if matches!(state.mode, CircuitMode::Closed) {
            if success {
                state.consecutive_failures = 0;
            } else if count_failure {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                if state.consecutive_failures >= self.breaker.failure_threshold {
                    state.mode = CircuitMode::Open {
                        retry_at: now + self.breaker.cooldown,
                    };
                    state.open_transitions = state.open_transitions.saturating_add(1);
                    state.epoch = state.epoch.wrapping_add(1);
                }
            }
        }
        self.completed = true;
    }
}

impl Drop for QuadCircuitPermit<'_> {
    fn drop(&mut self) {
        if self.completed || !self.half_open {
            return;
        }
        let mut state = self.breaker.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.epoch == self.epoch && matches!(state.mode, CircuitMode::HalfOpen) {
            state.mode = CircuitMode::Open {
                retry_at: Instant::now() + self.breaker.cooldown,
            };
            state.open_transitions = state.open_transitions.saturating_add(1);
            state.epoch = state.epoch.wrapping_add(1);
        }
    }
}

struct QuadBulkheadState {
    active: usize,
    waiters: VecDeque<u64>,
    next_waiter_id: u64,
    rejected: u64,
    queue_timeouts: u64,
    queue_wait_samples: u64,
    queue_wait_total_micros: u64,
    queue_wait_max_micros: u64,
}

struct QuadBulkhead {
    limit: usize,
    max_waiters: usize,
    max_wait: Duration,
    state: Mutex<QuadBulkheadState>,
    available: Condvar,
}

impl QuadBulkhead {
    fn new(limit: usize, max_waiters: usize, max_wait: Duration) -> Self {
        Self {
            limit: limit.max(1),
            max_waiters,
            max_wait,
            state: Mutex::new(QuadBulkheadState {
                active: 0,
                waiters: VecDeque::new(),
                next_waiter_id: 1,
                rejected: 0,
                queue_timeouts: 0,
                queue_wait_samples: 0,
                queue_wait_total_micros: 0,
                queue_wait_max_micros: 0,
            }),
            available: Condvar::new(),
        }
    }

    fn record_queue_wait(state: &mut QuadBulkheadState, started: Instant) {
        let elapsed = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.queue_wait_samples = state.queue_wait_samples.saturating_add(1);
        state.queue_wait_total_micros = state.queue_wait_total_micros.saturating_add(elapsed);
        state.queue_wait_max_micros = state.queue_wait_max_micros.max(elapsed);
    }

    fn remove_waiter(state: &mut QuadBulkheadState, waiter_id: u64) -> bool {
        let Some(position) = state
            .waiters
            .iter()
            .position(|candidate| *candidate == waiter_id)
        else {
            return false;
        };
        state.waiters.remove(position);
        position == 0
    }

    #[cfg(test)]
    fn try_acquire(self: &Arc<Self>) -> Option<QuadBulkheadPermit> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.active >= self.limit || !state.waiters.is_empty() {
            state.rejected = state.rejected.saturating_add(1);
            return None;
        }
        state.active += 1;
        Some(QuadBulkheadPermit {
            bulkhead: Arc::clone(self),
        })
    }

    fn acquire_until(
        self: &Arc<Self>,
        deadline: Instant,
        shutdown: Option<&AtomicBool>,
    ) -> Option<QuadBulkheadPermit> {
        let started = Instant::now();
        let wait_deadline = (started + self.max_wait).min(deadline);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if started >= deadline {
            state.rejected = state.rejected.saturating_add(1);
            return None;
        }
        if state.waiters.is_empty() && state.active < self.limit {
            state.active += 1;
            return Some(QuadBulkheadPermit {
                bulkhead: Arc::clone(self),
            });
        }
        if self.max_waiters == 0 || state.waiters.len() >= self.max_waiters {
            state.rejected = state.rejected.saturating_add(1);
            return None;
        }

        let waiter_id = state.next_waiter_id;
        state.next_waiter_id = state.next_waiter_id.wrapping_add(1).max(1);
        state.waiters.push_back(waiter_id);

        loop {
            if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                let was_front = Self::remove_waiter(&mut state, waiter_id);
                Self::record_queue_wait(&mut state, started);
                drop(state);
                if was_front {
                    self.available.notify_all();
                }
                return None;
            }

            if Instant::now() >= wait_deadline {
                let was_front = Self::remove_waiter(&mut state, waiter_id);
                state.rejected = state.rejected.saturating_add(1);
                state.queue_timeouts = state.queue_timeouts.saturating_add(1);
                Self::record_queue_wait(&mut state, started);
                drop(state);
                if was_front {
                    self.available.notify_all();
                }
                return None;
            }

            if state.waiters.front() == Some(&waiter_id) && state.active < self.limit {
                state.waiters.pop_front();
                state.active += 1;
                Self::record_queue_wait(&mut state, started);
                drop(state);
                self.available.notify_all();
                return Some(QuadBulkheadPermit {
                    bulkhead: Arc::clone(self),
                });
            }

            let remaining = wait_deadline.saturating_duration_since(Instant::now());
            let poll_interval = if shutdown.is_some() {
                remaining.min(Duration::from_millis(10))
            } else {
                remaining
            };
            let (next_state, _) = self
                .available
                .wait_timeout(state, poll_interval)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next_state;
        }
    }

    fn status(&self) -> QuadBulkheadStatus {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        QuadBulkheadStatus {
            limit: self.limit,
            active: state.active,
            queued: state.waiters.len(),
            rejected: state.rejected,
            queue_timeouts: state.queue_timeouts,
            queue_wait_samples: state.queue_wait_samples,
            queue_wait_total_ms: state.queue_wait_total_micros / 1_000,
            queue_wait_max_ms: state.queue_wait_max_micros / 1_000,
        }
    }
}

pub(crate) struct QuadBulkheadPermit {
    bulkhead: Arc<QuadBulkhead>,
}

impl Drop for QuadBulkheadPermit {
    fn drop(&mut self) {
        let mut state = self
            .bulkhead
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = state.active.saturating_sub(1);
        drop(state);
        self.bulkhead.available.notify_all();
    }
}

pub(crate) struct QuadBulkheadStatus {
    pub limit: usize,
    pub active: usize,
    pub queued: usize,
    pub rejected: u64,
    pub queue_timeouts: u64,
    pub queue_wait_samples: u64,
    pub queue_wait_total_ms: u64,
    pub queue_wait_max_ms: u64,
}

pub(crate) struct QuadCircuitStatus {
    pub mode: &'static str,
    pub consecutive_failures: u32,
    pub retry_in_ms: u64,
    pub open_transitions: u64,
    pub half_open_transitions: u64,
    pub close_transitions: u64,
}

pub(crate) struct QuadDohRequestPermit<'a> {
    bulkhead: QuadBulkheadPermit,
    circuit: QuadCircuitPermit<'a>,
}

impl<'a> QuadDohRequestPermit<'a> {
    pub(crate) fn into_parts(self) -> (QuadBulkheadPermit, QuadCircuitPermit<'a>) {
        (self.bulkhead, self.circuit)
    }
}

pub struct QuadDohRuntime {
    endpoint: Endpoint,
    bootstrap: BootstrapResolver,
    bootstrap_cache: Mutex<HashMap<String, BootstrapCacheEntry>>,
    bootstrap_cache_path: Mutex<Option<PathBuf>>,
    clients: Mutex<HashMap<IpAddr, Arc<Client>>>,
    timeout: Duration,
    bulkhead: Arc<QuadBulkhead>,
    circuit_breaker: QuadCircuitBreaker,
    generation: u64,
    requests: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    latency: QuadLatencyHistogram,
    available: std::sync::atomic::AtomicBool,
    last_error: Mutex<Option<QuadDohError>>,
}

impl QuadDohRuntime {
    pub fn new(
        url: &str,
        bootstrap_resolvers: Vec<SocketAddr>,
        timeout: Duration,
    ) -> Result<Self, String> {
        if timeout.is_zero() {
            return Err("Quad DoH timeout must be non-zero".into());
        }
        let url = Url::parse(url).map_err(|_| "invalid Quad DoH URL".to_string())?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err("Quad DoH URL must be an HTTPS URL without userinfo or fragment".into());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "Quad DoH URL has no hostname".to_string())?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "Quad DoH URL has no port".to_string())?;
        let literal_ip = host.parse::<IpAddr>().ok();
        let bootstrap = BootstrapResolver::new(bootstrap_resolvers, timeout)
            .map_err(|error| format!("invalid Quad DoH bootstrap resolver: {error:?}"))?;
        Ok(Self {
            endpoint: Endpoint {
                url,
                host,
                port,
                literal_ip,
            },
            bootstrap,
            bootstrap_cache: Mutex::new(HashMap::new()),
            bootstrap_cache_path: Mutex::new(None),
            clients: Mutex::new(HashMap::new()),
            timeout,
            bulkhead: Arc::new(QuadBulkhead::new(
                QUAD_MAX_IN_FLIGHT,
                QUAD_MAX_QUEUED,
                QUAD_ADMISSION_MAX_WAIT,
            )),
            circuit_breaker: QuadCircuitBreaker::new(
                QUAD_CIRCUIT_FAILURE_THRESHOLD,
                QUAD_CIRCUIT_COOLDOWN,
            ),
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            requests: AtomicU64::new(0),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            latency: QuadLatencyHistogram::default(),
            available: std::sync::atomic::AtomicBool::new(false),
            last_error: Mutex::new(None),
        })
    }

    /// Configure the private, endpoint-bound on-disk bootstrap cache.
    /// Invalid or stale files are ignored; they never prevent DNS startup.
    pub(crate) fn configure_bootstrap_cache(&self, data_dir: &Path) {
        let path = data_dir.join(BOOTSTRAP_CACHE_FILE);
        *self
            .bootstrap_cache_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(path.clone());

        match self.load_persisted_bootstrap_cache(&path) {
            Ok(Some(entry)) => {
                self.bootstrap_cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(self.endpoint.host.clone(), entry);
            }
            Ok(None) => {}
            Err(error) => crate::logging::emit(
                "WARN",
                format_args!("Ignoring Quad bootstrap cache file: {error}"),
            ),
        }
    }

    fn load_persisted_bootstrap_cache(
        &self,
        path: &Path,
    ) -> Result<Option<BootstrapCacheEntry>, String> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot inspect cache: {error}")),
        };
        if !metadata.file_type().is_file() {
            return Err("cache path is not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("cache permissions are broader than 0600".into());
            }
        }

        let bytes = fs::read(path).map_err(|error| format!("cannot read cache: {error}"))?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|error| format!("invalid JSON: {error}"))?;
        if value.get("version").and_then(serde_json::Value::as_u64) != Some(1)
            || value.get("endpoint").and_then(serde_json::Value::as_str)
                != Some(self.endpoint.url.as_str())
        {
            return Err("cache version or endpoint identity does not match".into());
        }
        let fetched_at_unix = value
            .get("fetched_at_unix")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "cache timestamp is missing".to_string())?;
        let addresses = value
            .get("addresses")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "cache addresses are missing".to_string())?
            .iter()
            .filter_map(serde_json::Value::as_str)
            .filter_map(|value| value.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .collect::<Vec<_>>();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let age = now_unix.saturating_sub(fetched_at_unix);
        if addresses.is_empty() || age > BOOTSTRAP_CACHE_MAX_STALE.as_secs() {
            return Ok(None);
        }
        let now = Instant::now();
        let remaining_fresh = BOOTSTRAP_CACHE_TTL.saturating_sub(Duration::from_secs(age));
        Ok(Some(BootstrapCacheEntry {
            addresses,
            fetched_at_unix,
            expires: now + remaining_fresh,
            stale_until: now + BOOTSTRAP_CACHE_MAX_STALE.saturating_sub(Duration::from_secs(age)),
        }))
    }

    fn persist_bootstrap_cache(&self, entry: &BootstrapCacheEntry) {
        let path = self
            .bootstrap_cache_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(path) = path else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        let value = serde_json::json!({
            "version": 1,
            "endpoint": self.endpoint.url.as_str(),
            "fetched_at_unix": entry.fetched_at_unix,
            "addresses": entry.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return;
        };
        let temporary = parent.join(format!(
            ".{BOOTSTRAP_CACHE_FILE}.tmp-{}-{}",
            std::process::id(),
            self.generation
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let write_result = (|| -> std::io::Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temporary);
            crate::logging::emit(
                "WARN",
                format_args!("Could not persist Quad bootstrap cache: {error}"),
            );
        }
    }

    fn invalidate_bootstrap_address(&self, ip: IpAddr) {
        let updated = {
            let mut cache = self
                .bootstrap_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = cache.get_mut(&self.endpoint.host) else {
                return;
            };
            entry
                .addresses
                .retain(|address| address.to_canonical() != ip.to_canonical());
            if entry.addresses.is_empty() {
                cache.remove(&self.endpoint.host);
                None
            } else {
                Some(BootstrapCacheEntry {
                    addresses: entry.addresses.clone(),
                    fetched_at_unix: entry.fetched_at_unix,
                    expires: entry.expires,
                    stale_until: entry.stale_until,
                })
            }
        };
        if let Some(entry) = updated {
            self.persist_bootstrap_cache(&entry);
        } else if let Some(path) = self
            .bootstrap_cache_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            let _ = fs::remove_file(path);
        }
    }

    #[cfg(test)]
    pub(crate) fn try_acquire_request(&self) -> Option<QuadDohRequestPermit<'_>> {
        let circuit = self.circuit_breaker.try_acquire(Instant::now())?;
        let bulkhead = self.bulkhead.try_acquire()?;
        Some(QuadDohRequestPermit { bulkhead, circuit })
    }

    pub(crate) fn try_acquire_request_until(
        &self,
        deadline: Instant,
        shutdown: Option<&AtomicBool>,
    ) -> Option<QuadDohRequestPermit<'_>> {
        let circuit = self.circuit_breaker.try_acquire(Instant::now())?;
        let bulkhead = self.bulkhead.acquire_until(deadline, shutdown)?;
        Some(QuadDohRequestPermit { bulkhead, circuit })
    }

    pub(crate) fn bulkhead_status(&self) -> QuadBulkheadStatus {
        self.bulkhead.status()
    }

    pub(crate) fn circuit_status(&self) -> QuadCircuitStatus {
        self.circuit_breaker.status(Instant::now())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn endpoint_host(&self) -> &str {
        &self.endpoint.host
    }

    pub fn timeout_seconds(&self) -> u64 {
        self.timeout.as_secs()
    }

    pub fn bootstrap_cache_entries(&self) -> usize {
        self.bootstrap_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn counters(&self) -> (u64, u64, u64) {
        (
            self.requests.load(Ordering::Relaxed),
            self.successes.load(Ordering::Relaxed),
            self.failures.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn latency_status(&self) -> QuadLatencyStatus {
        self.latency.status()
    }

    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::Acquire)
    }

    pub fn last_error(&self) -> Option<QuadDohError> {
        self.last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn resolve_bootstrap(
        &self,
        shutdown: &AtomicBool,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, QuadDohError> {
        if Instant::now() >= deadline {
            return Err(QuadDohError::Timeout);
        }
        if let Some(ip) = self.endpoint.literal_ip {
            return Ok(vec![ip]);
        }
        let now = Instant::now();
        let stale_entry = {
            let mut cache = self
                .bootstrap_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.retain(|_, entry| entry.stale_until > now);
            if let Some(entry) = cache.get(&self.endpoint.host) {
                if entry.expires > now {
                    return Ok(entry.addresses.clone());
                }
                Some(BootstrapCacheEntry {
                    addresses: entry.addresses.clone(),
                    fetched_at_unix: entry.fetched_at_unix,
                    expires: entry.expires,
                    stale_until: entry.stale_until,
                })
            } else {
                None
            }
        };

        let resolution =
            self.bootstrap
                .resolve_detailed_until_deadline(&self.endpoint.host, shutdown, deadline);
        let addresses = match resolution {
            Ok(resolution) if !resolution.addresses.is_empty() => resolution.addresses,
            Ok(_) => {
                return stale_entry
                    .filter(|entry| entry.stale_until > Instant::now())
                    .map(|entry| entry.addresses)
                    .ok_or(QuadDohError::Bootstrap);
            }
            Err(crate::bootstrap_resolver::BootstrapError::Cancelled) => {
                return Err(QuadDohError::Cancelled);
            }
            Err(crate::bootstrap_resolver::BootstrapError::Timeout) => {
                if let Some(entry) = stale_entry.filter(|entry| entry.stale_until > Instant::now())
                {
                    return Ok(entry.addresses);
                }
                return Err(QuadDohError::Timeout);
            }
            Err(_) => {
                if let Some(entry) = stale_entry.filter(|entry| entry.stale_until > Instant::now())
                {
                    return Ok(entry.addresses);
                }
                return Err(QuadDohError::Bootstrap);
            }
        };
        if Instant::now() >= deadline {
            return Err(QuadDohError::Timeout);
        }
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let now = Instant::now();
        let entry = BootstrapCacheEntry {
            addresses: addresses.clone(),
            fetched_at_unix: now_unix,
            expires: now + BOOTSTRAP_CACHE_TTL,
            stale_until: now + BOOTSTRAP_CACHE_MAX_STALE,
        };
        let mut cache = self
            .bootstrap_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() >= MAX_BOOTSTRAP_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(
            self.endpoint.host.clone(),
            BootstrapCacheEntry {
                addresses: entry.addresses.clone(),
                fetched_at_unix: entry.fetched_at_unix,
                expires: entry.expires,
                stale_until: entry.stale_until,
            },
        );
        drop(cache);
        self.persist_bootstrap_cache(&entry);
        Ok(addresses)
    }

    fn build_client_for_ip(
        &self,
        ip: IpAddr,
        extra_root: Option<reqwest::Certificate>,
    ) -> Result<Client, QuadDohError> {
        let ip = ip.to_canonical();
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(self.timeout)
            .timeout(self.timeout)
            .resolve_to_addrs(
                &self.endpoint.host,
                &[SocketAddr::new(ip, self.endpoint.port)],
            )
            .pool_idle_timeout(Some(Duration::from_secs(10)))
            .pool_max_idle_per_host(1);
        if let Some(root) = extra_root {
            builder = builder.add_root_certificate(root);
        }
        builder.build().map_err(|_| QuadDohError::Transport)
    }

    fn client_for_ip(&self, ip: IpAddr) -> Result<Arc<Client>, QuadDohError> {
        let ip = ip.to_canonical();
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(client) = clients.get(&ip) {
            return Ok(Arc::clone(client));
        }
        if clients.len() >= MAX_HTTP_CLIENTS {
            clients.clear();
        }
        let client = Arc::new(self.build_client_for_ip(ip, None)?);
        clients.insert(ip, Arc::clone(&client));
        Ok(client)
    }

    fn validate_http_response(
        &self,
        response: &mut Response,
        expected_ip: IpAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, QuadDohError> {
        if !peer_matches(response.remote_addr(), expected_ip) {
            return Err(QuadDohError::PeerMismatch);
        }
        let status = response.status().as_u16();
        if status != 200 {
            return Err(QuadDohError::HttpStatus(status));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !is_dns_message_content_type(content_type) {
            return Err(QuadDohError::InvalidContentType);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(QuadDohError::ResponseTooLarge);
        }
        let mut body = Vec::new();
        response
            .by_ref()
            .take(MAX_RESPONSE_BYTES.saturating_add(1) as u64)
            .read_to_end(&mut body)
            .map_err(|_| QuadDohError::ResponseRead)?;
        validate_dns_body(query, &body)?;
        Ok(body)
    }

    fn exchange(
        &self,
        ip: IpAddr,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, QuadDohError> {
        let client = self.client_for_ip(ip)?;
        let mut response = client
            .post(self.endpoint.url.clone())
            .timeout(timeout)
            .header(reqwest::header::ACCEPT, "application/dns-message")
            .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
            .body(query.to_vec())
            .send()
            .map_err(|error| {
                if error.is_timeout() {
                    QuadDohError::Timeout
                } else if error.is_connect() {
                    QuadDohError::Connection
                } else {
                    QuadDohError::Transport
                }
            })?;
        self.validate_http_response(&mut response, ip, query)
    }

    #[cfg(test)]
    pub fn resolve_query(
        &self,
        query: &[u8],
        shutdown: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, QuadDohError> {
        self.resolve_query_until(query, shutdown, Instant::now() + self.timeout)
    }

    pub(crate) fn resolve_query_until(
        &self,
        query: &[u8],
        shutdown: Option<&AtomicBool>,
        deadline: Instant,
    ) -> Result<Vec<u8>, QuadDohError> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let shutdown = shutdown.unwrap_or(&NOT_SHUTTING_DOWN);
        if shutdown.load(Ordering::Acquire) {
            self.failures.fetch_add(1, Ordering::Relaxed);
            self.available.store(false, Ordering::Release);
            *self
                .last_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(QuadDohError::Cancelled);
            return Err(QuadDohError::Cancelled);
        }
        if doh_client::validate_dns_query(query, self.timeout).is_err() {
            self.failures.fetch_add(1, Ordering::Relaxed);
            self.available.store(false, Ordering::Release);
            *self
                .last_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some(QuadDohError::InvalidQuery);
            return Err(QuadDohError::InvalidQuery);
        }
        let started = Instant::now();
        let transport_deadline = (started + self.timeout).min(deadline);
        let result = (|| {
            if Instant::now() >= transport_deadline {
                return Err(QuadDohError::Timeout);
            }
            let addresses = self.resolve_bootstrap(shutdown, transport_deadline)?;
            if Instant::now() >= transport_deadline {
                return Err(QuadDohError::Timeout);
            }
            exchange_addresses_until(&addresses, transport_deadline, shutdown, |ip, remaining| {
                let result = self.exchange(ip, query, remaining);
                if let Err(error) = &result
                    && should_invalidate_bootstrap_cache(error)
                {
                    self.clients
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .remove(&ip.to_canonical());
                    self.invalidate_bootstrap_address(ip);
                }
                result
            })
        })();

        self.latency.record(started.elapsed());
        match result {
            Ok(response) => {
                self.available.store(true, Ordering::Release);
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                self.successes.fetch_add(1, Ordering::Relaxed);
                Ok(response)
            }
            Err(error) => {
                self.available.store(false, Ordering::Release);
                // Address-level invalidation happens at the failing peer. A
                // later HTTP/DNS/response error must not evict other addresses.
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.clone());
                self.failures.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1,
        ]
    }

    #[test]
    fn bootstrap_cache_invalidation_is_limited_to_address_identity_failures() {
        assert!(should_invalidate_bootstrap_cache(&QuadDohError::Connection));
        assert!(should_invalidate_bootstrap_cache(
            &QuadDohError::PeerMismatch
        ));
        assert!(!should_invalidate_bootstrap_cache(&QuadDohError::Timeout));
        assert!(!should_invalidate_bootstrap_cache(&QuadDohError::Transport));
        assert!(!should_invalidate_bootstrap_cache(
            &QuadDohError::ResponseRead
        ));
        assert!(!should_invalidate_bootstrap_cache(
            &QuadDohError::HttpStatus(503)
        ));
        assert!(!should_invalidate_bootstrap_cache(
            &QuadDohError::InvalidContentType
        ));
        assert!(!should_invalidate_bootstrap_cache(
            &QuadDohError::InvalidDnsResponse
        ));
        assert!(!should_invalidate_bootstrap_cache(
            &QuadDohError::ResponseTooLarge
        ));
    }

    #[test]
    fn bootstrap_cache_persists_with_endpoint_binding_and_private_permissions() {
        let directory = std::env::temp_dir().join(format!(
            "quad-bootstrap-cache-test-{}-{}",
            std::process::id(),
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).unwrap();
        let runtime = test_runtime(443);
        runtime.configure_bootstrap_cache(&directory);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let entry = BootstrapCacheEntry {
            addresses: vec![
                "9.9.9.9".parse().unwrap(),
                "149.112.112.112".parse().unwrap(),
            ],
            fetched_at_unix: now_unix,
            expires: Instant::now() + BOOTSTRAP_CACHE_TTL,
            stale_until: Instant::now() + BOOTSTRAP_CACHE_MAX_STALE,
        };
        runtime.persist_bootstrap_cache(&entry);

        let path = directory.join(BOOTSTRAP_CACHE_FILE);
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let restored = test_runtime(443);
        restored.configure_bootstrap_cache(&directory);
        let cache = restored
            .bootstrap_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let restored_entry = cache.get("doh.test").expect("persisted cache must load");
        assert_eq!(restored_entry.addresses, entry.addresses);
        assert!(restored_entry.expires > Instant::now());
        assert!(restored_entry.stale_until > restored_entry.expires);

        drop(cache);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn validates_http_peer_content_type_and_dns_wire_response() {
        let expected_ip = "9.9.9.9".parse::<IpAddr>().unwrap();
        assert!(peer_matches(
            Some(SocketAddr::new(expected_ip, 443)),
            expected_ip
        ));
        assert!(!peer_matches(
            Some("1.1.1.1:443".parse().unwrap()),
            expected_ip
        ));
        assert!(!peer_matches(None, expected_ip));

        assert!(is_dns_message_content_type("application/dns-message"));
        assert!(is_dns_message_content_type(
            "Application/DNS-Message; charset=binary"
        ));
        assert!(!is_dns_message_content_type("text/plain"));

        let query = query();
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[9, 9, 9, 9]);
        assert_eq!(validate_dns_body(&query, &response), Ok(()));

        let mut wrong_id = response.clone();
        wrong_id[0] ^= 0xff;
        assert_eq!(
            validate_dns_body(&query, &wrong_id),
            Err(QuadDohError::InvalidDnsResponse)
        );
        assert_eq!(
            validate_dns_body(&query, &vec![0; MAX_RESPONSE_BYTES + 1]),
            Err(QuadDohError::ResponseTooLarge)
        );
    }

    fn mock_http_response(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let content_type = content_type.to_owned();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }

            let reason = if status == 200 {
                "OK"
            } else {
                "Service Unavailable"
            };
            let headers = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
        });

        let client = Client::builder().no_proxy().build().unwrap();
        let response = client
            .post(format!("http://{address}/dns-query"))
            .body("query")
            .send()
            .unwrap();
        server.join().unwrap();
        response
    }

    fn valid_response(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[9, 9, 9, 9]);
        response
    }

    #[test]
    fn bulkhead_queue_waits_for_capacity_and_obeys_the_original_deadline() {
        let bulkhead = Arc::new(QuadBulkhead::new(1, 1, Duration::from_millis(100)));
        let first = bulkhead
            .try_acquire()
            .expect("first slot must be available");
        let waiter_bulkhead = Arc::clone(&bulkhead);
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            let permit =
                waiter_bulkhead.acquire_until(Instant::now() + Duration::from_millis(250), None);
            (permit, started.elapsed())
        });

        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(bulkhead.status().queued, 1);
        drop(first);

        let (permit, waited) = waiter.join().unwrap();
        assert!(
            permit.is_some(),
            "queued request should receive the released slot"
        );
        assert!(waited >= Duration::from_millis(10));
        drop(permit);

        let status = bulkhead.status();
        assert_eq!(status.active, 0);
        assert_eq!(status.queued, 0);
        assert_eq!(status.queue_wait_samples, 1);
        assert_eq!(status.queue_timeouts, 0);
    }

    #[test]
    fn bulkhead_queue_is_bounded_by_deadline_and_shutdown() {
        let bulkhead = Arc::new(QuadBulkhead::new(1, 1, Duration::from_millis(150)));
        let first = bulkhead
            .try_acquire()
            .expect("first slot must be available");

        let started = Instant::now();
        assert!(
            bulkhead
                .acquire_until(Instant::now() + Duration::from_millis(25), None)
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(bulkhead.status().queue_timeouts, 1);
        assert_eq!(bulkhead.status().queued, 0);

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_signal = Arc::clone(&shutdown);
        let signal = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            shutdown_signal.store(true, Ordering::Release);
        });
        assert!(
            bulkhead
                .acquire_until(Instant::now() + Duration::from_millis(500), Some(&shutdown))
                .is_none()
        );
        signal.join().unwrap();
        assert_eq!(bulkhead.status().queued, 0);
        assert_eq!(bulkhead.status().queue_timeouts, 1);
        assert_eq!(bulkhead.status().rejected, 1);
        drop(first);
    }

    #[test]
    fn bulkhead_queue_is_fifo_and_rejects_beyond_its_waiter_cap() {
        use std::sync::mpsc;

        let bulkhead = Arc::new(QuadBulkhead::new(1, 2, Duration::from_millis(200)));
        let first = bulkhead
            .try_acquire()
            .expect("first slot must be available");
        let (order_tx, order_rx) = mpsc::channel();

        let (release_first_tx, release_first_rx) = mpsc::channel();
        let first_waiter_bulkhead = Arc::clone(&bulkhead);
        let first_order = order_tx.clone();
        let first_waiter = std::thread::spawn(move || {
            let permit = first_waiter_bulkhead
                .acquire_until(Instant::now() + Duration::from_millis(500), None)
                .expect("first queued request should be admitted");
            first_order.send(1).unwrap();
            release_first_rx.recv().unwrap();
            drop(permit);
        });

        for _ in 0..100 {
            if bulkhead.status().queued == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(bulkhead.status().queued, 1);

        let (release_second_tx, release_second_rx) = mpsc::channel();
        let second_waiter_bulkhead = Arc::clone(&bulkhead);
        let second_waiter = std::thread::spawn(move || {
            let permit = second_waiter_bulkhead
                .acquire_until(Instant::now() + Duration::from_millis(500), None)
                .expect("second queued request should be admitted");
            order_tx.send(2).unwrap();
            release_second_rx.recv().unwrap();
            drop(permit);
        });

        for _ in 0..100 {
            if bulkhead.status().queued == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(bulkhead.status().queued, 2);
        assert!(
            bulkhead
                .acquire_until(Instant::now() + Duration::from_millis(500), None)
                .is_none(),
            "a third waiter must be rejected when the bounded queue is full"
        );

        drop(first);
        assert_eq!(
            order_rx.recv_timeout(Duration::from_millis(100)).unwrap(),
            1,
            "the first queued request must be served first"
        );
        release_first_tx.send(()).unwrap();
        assert_eq!(
            order_rx.recv_timeout(Duration::from_millis(100)).unwrap(),
            2,
            "the second queued request must follow the first"
        );
        release_second_tx.send(()).unwrap();
        first_waiter.join().unwrap();
        second_waiter.join().unwrap();

        let status = bulkhead.status();
        assert_eq!(status.active, 0);
        assert_eq!(status.queued, 0);
        assert_eq!(status.rejected, 1);
        assert_eq!(status.queue_wait_samples, 2);
    }

    fn run_bulkhead_burst(
        bulkhead: Arc<QuadBulkhead>,
        requests: usize,
        service_time: Duration,
    ) -> (usize, u64, usize, u64, u64) {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        let barrier = Arc::new(Barrier::new(requests + 1));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::with_capacity(requests);
        for _ in 0..requests {
            let bulkhead = Arc::clone(&bulkhead);
            let barrier = Arc::clone(&barrier);
            let max_active = Arc::clone(&max_active);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                let started = Instant::now();
                let permit = bulkhead.acquire_until(Instant::now() + Duration::from_secs(2), None);
                let Some(permit) = permit else {
                    return None;
                };
                max_active.fetch_max(bulkhead.status().active, Ordering::Relaxed);
                std::thread::sleep(service_time);
                let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                drop(permit);
                Some(elapsed_ms)
            }));
        }
        barrier.wait();
        let mut latencies = workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        latencies.sort_unstable();
        let status = bulkhead.status();
        let p50 = latencies
            .get(latencies.len().saturating_sub(1) / 2)
            .copied()
            .unwrap_or_default();
        let p95 = latencies
            .get(((latencies.len() * 95).div_ceil(100)).saturating_sub(1))
            .copied()
            .unwrap_or_default();
        (
            latencies.len(),
            status.rejected,
            max_active.load(Ordering::Relaxed),
            p50,
            p95,
        )
    }

    #[test]
    fn bounded_bulkhead_queue_reduces_burst_rejections_without_exceeding_capacity() {
        let immediate = run_bulkhead_burst(
            Arc::new(QuadBulkhead::new(8, 0, Duration::ZERO)),
            30,
            Duration::from_millis(60),
        );
        let queued = run_bulkhead_burst(
            Arc::new(QuadBulkhead::new(8, 32, Duration::from_millis(150))),
            30,
            Duration::from_millis(60),
        );

        assert!(immediate.0 > 0);
        assert!(queued.0 > immediate.0);
        assert_eq!(immediate.0 + immediate.1 as usize, 30);
        assert_eq!(queued.0 + queued.1 as usize, 30);
        assert!(immediate.2 <= 8);
        assert!(queued.2 <= 8);
        assert!(queued.4 <= 250);
        assert!(queued.1 < immediate.1);

        eprintln!(
            "Quad admission burst (30 unique requests, simulated 60ms RTT): immediate success={} reject={} p50={}ms p95={}ms max_in_flight={}; bounded-queue success={} reject={} p50={}ms p95={}ms max_in_flight={}",
            immediate.0,
            immediate.1,
            immediate.3,
            immediate.4,
            immediate.2,
            queued.0,
            queued.1,
            queued.3,
            queued.4,
            queued.2,
        );
    }

    fn query_for_name(name: &str, identifier: u16) -> Vec<u8> {
        let mut packet = Vec::with_capacity(name.len() + 18);
        packet.extend_from_slice(&identifier.to_be_bytes());
        packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0, 1, 0, 1]);
        packet
    }

    #[test]
    #[ignore = "requires outbound HTTPS connectivity to the real Quad9 service"]
    fn quad9_live_burst_benchmark_compares_immediate_and_bounded_admission() {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        fn run_burst(
            runtime: Arc<QuadDohRuntime>,
            gate: Arc<QuadBulkhead>,
            run_id: u16,
        ) -> (usize, usize, usize, usize, u64, u64, u64, u64, u64, u64) {
            let requests = 30;
            let barrier = Arc::new(Barrier::new(requests + 1));
            let max_active = Arc::new(AtomicUsize::new(0));
            let mut workers = Vec::with_capacity(requests);
            for index in 0..requests {
                let runtime = Arc::clone(&runtime);
                let gate = Arc::clone(&gate);
                let barrier = Arc::clone(&barrier);
                let max_active = Arc::clone(&max_active);
                workers.push(std::thread::spawn(move || {
                    let query_name = format!("r{run_id}q{index}.example.com");
                    let query = query_for_name(&query_name, 0x5000 + index as u16);
                    barrier.wait();
                    let started = Instant::now();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let Some(permit) = gate.acquire_until(deadline, None) else {
                        return Err(None);
                    };
                    max_active.fetch_max(gate.status().active, Ordering::Relaxed);
                    let result = runtime.resolve_query_until(&query, None, deadline);
                    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    drop(permit);
                    result.map(|_| elapsed_ms).map_err(Some)
                }));
            }
            barrier.wait();
            let mut latencies = Vec::new();
            let mut rejected = 0usize;
            let mut errors = 0usize;
            for worker in workers {
                match worker.join().unwrap() {
                    Ok(latency) => latencies.push(latency),
                    Err(None) => rejected += 1,
                    Err(Some(_error)) => errors += 1,
                }
            }
            latencies.sort_unstable();
            let p50 = latencies
                .get(latencies.len().saturating_sub(1) / 2)
                .copied()
                .unwrap_or_default();
            let p95 = latencies
                .get(((latencies.len() * 95).div_ceil(100)).saturating_sub(1))
                .copied()
                .unwrap_or_default();
            let status = gate.status();
            (
                latencies.len(),
                rejected,
                errors,
                max_active.load(Ordering::Relaxed),
                p50,
                p95,
                status.queue_wait_samples,
                status.queue_wait_total_ms,
                status.queue_wait_max_ms,
                status.queue_timeouts,
            )
        }

        let runtime = Arc::new(
            QuadDohRuntime::new(
                "https://dns.quad9.net/dns-query",
                vec!["9.9.9.9:53".parse().unwrap()],
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        runtime
            .bootstrap_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                "dns.quad9.net".into(),
                BootstrapCacheEntry {
                    addresses: vec![
                        "9.9.9.9".parse().unwrap(),
                        "149.112.112.112".parse().unwrap(),
                    ],
                    fetched_at_unix: now_unix,
                    expires: Instant::now() + BOOTSTRAP_CACHE_TTL,
                    stale_until: Instant::now() + BOOTSTRAP_CACHE_MAX_STALE,
                },
            );

        let warmup = query_for_name("www.example.com", 0x4fff);
        runtime
            .resolve_query_until(&warmup, None, Instant::now() + Duration::from_secs(5))
            .expect("live Quad9 warm-up request must succeed before benchmarking");

        let immediate = run_burst(
            Arc::clone(&runtime),
            Arc::new(QuadBulkhead::new(8, 0, Duration::ZERO)),
            1,
        );
        let queued_50 = run_burst(
            Arc::clone(&runtime),
            Arc::new(QuadBulkhead::new(8, 32, Duration::from_millis(50))),
            2,
        );
        let queued_75 = run_burst(
            Arc::clone(&runtime),
            Arc::new(QuadBulkhead::new(8, 32, Duration::from_millis(75))),
            3,
        );

        eprintln!(
            "REAL Quad9 burst (30 unique QNAMEs): immediate success={} reject={} errors={} max_in_flight={} p50={}ms p95={}ms; bounded-50ms success={} reject={} errors={} max_in_flight={} p50={}ms p95={}ms queue_wait_samples={} queue_wait_total={}ms queue_wait_max={}ms queue_timeouts={}; bounded-75ms success={} reject={} errors={} max_in_flight={} p50={}ms p95={}ms queue_wait_samples={} queue_wait_total={}ms queue_wait_max={}ms queue_timeouts={}",
            immediate.0,
            immediate.1,
            immediate.2,
            immediate.3,
            immediate.4,
            immediate.5,
            queued_50.0,
            queued_50.1,
            queued_50.2,
            queued_50.3,
            queued_50.4,
            queued_50.5,
            queued_50.6,
            queued_50.7,
            queued_50.8,
            queued_50.9,
            queued_75.0,
            queued_75.1,
            queued_75.2,
            queued_75.3,
            queued_75.4,
            queued_75.5,
            queued_75.6,
            queued_75.7,
            queued_75.8,
            queued_75.9,
        );
        assert_eq!(
            immediate.2, 0,
            "immediate admission must reach healthy Quad9"
        );
        assert_eq!(queued_50.2, 0, "50ms queue must reach healthy Quad9");
        assert_eq!(queued_75.2, 0, "75ms queue must reach healthy Quad9");
        assert!(immediate.0 > 0);
        assert_eq!(immediate.0 + immediate.1 + immediate.2, 30);
        assert_eq!(queued_50.0 + queued_50.1 + queued_50.2, 30);
        assert_eq!(queued_75.0 + queued_75.1 + queued_75.2, 30);
        assert!(immediate.3 <= 8);
        assert!(queued_50.3 <= 8);
        assert!(queued_75.3 <= 8);
        assert!(queued_50.6 <= 32);
        assert!(queued_75.6 <= 32);
        assert!(queued_50.8 <= 50, "50ms queue wait must remain bounded");
        assert!(queued_75.8 <= 75, "75ms queue wait must remain bounded");
        assert!(queued_50.9 <= queued_50.6);
        assert!(queued_75.9 <= queued_75.6);
    }

    #[test]
    fn validates_actual_http_status_content_type_size_and_dns_body() {
        let bootstrap = vec!["9.9.9.9:53".parse().unwrap()];
        let runtime = QuadDohRuntime::new(
            "https://dns.quad9.net/dns-query",
            bootstrap,
            Duration::from_secs(2),
        )
        .unwrap();
        let query = query();
        let expected_peer = "127.0.0.1".parse::<IpAddr>().unwrap();
        let valid = valid_response(&query);

        let mut response = mock_http_response(200, "application/dns-message", valid.clone());
        assert_eq!(
            runtime.validate_http_response(&mut response, expected_peer, &query),
            Ok(valid.clone())
        );

        let mut response = mock_http_response(503, "application/dns-message", valid.clone());
        assert_eq!(
            runtime.validate_http_response(&mut response, expected_peer, &query),
            Err(QuadDohError::HttpStatus(503))
        );

        let mut response = mock_http_response(200, "text/plain", valid.clone());
        assert_eq!(
            runtime.validate_http_response(&mut response, expected_peer, &query),
            Err(QuadDohError::InvalidContentType)
        );

        let mut response = mock_http_response(
            200,
            "application/dns-message",
            vec![0; MAX_RESPONSE_BYTES + 1],
        );
        assert_eq!(
            runtime.validate_http_response(&mut response, expected_peer, &query),
            Err(QuadDohError::ResponseTooLarge)
        );

        let mut malformed = valid;
        malformed[0] ^= 0xff;
        let mut response = mock_http_response(200, "application/dns-message", malformed);
        assert_eq!(
            runtime.validate_http_response(&mut response, expected_peer, &query),
            Err(QuadDohError::InvalidDnsResponse)
        );
    }

    const TEST_CA_DER: &str = "MIIBnDCCAUGgAwIBAgIUYUpZlJUtBvSW6GIGMpFwlmCT5+YwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQUXVhZCBEb0ggVGVzdCBDQTAeFw0yNjEyMTcxMzMxMzFaFw0zNjEyMTQxMzMxMzFaMBsxGTAXBgNVBAMMEFF1YWQgRG9IIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS1WbwQ4FydV7gPBjLLHS/5FTDgECA5OqcEH08smW3yFGoeGsXIoj8H8SrwLf3YkKKsettdjWjyMYerfOWGRzEpo2MwYTAdBgNVHQ4EFgQUCFDhYPIUdstCLFFPPM7ErTRKB08wHwYDVR0jBBgwFoAUCFDhYPIUdstCLFFPPM7ErTRKB08wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAJMmix1j25KN2nz3pVs0FebDYX0uDebgPUCGiyKdxWt5AiEA17xZXDBP4HoE8HRBh393X4KntkVBlNLPTqCuMNBP41Q=";
    const TRUSTED_CERT_DER: &str = "MIIBvDCCAWKgAwIBAgIUFYrjvAQ9MzjBWuobKE54e56xTHAwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQUXVhZCBEb0ggVGVzdCBDQTAeFw0yNjEyMTcxMzMxMzFaFw0zNjEyMTQxMzMxMzFaMBMxETAPBgNVBAMMCGRvaC50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5OMXnuNVi5LcQN7QNdeqG5c9+gJHPERATys96zN/kDl3weHEJB4dnWdwkMpkqL4wFOZ+Jr/jcbtee1Gh9feDjaOBizCBiDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIDiDATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHREEDDAKgghkb2gudGVzdDAdBgNVHQ4EFgQU0lzlOwbaLr5pUjnMF0VXE48VtSUwHwYDVR0jBBgwFoAUCFDhYPIUdstCLFFPPM7ErTRKB08wCgYIKoZIzj0EAwIDSAAwRQIhAIXDmPmrugKx0F52jspbGDxffHyFKDzYQjVCI3R5BZsOAiBMgZpZei6U5mCb9LHqni9SSWKByYRS8v9SceMJCij5sg==";
    const TRUSTED_KEY_DER: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtavncPlJl7zdLuxkwdRmRXtE2cMX4Aw2PmZFD4pXHzyhRANCAATk4xee41WLktxA3tA116oblz36Akc8REBPKz3rM3+QOXfB4cQkHh2dZ3CQymSovjAU5n4mv+Nxu157UaH194ON";
    const WRONG_SAN_CERT_DER: &str = "MIIBwDCCAWagAwIBAgIUFYrjvAQ9MzjBWuobKE54e56xTHEwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQUXVhZCBEb0ggVGVzdCBDQTAeFw0yNjEyMTcxMzMxMzFaFw0zNjEyMTQxMzMxMzFaMBUxEzARBgNVBAMMCndyb25nLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATLPXkhetCUOvXFLUjLdbckcl2jAQ5Wy8roLC8YpWNMrK/9/6n4KVFzvfp5aILk+VnPoLBvm+IwwpeE4/rcF4T3o4GNMIGKMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgOIMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBUGA1UdEQQOMAyCCndyb25nLnRlc3QwHQYDVR0OBBYEFJ+SBvGDDoZZcV1ehKQ0OCqAfOkLMB8GA1UdIwQYMBaAFAhQ4WDyFHbLQixRTzzOxK00SgdPMAoGCCqGSM49BAMCA0gAMEUCIQD4RSSd6uXtAGKFRm2A3b40meiJu1mfazLONS8MsXFJMAIgJkb02D18BGxI9DI+UJEM3ePRVdhAG+KhoK6yYlXGyLc=";
    const WRONG_SAN_KEY_DER: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnE7PvRKZZA18sOEkBnUIGL26YTfcWCYwiq+eHb3XxJmhRANCAATLPXkhetCUOvXFLUjLdbckcl2jAQ5Wy8roLC8YpWNMrK/9/6n4KVFzvfp5aILk+VnPoLBvm+IwwpeE4/rcF4T3";
    const UNTRUSTED_CERT_DER: &str = "MIIBvTCCAWOgAwIBAgIUL6RaIeLDA9JJ+Sz0TGtNvK3ftmgwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRVW50cnVzdGVkIFRlc3QgQ0EwHhcNMjYxMjE3MTMzMTU3WhcNMzYxMjE0MTMzMTU3WjATMREwDwYDVQQDDAhkb2gudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAfVo4c6Aln2gikSVoIUDY6G0Dzd8xbACMM4h81v+ERw3q878d4JjLTUnMvtFlxB85//XEAOrrWhOiahn9BEywijgYswgYgwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCA4gwEwYDVR0lBAwwCgYIKwYBBQUHAwEwEwYDVR0RBAwwCoIIZG9oLnRlc3QwHQYDVR0OBBYEFChrpDKzqG2YeKuVvePvWP89E9a/MB8GA1UdIwQYMBaAFDaDCG8I8k6xGWbFRGXOScR+ZYBLMAoGCCqGSM49BAMCA0gAMEUCIQCvFHJSS9Gkrg+rOC0NIM0xZI+AvybZdlPs3H2C3Dz+YgIgMH+bZyitaD4g1vGxoG/LtaUMlfsXHpIQTAkUGVdOa48=";
    const UNTRUSTED_KEY_DER: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZcCLTR1ap9K87ZREvU7Li7Tpw8ctYdFpHvinnP/kCz+hRANCAAQH1aOHOgJZ9oIpElaCFA2OhtA83fMWwAjDOIfNb/hEcN6vO/HeCYy01JzL7RZcQfOf/1xADq61oTomoZ/QRMsI";

    fn decode_fixture(value: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .unwrap()
    }

    fn start_tls_test_server(
        bind_ip: IpAddr,
        certificate: &str,
        private_key: &str,
        query: &[u8],
    ) -> (u16, std::thread::JoinHandle<(Option<String>, IpAddr)>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
        let local_addr = listener.local_addr().unwrap();
        let port = local_addr.port();
        let local_ip = local_addr.ip();
        let request_body_len = query.len();
        let certificate = decode_fixture(certificate);
        let private_key = decode_fixture(private_key);
        let response_body = valid_response(query);
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls::pki_types::CertificateDer::from(certificate)],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(private_key),
                    ),
                )
                .unwrap();
            let mut connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            while connection.is_handshaking() {
                if connection.complete_io(&mut socket).is_err() {
                    return (None, local_ip);
                }
            }
            let sni = connection.server_name().map(str::to_owned);
            let mut request = Vec::new();
            loop {
                let mut buffer = [0u8; 4096];
                match connection.reader().read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => request.extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if connection.complete_io(&mut socket).is_err() {
                            return (sni, local_ip);
                        }
                    }
                    Err(_) => return (sni, local_ip),
                }
                let complete = request
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .is_some_and(|end| request.len() >= end + 4 + request_body_len);
                if complete {
                    break;
                }
            }
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            if connection.writer().write_all(headers.as_bytes()).is_err()
                || connection.writer().write_all(&response_body).is_err()
            {
                return (sni, local_ip);
            }
            while connection.wants_write() {
                if connection.write_tls(&mut socket).is_err() {
                    break;
                }
            }
            (sni, local_ip)
        });
        (port, server)
    }

    fn tls_test_request(
        client: &Client,
        url: &str,
        query: &[u8],
        server: std::thread::JoinHandle<(Option<String>, IpAddr)>,
    ) -> (Result<Response, reqwest::Error>, Option<String>, IpAddr) {
        let response = client
            .post(url)
            .header(reqwest::header::ACCEPT, "application/dns-message")
            .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
            .body(query.to_vec())
            .send();
        let (sni, peer) = server.join().unwrap();
        (response, sni, peer)
    }

    fn test_runtime(port: u16) -> QuadDohRuntime {
        QuadDohRuntime::new(
            &format!("https://doh.test:{port}/dns-query"),
            vec!["9.9.9.9:53".parse().unwrap()],
            Duration::from_secs(3),
        )
        .unwrap()
    }

    fn trusted_test_root() -> reqwest::Certificate {
        reqwest::Certificate::from_der(&decode_fixture(TEST_CA_DER)).unwrap()
    }

    #[test]
    fn trusted_certificate_for_hostname_succeeds_when_tcp_is_pinned_to_ip() {
        let pinned_ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let query = query();
        let (port, server) =
            start_tls_test_server(pinned_ip, TRUSTED_CERT_DER, TRUSTED_KEY_DER, &query);
        let runtime = test_runtime(port);
        let client = runtime
            .build_client_for_ip(pinned_ip, Some(trusted_test_root()))
            .unwrap();
        let (response, sni, peer) = tls_test_request(
            &client,
            &format!("https://doh.test:{port}/dns-query"),
            &query,
            server,
        );
        assert_eq!(sni.as_deref(), Some("doh.test"));
        assert_eq!(peer, pinned_ip);
        let mut response = response.expect("trusted hostname certificate must pass TLS");
        assert_eq!(
            runtime.validate_http_response(&mut response, pinned_ip, &query),
            Ok(valid_response(&query))
        );
    }

    #[test]
    fn trusted_certificate_with_wrong_san_is_rejected() {
        let pinned_ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let query = query();
        let (port, server) =
            start_tls_test_server(pinned_ip, WRONG_SAN_CERT_DER, WRONG_SAN_KEY_DER, &query);
        let runtime = test_runtime(port);
        let client = runtime
            .build_client_for_ip(pinned_ip, Some(trusted_test_root()))
            .unwrap();
        let (response, _, _) = tls_test_request(
            &client,
            &format!("https://doh.test:{port}/dns-query"),
            &query,
            server,
        );
        assert!(
            response.is_err(),
            "a trusted chain with the wrong SAN must fail"
        );
    }

    #[test]
    fn untrusted_certificate_is_rejected_even_when_san_matches() {
        let pinned_ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let query = query();
        let (port, server) =
            start_tls_test_server(pinned_ip, UNTRUSTED_CERT_DER, UNTRUSTED_KEY_DER, &query);
        let runtime = test_runtime(port);
        let client = runtime
            .build_client_for_ip(pinned_ip, Some(trusted_test_root()))
            .unwrap();
        let (response, _, _) = tls_test_request(
            &client,
            &format!("https://doh.test:{port}/dns-query"),
            &query,
            server,
        );
        assert!(response.is_err(), "an untrusted chain must fail");
    }

    #[test]
    fn rejects_tls_peer_when_connected_ip_differs_from_expected_pin() {
        let actual_ip = "127.0.0.2".parse::<IpAddr>().unwrap();
        let pinned_ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let query = query();
        let (port, server) =
            start_tls_test_server(actual_ip, TRUSTED_CERT_DER, TRUSTED_KEY_DER, &query);
        let runtime = test_runtime(port);
        let client = runtime
            .build_client_for_ip(actual_ip, Some(trusted_test_root()))
            .unwrap();
        let (response, sni, peer) = tls_test_request(
            &client,
            &format!("https://doh.test:{port}/dns-query"),
            &query,
            server,
        );
        assert_eq!(sni.as_deref(), Some("doh.test"));
        assert_eq!(peer, actual_ip);
        let mut response =
            response.expect("hostname TLS identity should pass independently of IP pin");
        assert_eq!(
            runtime.validate_http_response(&mut response, pinned_ip, &query),
            Err(QuadDohError::PeerMismatch)
        );
    }
    #[test]
    fn bootstrap_resolution_obeys_the_dns_runtime_deadline() {
        use std::net::UdpSocket;
        use std::thread;

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let resolver = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut packet = [0u8; 512];
            socket.recv_from(&mut packet).unwrap();
        });
        let runtime = QuadDohRuntime::new(
            "https://doh.test/dns-query",
            vec![resolver],
            Duration::from_secs(3),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_millis(120);
        let started = Instant::now();
        assert_eq!(
            runtime.resolve_query_until(&query(), None, deadline),
            Err(QuadDohError::Timeout)
        );
        assert!(started.elapsed() < Duration::from_millis(300));
        server.join().unwrap();
    }
    #[test]
    fn retries_share_one_transport_deadline_instead_of_resetting_the_timeout() {
        use std::thread;

        let addresses = vec![
            "9.9.9.9".parse::<IpAddr>().unwrap(),
            "1.1.1.1".parse::<IpAddr>().unwrap(),
        ];
        let shutdown = AtomicBool::new(false);
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let total_budget = deadline.saturating_duration_since(started);
        let mut budgets = Vec::new();
        let mut elapsed_before_second = Duration::ZERO;
        let response =
            exchange_addresses_until(&addresses, deadline, &shutdown, |_ip, remaining| {
                budgets.push(remaining);
                if budgets.len() == 1 {
                    thread::sleep(Duration::from_millis(100));
                    elapsed_before_second = started.elapsed();
                    Err(QuadDohError::Transport)
                } else {
                    Ok(vec![1, 2, 3])
                }
            });
        assert_eq!(response, Ok(vec![1, 2, 3]));
        assert_eq!(budgets.len(), 2);
        assert!(budgets[1] > budgets[0]);
        assert!(
            budgets[1] + elapsed_before_second <= total_budget,
            "a retry must receive only the remaining shared transport budget"
        );
    }

    #[test]
    fn blackholed_first_quad_address_does_not_consume_the_shared_deadline() {
        use std::thread;

        let addresses = vec![
            "9.9.9.9".parse::<IpAddr>().unwrap(),
            "149.112.112.112".parse::<IpAddr>().unwrap(),
        ];
        let shutdown = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut attempts = Vec::new();
        let response = exchange_addresses_until(&addresses, deadline, &shutdown, |ip, budget| {
            attempts.push(ip);
            if ip == addresses[0] {
                assert!(
                    budget <= Duration::from_millis(250),
                    "the first address must receive only its share of the deadline"
                );
                thread::sleep(budget);
                Err(QuadDohError::Timeout)
            } else {
                assert!(!budget.is_zero());
                Ok(vec![7, 8, 9])
            }
        });

        assert_eq!(
            attempts, addresses,
            "the secondary address must be attempted"
        );
        assert_eq!(response, Ok(vec![7, 8, 9]));
    }

    #[test]
    fn transport_deadline_cap_applies_even_when_dns_runtime_deadline_is_longer() {
        use std::net::UdpSocket;
        use std::thread;

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let resolver = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut packet = [0u8; 512];
            socket.recv_from(&mut packet).unwrap();
        });
        let runtime = QuadDohRuntime::new(
            "https://doh.test/dns-query",
            vec![resolver],
            Duration::from_millis(120),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let started = Instant::now();
        assert_eq!(
            runtime.resolve_query_until(&query(), None, deadline),
            Err(QuadDohError::Timeout)
        );
        assert!(
            started.elapsed() < Duration::from_millis(350),
            "the configured Quad transport cap must bound bootstrap work"
        );
        server.join().unwrap();
    }

    #[test]
    fn a_success_arriving_after_the_shared_retry_deadline_is_rejected() {
        use std::thread;

        let addresses = vec![
            "9.9.9.9".parse::<IpAddr>().unwrap(),
            "1.1.1.1".parse::<IpAddr>().unwrap(),
        ];
        let shutdown = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_millis(40);
        let mut attempts = 0;
        let result =
            exchange_addresses_until(&addresses, deadline, &shutdown, |_ip, _remaining| {
                attempts += 1;
                thread::sleep(Duration::from_millis(60));
                Ok(vec![4, 5, 6])
            });
        assert_eq!(result, Err(QuadDohError::Timeout));
        assert_eq!(
            attempts, 1,
            "an expired deadline must prevent another retry"
        );
    }

    #[test]
    fn rejects_non_https_endpoint_and_userinfo() {
        let bootstrap = vec!["9.9.9.9:53".parse().unwrap()];
        assert!(
            QuadDohRuntime::new(
                "http://dns.quad9.net/dns-query",
                bootstrap.clone(),
                Duration::from_secs(2),
            )
            .is_err()
        );
        assert!(
            QuadDohRuntime::new(
                "https://user@dns.quad9.net/dns-query",
                bootstrap,
                Duration::from_secs(2),
            )
            .is_err()
        );
    }

    #[test]
    fn validates_wire_query_and_preserves_independent_runtime_generation() {
        let bootstrap = vec!["9.9.9.9:53".parse().unwrap()];
        let first = QuadDohRuntime::new(
            "https://dns.quad9.net/dns-query",
            bootstrap.clone(),
            Duration::from_secs(2),
        )
        .unwrap();
        let second = QuadDohRuntime::new(
            "https://dns.quad9.net/dns-query",
            bootstrap,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_ne!(first.generation(), second.generation());
        assert_eq!(
            first.resolve_query(&query(), Some(&AtomicBool::new(true))),
            Err(QuadDohError::Cancelled)
        );
        assert!(!first.is_available());
        assert_eq!(first.last_error(), Some(QuadDohError::Cancelled));
    }

    #[test]
    fn rejects_malformed_dns_queries_before_bootstrap_network_io() {
        let bootstrap = vec!["9.9.9.9:53".parse().unwrap()];
        let runtime = QuadDohRuntime::new(
            "https://dns.quad9.net/dns-query",
            bootstrap,
            Duration::from_secs(2),
        )
        .unwrap();
        let mut malformed = query();
        malformed[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            runtime.resolve_query(&malformed, None),
            Err(QuadDohError::InvalidQuery)
        );
    }
    #[test]
    fn quad_bulkhead_rejects_overload_without_waiting_and_releases_capacity() {
        let runtime = QuadDohRuntime::new(
            "https://dns.quad9.net/dns-query",
            vec!["9.9.9.9:53".parse().unwrap()],
            Duration::from_secs(2),
        )
        .unwrap();
        let mut permits = (0..QUAD_MAX_IN_FLIGHT)
            .map(|_| {
                runtime
                    .try_acquire_request()
                    .expect("capacity is available")
            })
            .collect::<Vec<_>>();
        let status = runtime.bulkhead_status();
        assert_eq!(status.active, QUAD_MAX_IN_FLIGHT);
        assert_eq!(status.limit, QUAD_MAX_IN_FLIGHT);
        assert!(runtime.try_acquire_request().is_none());
        assert_eq!(runtime.bulkhead_status().rejected, 1);
        permits.clear();
        assert_eq!(runtime.bulkhead_status().active, 0);
        assert!(runtime.try_acquire_request().is_some());
    }

    #[test]
    fn quad_latency_histogram_reports_bounded_percentiles() {
        let histogram = QuadLatencyHistogram::default();
        histogram.record(Duration::from_millis(30));
        histogram.record(Duration::from_millis(250));
        let status = histogram.status();
        assert_eq!(status.p50_ms, 50);
        assert_eq!(status.p95_ms, 400);
        assert_eq!(status.samples, 2);
    }

    #[test]
    fn quad_circuit_breaker_opens_and_allows_only_one_half_open_probe() {
        let breaker = QuadCircuitBreaker::new(3, Duration::from_secs(5));
        let start = Instant::now();
        for _ in 0..3 {
            let mut permit = breaker
                .try_acquire(start)
                .expect("closed circuit admits requests");
            permit.finish(false, true, start);
        }
        assert_eq!(breaker.status(start).mode, "open");
        assert_eq!(breaker.status(start).consecutive_failures, 3);
        assert_eq!(breaker.status(start).open_transitions, 1);
        assert_eq!(breaker.status(start).half_open_transitions, 0);
        assert_eq!(breaker.status(start).close_transitions, 0);
        assert!(
            breaker
                .try_acquire(start + Duration::from_secs(4))
                .is_none()
        );

        let probe_time = start + Duration::from_secs(5);
        let mut probe = breaker
            .try_acquire(probe_time)
            .expect("cooldown enables one probe");
        assert_eq!(breaker.status(probe_time).mode, "half_open");
        assert_eq!(breaker.status(probe_time).half_open_transitions, 1);
        assert!(breaker.try_acquire(probe_time).is_none());
        probe.finish(true, false, probe_time);
        assert_eq!(breaker.status(probe_time).mode, "closed");
        assert_eq!(breaker.status(probe_time).close_transitions, 1);
        assert_eq!(breaker.status(probe_time).consecutive_failures, 0);
        assert!(breaker.try_acquire(probe_time).is_some());
    }

    #[test]
    fn quad_circuit_breaker_ignores_stale_completions_after_opening() {
        let breaker = QuadCircuitBreaker::new(3, Duration::from_secs(5));
        let now = Instant::now();
        let mut in_flight = (0..4)
            .map(|_| {
                breaker
                    .try_acquire(now)
                    .expect("closed circuit admits requests")
            })
            .collect::<Vec<_>>();
        for permit in in_flight.iter_mut().take(3) {
            permit.finish(false, true, now);
        }
        assert_eq!(breaker.status(now).mode, "open");
        in_flight[3].finish(true, false, now);
        assert_eq!(breaker.status(now).mode, "open");
    }

    #[test]
    fn dropping_half_open_probe_keeps_circuit_open_for_another_cooldown() {
        let breaker = QuadCircuitBreaker::new(1, Duration::from_secs(5));
        let start = Instant::now();
        let mut failed = breaker.try_acquire(start).unwrap();
        failed.finish(false, true, start);
        let probe_time = start + Duration::from_secs(5);
        let probe = breaker.try_acquire(probe_time).unwrap();
        drop(probe);
        assert_eq!(breaker.status(probe_time).mode, "open");
        assert_eq!(breaker.status(probe_time).open_transitions, 2);
        assert_eq!(breaker.status(probe_time).half_open_transitions, 1);
        let after_drop = Instant::now();
        assert!(
            breaker
                .try_acquire(after_drop + Duration::from_secs(4))
                .is_none()
        );
        assert!(
            breaker
                .try_acquire(after_drop + Duration::from_secs(5))
                .is_some()
        );
    }
}
