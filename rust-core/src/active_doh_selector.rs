//! ActiveDoH endpoint health scoring and sticky failover policy.
//!
//! Network probing/bootstrap resolution are intentionally separate: this module
//! consumes completed probe cycles and never performs DNS or HTTP itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

pub const DEFAULT_ENDPOINT_MAX_AGE: Duration = Duration::from_secs(6 * 60 * 60);
pub const DEFAULT_MINIMUM_HOLD: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_SWITCH_COOLDOWN: Duration = Duration::from_secs(10 * 60);
pub const REQUIRED_FAILURE_CONFIRM_CYCLES: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointProbe {
    pub ip: String,
    pub success: bool,
    pub duration: Duration,
    pub source: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub server_id: String,
    pub url: String,
    pub hostname: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    /// Per-IP DoH checks for this endpoint, never website answer IPs.
    pub endpoint_probes: Vec<EndpointProbe>,
    /// Fastest successful endpoint IP across both address families.
    pub selected_endpoint_ip: Option<String>,
    /// Bootstrap resolver that supplied the first usable address, when known.
    pub resolved_by: Option<String>,
    pub candidate_source: String,
    pub last_probe_at: Option<SystemTime>,
    pub resolution_error: Option<String>,
    pub resolved_at: SystemTime,
    pub config_generation: u64,
}

#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub server_id: String,
    pub domain: String,
    pub success: bool,
    pub required: bool,
    pub checked_at: SystemTime,
    pub duration: Duration,
    pub addresses: Vec<String>,
    pub dns_ok: bool,
    pub http_checked: bool,
    pub http_ok: bool,
    pub http_status: Option<u16>,
    pub error: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub endpoint_max_age: Duration,
    pub minimum_hold: Duration,
    pub switch_cooldown: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            endpoint_max_age: DEFAULT_ENDPOINT_MAX_AGE,
            minimum_hold: DEFAULT_MINIMUM_HOLD,
            switch_cooldown: DEFAULT_SWITCH_COOLDOWN,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub candidate: Candidate,
    pub generation: u64,
    pub selected_at: SystemTime,
    pub fresh_until: SystemTime,
    pub score: usize,
    pub check_count: usize,
    pub latency: Duration,
}

#[derive(Default)]
struct CandidateHealth {
    score: usize,
    required_failed: bool,
    latest: BTreeMap<String, ProbeResultSummary>,
    latency_sample: Option<Duration>,
}

#[derive(Clone)]
struct ProbeResultSummary {
    success: bool,
    required: bool,
    checked_at: SystemTime,
    duration: Duration,
}

pub struct Selector {
    policy: Policy,
    current: Option<Selection>,
    generation: u64,
    active_since: Option<SystemTime>,
    last_switch: Option<SystemTime>,
    required_failure_streak: u8,
    latency_ewma: HashMap<String, Duration>,
    healthy_candidates: Vec<Candidate>,
}

impl Selector {
    pub fn new(mut policy: Policy) -> Self {
        let defaults = Policy::default();
        if policy.endpoint_max_age.is_zero() {
            policy.endpoint_max_age = defaults.endpoint_max_age;
        }
        if policy.minimum_hold.is_zero() {
            policy.minimum_hold = defaults.minimum_hold;
        }
        if policy.switch_cooldown.is_zero() {
            policy.switch_cooldown = defaults.switch_cooldown;
        }
        Self {
            policy,
            current: None,
            generation: 0,
            active_since: None,
            last_switch: None,
            required_failure_streak: 0,
            latency_ewma: HashMap::new(),
            healthy_candidates: Vec::new(),
        }
    }

    /// Apply a complete health cycle. A healthy current endpoint remains sticky;
    /// only emergency loss or confirmed required-check failure can trigger failover.
    pub fn select(
        &mut self,
        candidates: &[Candidate],
        results: &[ProbeResult],
        now: SystemTime,
    ) -> Option<Selection> {
        let mut eligible = BTreeMap::new();
        for candidate in candidates {
            if valid_candidate(candidate, now, self.policy.endpoint_max_age) {
                eligible
                    .entry(candidate.server_id.clone())
                    .or_insert_with(|| candidate.clone());
            }
        }
        self.latency_ewma.retain(|id, _| eligible.contains_key(id));

        let mut health: HashMap<String, CandidateHealth> = HashMap::new();
        for result in results {
            let id = result.server_id.trim();
            let domain = normalize_domain(&result.domain);
            if id.is_empty() || domain.is_empty() {
                continue;
            }
            let item = health.entry(id.to_owned()).or_default();
            let replace = item
                .latest
                .get(&domain)
                .is_none_or(|old| result.checked_at >= old.checked_at);
            if replace {
                item.latest.insert(
                    domain,
                    ProbeResultSummary {
                        success: result.success,
                        required: result.required,
                        checked_at: result.checked_at,
                        duration: result.duration,
                    },
                );
            }
        }

        for (id, item) in health.iter_mut() {
            item.score = item.latest.values().filter(|r| r.success).count();
            item.required_failed = item.latest.values().any(|r| r.required && !r.success);
            let mut durations: Vec<_> = item
                .latest
                .values()
                .filter(|r| r.success && !r.duration.is_zero())
                .map(|r| r.duration)
                .collect();
            durations.sort();
            if !durations.is_empty() {
                let total = durations
                    .iter()
                    .fold(Duration::ZERO, |a, b| a.saturating_add(*b));
                let sample = total / durations.len() as u32;
                item.latency_sample = Some(sample);
                let old = self.latency_ewma.get(id).copied().unwrap_or(Duration::ZERO);
                let next = if old.is_zero() {
                    sample
                } else {
                    old.mul_f64(0.7).saturating_add(sample.mul_f64(0.3))
                };
                self.latency_ewma.insert(id.clone(), next);
            }
        }

        let check_count = results
            .iter()
            .map(|r| normalize_domain(&r.domain))
            .filter(|d| !d.is_empty())
            .collect::<BTreeSet<_>>()
            .len();
        let mut ranked: Vec<(Candidate, usize, Duration)> = eligible
            .iter()
            .filter_map(|(id, candidate)| {
                let h = health.get(id)?;
                if h.required_failed || h.score == 0 {
                    return None;
                }
                Some((
                    candidate.clone(),
                    h.score,
                    self.latency_ewma.get(id).copied().unwrap_or(Duration::ZERO),
                ))
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| latency_cmp(a.2, b.2))
                .then_with(|| a.0.server_id.cmp(&b.0.server_id))
        });
        self.healthy_candidates = ranked.iter().map(|v| v.0.clone()).collect();

        let best = ranked.first().cloned();
        let current_id = self.current.as_ref().map(|s| s.candidate.server_id.clone());
        let current_candidate = current_id.as_ref().and_then(|id| eligible.get(id)).cloned();
        let current_health = current_id.as_ref().and_then(|id| health.get(id));
        let current_score = current_health.map_or(0, |h| h.score);
        let current_failed = current_health.is_some_and(|h| h.required_failed);

        // Expired/missing endpoint or zero successes is an emergency.
        if current_candidate.is_none() || current_score == 0 {
            self.required_failure_streak = 0;
            return match best {
                Some((candidate, score, _)) => {
                    Some(self.set_current(candidate, score, check_count, now))
                }
                None => {
                    self.clear_current();
                    None
                }
            };
        }

        let candidate = current_candidate.expect("checked above");
        if current_failed {
            self.required_failure_streak = self.required_failure_streak.saturating_add(1);
            let confirmed = self.required_failure_streak >= REQUIRED_FAILURE_CONFIRM_CYCLES;
            let held = self.active_since.is_some_and(|t| {
                now.duration_since(t).unwrap_or_default() >= self.policy.minimum_hold
            });
            let cooled = self.last_switch.is_none_or(|t| {
                now.duration_since(t).unwrap_or_default() >= self.policy.switch_cooldown
            });
            if confirmed
                && held
                && cooled
                && let Some((next, score, _)) = best
                && next.server_id != candidate.server_id
            {
                return Some(self.set_current(next, score, check_count, now));
            }
            if confirmed && held && cooled {
                self.clear_current();
                return None;
            }
        } else {
            self.required_failure_streak = 0;
        }
        Some(self.set_current(candidate, current_score, check_count, now))
    }

    #[cfg(test)]
    pub fn current(&self, now: SystemTime) -> Option<Selection> {
        self.current
            .as_ref()
            .filter(|s| now < s.fresh_until)
            .cloned()
    }

    pub fn last_selection(&self) -> Option<Selection> {
        self.current.clone()
    }
    /// Monotonic generation of the published selection, including clears.
    /// Callers must retain this value when no endpoint is currently selected.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn healthy_fallback_candidates(&self, exclude: &str) -> Vec<Candidate> {
        self.healthy_candidates
            .iter()
            .filter(|c| c.server_id != exclude)
            .cloned()
            .collect()
    }

    fn set_current(
        &mut self,
        candidate: Candidate,
        score: usize,
        check_count: usize,
        now: SystemTime,
    ) -> Selection {
        let changed = self
            .current
            .as_ref()
            .is_none_or(|old| !same_endpoint(&old.candidate, &candidate));
        if changed {
            self.generation = self.generation.saturating_add(1);
            self.active_since = Some(now);
            if self.current.is_some() {
                self.last_switch = Some(now);
            }
            self.required_failure_streak = 0;
        }
        let selected_at = if changed {
            now
        } else {
            self.current.as_ref().map_or(now, |s| s.selected_at)
        };
        let latency = self
            .latency_ewma
            .get(&candidate.server_id)
            .copied()
            .unwrap_or(Duration::ZERO);
        let selection = Selection {
            fresh_until: candidate
                .resolved_at
                .checked_add(self.policy.endpoint_max_age)
                .unwrap_or(candidate.resolved_at),
            candidate,
            generation: self.generation,
            selected_at,
            score,
            check_count,
            latency,
        };
        self.current = Some(selection.clone());
        selection
    }

    fn clear_current(&mut self) {
        if self.current.take().is_some() {
            self.generation = self.generation.saturating_add(1);
        }
    }
}

fn valid_candidate(c: &Candidate, now: SystemTime, max_age: Duration) -> bool {
    if c.server_id.trim().is_empty()
        || c.server_id.len() > 128
        || c.url.trim().is_empty()
        || c.hostname.trim().is_empty()
    {
        return false;
    }
    let Some(age) = now.duration_since(c.resolved_at).ok() else {
        return false;
    };
    if age >= max_age || !c.url.to_ascii_lowercase().starts_with("https://") {
        return false;
    }
    let authority = c.url[8..].split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if !host.eq_ignore_ascii_case(c.hostname.trim_end_matches('.')) {
        return false;
    }
    let ips = c
        .ipv4
        .iter()
        .chain(c.ipv6.iter())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    !ips.is_empty()
        && c.ipv4
            .iter()
            .all(|s| s.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()))
        && c.ipv6
            .iter()
            .all(|s| s.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()))
}

fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn latency_cmp(a: Duration, b: Duration) -> std::cmp::Ordering {
    match (a.is_zero(), b.is_zero()) {
        (true, true) => std::cmp::Ordering::Equal,
        (true, false) => std::cmp::Ordering::Greater,
        (false, true) => std::cmp::Ordering::Less,
        (false, false) => a.cmp(&b),
    }
}

fn same_endpoint(a: &Candidate, b: &Candidate) -> bool {
    a.server_id == b.server_id
        && a.url == b.url
        && a.hostname.eq_ignore_ascii_case(&b.hostname)
        && a.config_generation == b.config_generation
        && sorted_ips(&a.ipv4) == sorted_ips(&b.ipv4)
        && sorted_ips(&a.ipv6) == sorted_ips(&b.ipv6)
}

fn sorted_ips(values: &[String]) -> Vec<String> {
    let mut out: Vec<_> = values
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_string()))
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, now: SystemTime) -> Candidate {
        Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec!["192.0.2.1".into()],
            ipv6: vec![],
            endpoint_probes: Vec::new(),
            selected_endpoint_ip: None,
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        }
    }
    fn probe(
        id: &str,
        domain: &str,
        success: bool,
        required: bool,
        now: SystemTime,
        ms: u64,
    ) -> ProbeResult {
        ProbeResult {
            server_id: id.into(),
            domain: domain.into(),
            success,
            required,
            checked_at: now,
            duration: Duration::from_millis(ms),
            addresses: vec![],
            dns_ok: success,
            http_checked: success,
            http_ok: success,
            http_status: success.then_some(200),
            error: if success {
                String::new()
            } else {
                "probe failed".into()
            },
        }
    }

    #[test]
    fn selects_highest_score_then_latency_deterministically() {
        let now = SystemTime::now();
        let mut s = Selector::new(Policy::default());
        let a = candidate("a", now);
        let b = candidate("b", now);
        let results = vec![
            probe("a", "one.example", true, false, now, 80),
            probe("b", "one.example", true, false, now, 20),
            probe("b", "two.example", true, false, now, 20),
        ];
        assert_eq!(
            s.select(&[a, b.clone()], &results, now)
                .unwrap()
                .candidate
                .server_id,
            "b"
        );
    }

    #[test]
    fn healthy_current_is_sticky_despite_better_competitor() {
        let now = SystemTime::now();
        let mut s = Selector::new(Policy::default());
        let a = candidate("a", now);
        let b = candidate("b", now);
        s.select(
            &[a.clone(), b.clone()],
            &[
                probe("a", "one", true, false, now, 50),
                probe("a", "two", true, false, now, 50),
                probe("b", "one", true, false, now, 10),
            ],
            now,
        );
        let next = s
            .select(
                &[a, b],
                &[
                    probe("a", "one", true, false, now, 50),
                    probe("b", "one", true, false, now, 1),
                    probe("b", "two", true, false, now, 1),
                ],
                now,
            )
            .unwrap();
        assert_eq!(next.candidate.server_id, "a");
    }

    #[test]
    fn missing_endpoint_fails_over_immediately() {
        let now = SystemTime::now();
        let mut s = Selector::new(Policy::default());
        let a = candidate("a", now);
        let b = candidate("b", now);
        s.select(
            std::slice::from_ref(&a),
            &[probe("a", "one", true, true, now, 10)],
            now,
        );
        let next = s
            .select(
                std::slice::from_ref(&b),
                &[probe("b", "one", true, true, now, 10)],
                now,
            )
            .unwrap();
        assert_eq!(next.candidate.server_id, "b");
        assert_eq!(next.generation, 2);
    }

    #[test]
    fn losing_all_eligible_candidates_clears_current_selection_and_advances_generation() {
        let now = SystemTime::now();
        let mut selector = Selector::new(Policy::default());
        let active = candidate("active", now);
        selector.select(
            std::slice::from_ref(&active),
            &[probe("active", "health.example", true, true, now, 10)],
            now,
        );
        let before = selector.generation();
        assert!(selector.select(&[], &[], now).is_none());
        assert_eq!(selector.generation(), before + 1);
        assert!(selector.current(now).is_none());
        assert!(selector.last_selection().is_none());
    }

    #[test]
    fn stale_bootstrap_candidate_is_rejected() {
        let now = SystemTime::now();
        let old = candidate("a", now - Duration::from_secs(7 * 60 * 60));
        let mut s = Selector::new(Policy::default());
        assert!(
            s.select(&[old], &[probe("a", "one", true, true, now, 10)], now)
                .is_none()
        );
    }

    #[test]
    fn fallback_contains_only_latest_healthy_candidates() {
        let now = SystemTime::now();
        let mut s = Selector::new(Policy::default());
        let a = candidate("a", now);
        let b = candidate("b", now);
        let c = candidate("c", now);
        s.select(
            &[a, b, c.clone()],
            &[
                probe("a", "one", true, true, now, 10),
                probe("b", "one", true, true, now, 20),
                probe("c", "one", false, true, now, 5),
            ],
            now,
        );
        let fallbacks = s.healthy_fallback_candidates("a");
        assert_eq!(fallbacks.len(), 1);
        assert_eq!(fallbacks[0].server_id, "b");
    }
}
