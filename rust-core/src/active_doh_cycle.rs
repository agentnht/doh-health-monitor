//! End-to-end ActiveDoH selection cycle: bootstrap refresh, pinned probes,
//! and sticky selector update. Runtime configuration decoding remains an
//! adapter responsibility so the Go-compatible JSON contract can be wired
//! without coupling policy code to a particular config representation.

use crate::active_doh_candidates::{RefreshError, UpstreamEndpoint, refresh_candidates_until};
use crate::active_doh_probe::ProbePlan;
use crate::active_doh_probe_runner::{ProbeRunnerError, ProbeTarget};
#[cfg(test)]
use crate::active_doh_selector::Selector;
use crate::active_doh_selector::{Candidate, ProbeResult, Selection};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionCycleError {
    Bootstrap(RefreshError),
    Probe(ProbeRunnerError),
}

impl From<RefreshError> for SelectionCycleError {
    fn from(value: RefreshError) -> Self {
        Self::Bootstrap(value)
    }
}
impl From<ProbeRunnerError> for SelectionCycleError {
    fn from(value: ProbeRunnerError) -> Self {
        Self::Probe(value)
    }
}

#[derive(Clone, Debug)]
pub struct SelectionCycle {
    pub candidates: Vec<Candidate>,
    pub results: Vec<ProbeResult>,
    pub selection: Option<Selection>,
}

/// Refresh candidates and execute regular DNS/HTTPS probes without mutating the selector.
/// Runtime adapters may append independent required checks before applying selection.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn prepare_selection_cycle(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    lookup_timeout: Duration,
    probe_timeout: Duration,
    max_parallel: usize,
    config_generation: u64,
    preferred_candidate: Option<&Candidate>,
    now: SystemTime,
) -> Result<SelectionCycle, SelectionCycleError> {
    prepare_selection_cycle_until(
        endpoints,
        bootstrap_resolvers,
        targets,
        plan,
        configured_qtypes,
        lookup_timeout,
        probe_timeout,
        max_parallel,
        config_generation,
        preferred_candidate,
        now,
        &AtomicBool::new(false),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_selection_cycle_until(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    lookup_timeout: Duration,
    probe_timeout: Duration,
    max_parallel: usize,
    config_generation: u64,
    preferred_candidate: Option<&Candidate>,
    now: SystemTime,
    shutdown: &AtomicBool,
) -> Result<SelectionCycle, SelectionCycleError> {
    if shutdown.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(SelectionCycle {
            candidates: Vec::new(),
            results: Vec::new(),
            selection: None,
        });
    }
    let candidates = refresh_candidates_until(
        endpoints,
        bootstrap_resolvers,
        lookup_timeout,
        config_generation,
        now,
        preferred_candidate,
        shutdown,
    )?;
    let results = if candidates.is_empty()
        || targets.is_empty()
        || shutdown.load(std::sync::atomic::Ordering::Acquire)
    {
        Vec::new()
    } else {
        crate::active_doh_probe_runner::run_probe_cycle_until(
            &candidates,
            targets,
            plan,
            configured_qtypes,
            probe_timeout,
            max_parallel,
            now,
            shutdown,
        )?
    };
    Ok(SelectionCycle {
        candidates,
        results,
        selection: None,
    })
}

/// Run a complete candidate refresh, probe and selection cycle.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn run_selection_cycle(
    selector: &mut Selector,
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    lookup_timeout: Duration,
    probe_timeout: Duration,
    max_parallel: usize,
    config_generation: u64,
    now: SystemTime,
) -> Result<SelectionCycle, SelectionCycleError> {
    let previous = selector.last_selection();
    let mut cycle = prepare_selection_cycle(
        endpoints,
        bootstrap_resolvers,
        targets,
        plan,
        configured_qtypes,
        lookup_timeout,
        probe_timeout,
        max_parallel,
        config_generation,
        previous.as_ref().map(|selection| &selection.candidate),
        now,
    )?;
    cycle.selection = selector.select(&cycle.candidates, &cycle.results, now);
    Ok(cycle)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::active_doh_selector::{Policy, Selector};

    #[test]
    fn empty_configured_upstreams_withdraws_existing_selection() {
        let now = SystemTime::now();
        let mut selector = Selector::new(Policy::default());
        let active = Candidate {
            server_id: "active".into(),
            url: "https://1.1.1.1/dns-query".into(),
            hostname: "1.1.1.1".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec![],
            endpoint_probes: Vec::new(),
            selected_endpoint_ip: None,
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: Some(now),
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        let result = ProbeResult {
            server_id: "active".into(),
            domain: "health.example".into(),
            success: true,
            required: true,
            checked_at: now,
            duration: Duration::from_millis(10),
            addresses: vec![],
            dns_ok: true,
            http_checked: true,
            http_ok: true,
            http_status: Some(200),
            error: String::new(),
        };
        assert!(selector.select(&[active], &[result], now).is_some());
        let before = selector.generation();
        let cleared = run_selection_cycle(
            &mut selector,
            &[],
            &["1.1.1.1:53".parse().unwrap()],
            &[],
            ProbePlan::new(true, true),
            &[],
            Duration::from_secs(1),
            Duration::from_secs(1),
            1,
            2,
            now,
        )
        .unwrap();
        assert!(cleared.selection.is_none());
        assert_eq!(selector.generation(), before + 1);
        assert!(selector.current(now).is_none());
    }

    #[test]
    fn rejects_missing_bootstrap_resolver_before_probe_cycle() {
        let mut selector = Selector::new(Policy::default());
        let result = run_selection_cycle(
            &mut selector,
            &[],
            &[],
            &[ProbeTarget {
                domain: "health.example".into(),
                qtypes: Vec::new(),
                required: true,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            }],
            ProbePlan::new(true, true),
            &[],
            Duration::from_secs(1),
            Duration::from_secs(1),
            1,
            1,
            SystemTime::now(),
        );
        assert_eq!(
            result.unwrap_err(),
            SelectionCycleError::Bootstrap(RefreshError::NoBootstrapResolvers)
        );
    }
    #[test]
    fn cancelled_selection_cycle_returns_without_bootstrap_or_network_io() {
        let shutdown = AtomicBool::new(true);
        let cycle = prepare_selection_cycle_until(
            &[],
            &[],
            &[],
            ProbePlan::new(false, true),
            &[],
            Duration::from_secs(1),
            Duration::from_secs(1),
            1,
            1,
            None,
            SystemTime::now(),
            &shutdown,
        )
        .unwrap();
        assert!(cycle.candidates.is_empty());
        assert!(cycle.results.is_empty());
        assert!(cycle.selection.is_none());
    }
}
