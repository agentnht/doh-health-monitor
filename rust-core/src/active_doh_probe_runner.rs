//! Bounded ActiveDoH probe execution over the pinned DoH transport.
//!
//! Each candidate is probed independently. Candidate-level workers are bounded,
//! and every network request uses the candidate's bootstrap addresses rather
//! than resolving the endpoint hostname through the system resolver.

use crate::active_doh_probe::ProbePlan;
use crate::active_doh_selector::{Candidate, ProbeResult, Selection, Selector};
use crate::doh_client;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

static NEXT_QUERY_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub domain: String,
    pub qtypes: Vec<u16>,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeRunnerError {
    EmptyTargets,
    InvalidConcurrency,
    InvalidTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryBuildError { InvalidDomain, UnsupportedQType }

/// Run one health cycle with at most `max_parallel` candidate workers.
///
/// A domain succeeds when any configured QType succeeds against any pinned
/// bootstrap address. With SmartDNS disabled, the plan stops after the first
/// successful target; otherwise all targets are measured for selector scoring.
pub fn run_probe_cycle(
    candidates: &[Candidate],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    timeout: Duration,
    max_parallel: usize,
    checked_at: SystemTime,
) -> Result<Vec<ProbeResult>, ProbeRunnerError> {
    if targets.is_empty() {
        return Err(ProbeRunnerError::EmptyTargets);
    }
    if max_parallel == 0 {
        return Err(ProbeRunnerError::InvalidConcurrency);
    }
    if timeout.is_zero() {
        return Err(ProbeRunnerError::InvalidTimeout);
    }

    let qtypes = plan.qtypes(configured_qtypes);
    let worker_count = max_parallel.min(candidates.len());
    if worker_count == 0 {
        return Ok(Vec::new());
    }

    let next_candidate = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(candidates.len() * targets.len()));

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let index = next_candidate.fetch_add(1, Ordering::Relaxed);
                let Some(candidate) = candidates.get(index) else {
                    break;
                };
                let candidate_results = probe_candidate(
                    candidate,
                    targets,
                    &qtypes,
                    plan.stop_at_first_success,
                    timeout,
                    checked_at,
                );
                results
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .extend(candidate_results);
            });
        }
    });

    let mut output = results
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    output.sort_by(|a, b| {
        a.server_id
            .cmp(&b.server_id)
            .then_with(|| a.domain.cmp(&b.domain))
    });
    Ok(output)
}

/// Execute a probe cycle and immediately feed its complete result set to the selector.
#[allow(clippy::too_many_arguments)]
pub fn run_and_select(
    selector: &mut Selector,
    candidates: &[Candidate],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    timeout: Duration,
    max_parallel: usize,
    now: SystemTime,
) -> Result<Option<Selection>, ProbeRunnerError> {
    let results = run_probe_cycle(
        candidates, targets, plan, configured_qtypes, timeout, max_parallel, now,
    )?;
    Ok(selector.select(candidates, &results, now))
}

fn qtypes_for_target(target: &ProbeTarget, plan: ProbePlan, configured_qtypes: &[u16]) -> Vec<u16> {
    if target.qtypes.is_empty() {
        plan.qtypes(configured_qtypes)
    } else {
        crate::active_doh_probe::normalize_qtypes(&target.qtypes)
    }
}

fn probe_candidate(
    candidate: &Candidate,
    targets: &[ProbeTarget],
    qtypes: &[u16],
    stop_at_first_success: bool,
    timeout: Duration,
    checked_at: SystemTime,
) -> Vec<ProbeResult> {
    let bootstrap_ips = candidate
        .ipv4
        .iter()
        .chain(candidate.ipv6.iter())
        .filter_map(|value| value.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    let mut output = Vec::with_capacity(targets.len());

    for target in targets {
        let started = Instant::now();
        let mut success = false;
        let mut addresses = BTreeSet::new();
        let target_qtypes = qtypes_for_target(target, ProbePlan { stop_at_first_success, skip_ipv6: false }, qtypes);
        if !bootstrap_ips.is_empty() {
            for qtype in &target_qtypes {
                let Ok(query) = build_query(&target.domain, *qtype) else {
                    break;
                };
                for bootstrap_ip in &bootstrap_ips {
                    let Ok(response) = doh_client::send_dns_query(
                        &candidate.url,
                        *bootstrap_ip,
                        &query,
                        timeout,
                    ) else {
                        continue;
                    };
                    if response.get(3).is_none_or(|rcode| rcode & 0x0f != 0)
                        || response.get(6..8).is_none_or(|count| count == [0, 0])
                    {
                        continue;
                    }

                    // A valid DNS answer is sufficient for the configured
                    // check. A/AAAA answers are also retained for the pinned
                    // HTTPS verification path; they are not SmartDNS output.
                    success = true;
                    if matches!(*qtype, 1 | 28)
                        && let Ok(parsed) = crate::bootstrap_resolver::parse_response(
                            &query,
                            &response,
                            *qtype,
                        )
                    {
                        addresses.extend(parsed.into_iter().filter(is_public_ip).map(|ip| ip.to_string()));
                    }
                    break;
                }
            }
        }

        output.push(ProbeResult {
            server_id: candidate.server_id.clone(),
            domain: target.domain.clone(),
            success,
            required: target.required,
            checked_at,
            duration: started.elapsed(),
            addresses: addresses.into_iter().collect(),
        });
        if success && stop_at_first_success {
            break;
        }
    }
    output
}

/// Match the public-address filter used by the Go ActiveDoH probe path.
fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && !(a == 0 || a >= 224)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && (c == 0 || c == 2))
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 198 && b == 51 && c == 100)
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            (octets[0] & 0xe0) == 0x20 // Global unicast allocation 2000::/3.
                && !(octets[0] == 0x20 && octets[1] == 0x01 && octets[2] <= 0x01)
                && !(octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x0d && octets[3] == 0xb8)
                && !(octets[0] == 0x20 && octets[1] == 0x02)
        }
    }
}

fn build_query(domain: &str, qtype: u16) -> Result<Vec<u8>, QueryBuildError> {
    if qtype == 0 { return Err(QueryBuildError::UnsupportedQType); }
    let name = domain.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err(QueryBuildError::InvalidDomain);
    }
    let mut packet = Vec::with_capacity(name.len() + 18);
    let id = NEXT_QUERY_ID.fetch_add(1, Ordering::Relaxed) as u16;
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0; 6]);
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(QueryBuildError::InvalidDomain);
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str) -> Candidate {
        Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec!["192.0.2.1".into()],
            ipv6: vec![],
            resolved_at: SystemTime::now(),
            config_generation: 1,
        }
    }

    #[test]
    fn explicit_per_domain_qtypes_override_ipv4_only_implicit_default() {
        let plan = ProbePlan::new(true, false);
        let explicit = ProbeTarget { domain: "v6.example".into(), qtypes: vec![28], required: true };
        let implicit = ProbeTarget { domain: "v4.example".into(), qtypes: Vec::new(), required: true };
        assert_eq!(qtypes_for_target(&explicit, plan, &[]), vec![28]);
        assert_eq!(qtypes_for_target(&implicit, plan, &[]), vec![1]);
    }

    #[test]
    fn public_address_filter_rejects_private_and_documentation_ranges() {
        for raw in ["127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1"] {
            assert!(!is_public_ip(&raw.parse().unwrap()), "{raw}");
        }
        assert!(is_public_ip(&"1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn public_address_filter_rejects_ipv6_documentation_and_tunnel_ranges() {
        for raw in ["::1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1"] {
            assert!(!is_public_ip(&raw.parse().unwrap()), "{raw}");
        }
        assert!(is_public_ip(&"2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn builds_a_and_aaaa_queries_with_valid_dns_headers() {
        for qtype in [1, 28] {
            let packet = build_query("health.example.", qtype).unwrap();
            assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 1);
            assert_eq!(
                u16::from_be_bytes([packet[packet.len() - 4], packet[packet.len() - 3]]),
                qtype
            );
        }
    }

    #[test]
    fn rejects_invalid_probe_domains_and_types() {
        assert!(build_query("", 1).is_err());
        assert!(build_query("bad..example", 1).is_err());
        assert!(build_query("-bad.example", 1).is_err());
        assert!(build_query("health.example", 0).is_err());
    }

    #[test]
    fn validates_cycle_limits_before_starting_workers() {
        let target = ProbeTarget { domain: "health.example".into(), qtypes: Vec::new(), required: true };
        let plan = ProbePlan::new(true, true);
        assert_eq!(
            run_probe_cycle(&[candidate("one")], &[], plan, &[], Duration::from_secs(1), 1, SystemTime::now()).unwrap_err(),
            ProbeRunnerError::EmptyTargets
        );
        assert_eq!(
            run_probe_cycle(&[candidate("one")], &[target.clone()], plan, &[], Duration::from_secs(1), 0, SystemTime::now()).unwrap_err(),
            ProbeRunnerError::InvalidConcurrency
        );
        assert_eq!(
            run_probe_cycle(&[candidate("one")], &[target], plan, &[], Duration::ZERO, 1, SystemTime::now()).unwrap_err(),
            ProbeRunnerError::InvalidTimeout
        );
    }

    #[test]
    fn empty_candidate_list_returns_empty_cycle() {
        let target = ProbeTarget { domain: "health.example".into(), qtypes: Vec::new(), required: true };
        assert!(run_probe_cycle(
            &[],
            &[target],
            ProbePlan::new(true, true),
            &[],
            Duration::from_secs(1),
            2,
            SystemTime::now(),
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn results_are_deterministically_sorted_by_candidate_and_domain() {
        let targets = vec![
            ProbeTarget { domain: "z.example".into(), qtypes: Vec::new(), required: false },
            ProbeTarget { domain: "a.example".into(), qtypes: Vec::new(), required: true },
        ];
        // Invalid network destinations fail quickly, but still produce a
        // complete result matrix without leaking worker threads.
        let mut one = candidate("one");
        one.url = "https://127.0.0.1:1/dns-query".into();
        one.ipv4 = vec!["127.0.0.1".into()];
        let results = run_probe_cycle(
            &[candidate("two"), one],
            &targets,
            ProbePlan::new(true, true),
            &[1],
            Duration::from_millis(50),
            2,
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0].server_id, "one");
        assert_eq!(results[0].domain, "a.example");
        assert_eq!(results[3].server_id, "two");
        assert_eq!(results[3].domain, "z.example");
    }
}
