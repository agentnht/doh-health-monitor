//! Bounded ActiveDoH probe execution over the pinned DoH transport.
//!
//! Each candidate is probed independently. Candidate-level workers are bounded,
//! and every network request uses the candidate's bootstrap addresses rather
//! than resolving the endpoint hostname through the system resolver.

use crate::active_doh_probe::ProbePlan;
use crate::active_doh_selector::{Candidate, ProbeResult};
use crate::doh_client;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

static NEXT_QUERY_ID: AtomicU32 = AtomicU32::new(1);
const MAX_PROBE_CYCLE_DURATION: Duration = Duration::from_secs(60);

trait ProbeTransport: Sync {
    fn send_dns_query(
        &self,
        endpoint_url: &str,
        bootstrap_ip: IpAddr,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String>;

    fn send_pinned_https_get(
        &self,
        url: &str,
        expected_host: &str,
        bootstrap_ip: IpAddr,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String>;

    fn send_dns_query_until(
        &self,
        endpoint_url: &str,
        bootstrap_ip: IpAddr,
        query: &[u8],
        timeout: Duration,
        shutdown: &AtomicBool,
    ) -> Result<Vec<u8>, String> {
        if shutdown.load(Ordering::Acquire) {
            return Err("cancelled".into());
        }
        self.send_dns_query(endpoint_url, bootstrap_ip, query, timeout)
    }

    fn send_pinned_https_get_until(
        &self,
        url: &str,
        expected_host: &str,
        bootstrap_ip: IpAddr,
        timeout: Duration,
        shutdown: &AtomicBool,
    ) -> Result<(u16, Vec<u8>), String> {
        if shutdown.load(Ordering::Acquire) {
            return Err("cancelled".into());
        }
        self.send_pinned_https_get(url, expected_host, bootstrap_ip, timeout)
    }
}

struct DohProbeTransport;

impl ProbeTransport for DohProbeTransport {
    fn send_dns_query(
        &self,
        endpoint_url: &str,
        bootstrap_ip: IpAddr,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        doh_client::send_dns_query(endpoint_url, bootstrap_ip, query, timeout)
            .map_err(|error| format!("{error:?}"))
    }

    fn send_pinned_https_get(
        &self,
        url: &str,
        expected_host: &str,
        bootstrap_ip: IpAddr,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        doh_client::send_pinned_https_get(url, expected_host, bootstrap_ip, timeout)
            .map_err(|error| format!("{error:?}"))
    }

    fn send_dns_query_until(
        &self,
        endpoint_url: &str,
        bootstrap_ip: IpAddr,
        query: &[u8],
        timeout: Duration,
        shutdown: &AtomicBool,
    ) -> Result<Vec<u8>, String> {
        doh_client::send_dns_query_cancellable(endpoint_url, bootstrap_ip, query, timeout, shutdown)
            .map_err(|error| format!("{error:?}"))
    }

    fn send_pinned_https_get_until(
        &self,
        url: &str,
        expected_host: &str,
        bootstrap_ip: IpAddr,
        timeout: Duration,
        shutdown: &AtomicBool,
    ) -> Result<(u16, Vec<u8>), String> {
        doh_client::send_pinned_https_get_cancellable(
            url,
            expected_host,
            bootstrap_ip,
            timeout,
            doh_client::MAX_HTTPS_RESPONSE,
            shutdown,
        )
        .map_err(|error| format!("{error:?}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub domain: String,
    pub qtypes: Vec<u16>,
    pub required: bool,
    pub http_url: Option<String>,
    pub expected_status: Vec<u16>,
    pub verify_oidc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeRunnerError {
    EmptyTargets,
    InvalidConcurrency,
    InvalidTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryBuildError {
    InvalidDomain,
    UnsupportedQType,
}

/// Run one health cycle with at most `max_parallel` candidate workers.
///
/// A domain succeeds when any configured QType succeeds against any pinned
/// bootstrap address. Every configured target is measured for selector scoring;
/// `stop_at_first_success` only short-circuits address attempts within one target.
#[cfg(test)]
pub fn run_probe_cycle(
    candidates: &[Candidate],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    timeout: Duration,
    max_parallel: usize,
    checked_at: SystemTime,
) -> Result<Vec<ProbeResult>, ProbeRunnerError> {
    run_probe_cycle_until(
        candidates,
        targets,
        plan,
        configured_qtypes,
        timeout,
        max_parallel,
        checked_at,
        &AtomicBool::new(false),
    )
}

/// Cancellation-aware production entry point. In-flight async HTTP requests are
/// dropped on shutdown; no new target/IP attempts start after shutdown is requested.
#[allow(clippy::too_many_arguments)]
pub fn run_probe_cycle_until(
    candidates: &[Candidate],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    timeout: Duration,
    max_parallel: usize,
    checked_at: SystemTime,
    shutdown: &AtomicBool,
) -> Result<Vec<ProbeResult>, ProbeRunnerError> {
    run_probe_cycle_with_transport(
        candidates,
        targets,
        plan,
        configured_qtypes,
        timeout,
        max_parallel,
        checked_at,
        shutdown,
        &DohProbeTransport,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_probe_cycle_with_transport(
    candidates: &[Candidate],
    targets: &[ProbeTarget],
    plan: ProbePlan,
    configured_qtypes: &[u16],
    timeout: Duration,
    max_parallel: usize,
    checked_at: SystemTime,
    shutdown: &AtomicBool,
    transport: &dyn ProbeTransport,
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

    if shutdown.load(Ordering::Acquire) {
        return Ok(Vec::new());
    }
    let worker_count = max_parallel.min(candidates.len());
    if worker_count == 0 {
        return Ok(Vec::new());
    }
    // The shared deadline must include every candidate-worker wave. Without
    // this factor, candidates queued behind the first batch receive only the
    // tail of that batch's budget and can be marked unhealthy spuriously.
    let candidate_waves = candidates.len().div_ceil(worker_count);
    let candidate_waves = candidate_waves.min(u32::MAX as usize) as u32;
    let cycle_budget = timeout
        .saturating_mul(targets.len().min(64) as u32)
        .saturating_mul(candidate_waves)
        .min(MAX_PROBE_CYCLE_DURATION);
    let cycle_deadline = Instant::now() + cycle_budget;

    let next_candidate = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(candidates.len() * targets.len()));

    std::thread::scope(|scope| {
        for worker_index in 0..worker_count {
            let next_candidate = &next_candidate;
            let results = &results;
            scope.spawn(move || {
                run_probe_worker_supervised(worker_index, shutdown, || {
                    loop {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let index = next_candidate.fetch_add(1, Ordering::Relaxed);
                        let Some(candidate) = candidates.get(index) else {
                            break;
                        };
                        let candidate_results = match catch_unwind(AssertUnwindSafe(|| {
                            probe_candidate(
                                candidate,
                                targets,
                                configured_qtypes,
                                plan,
                                timeout,
                                cycle_deadline,
                                checked_at,
                                shutdown,
                                transport,
                            )
                        })) {
                            Ok(candidate_results) => candidate_results,
                            Err(_) => {
                                crate::logging::emit(
                                    "ERROR",
                                    format_args!(
                                        "ACTIVE_DOH probe worker {worker_index} panicked while probing candidate {}; continuing",
                                        candidate.server_id
                                    ),
                                );
                                failed_candidate_results(
                                    candidate,
                                    targets,
                                    checked_at,
                                    "probe worker panicked while processing candidate",
                                )
                            }
                        };
                        results
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .extend(candidate_results);
                    }
                });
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

fn probe_worker_restart_backoff(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(5);
    Duration::from_millis(50).saturating_mul(1u32 << exponent)
}

fn run_probe_worker_supervised<F>(worker_index: usize, shutdown: &AtomicBool, mut run_worker: F)
where
    F: FnMut(),
{
    let mut failures = 0u32;
    while !shutdown.load(Ordering::Acquire) {
        let result = catch_unwind(AssertUnwindSafe(|| run_worker()));
        if result.is_ok() || shutdown.load(Ordering::Acquire) {
            break;
        }
        failures = failures.saturating_add(1);
        crate::logging::emit(
            "ERROR",
            format_args!(
                "ACTIVE_DOH probe worker supervisor restarting worker={worker_index} failures={failures}"
            ),
        );
        let deadline = Instant::now() + probe_worker_restart_backoff(failures);
        while !shutdown.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }
}

fn failed_candidate_results(
    candidate: &Candidate,
    targets: &[ProbeTarget],
    checked_at: SystemTime,
    error: &str,
) -> Vec<ProbeResult> {
    targets
        .iter()
        .map(|target| ProbeResult {
            server_id: candidate.server_id.clone(),
            domain: target.domain.clone(),
            success: false,
            required: target.required,
            checked_at,
            duration: Duration::ZERO,
            addresses: Vec::new(),
            dns_ok: false,
            http_checked: false,
            http_ok: false,
            http_status: None,
            error: error.to_string(),
        })
        .collect()
}

fn bounded_request_timeout(timeout: Duration, deadline: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero()).then_some(timeout.min(remaining))
}

fn qtypes_for_target(target: &ProbeTarget, plan: ProbePlan, configured_qtypes: &[u16]) -> Vec<u16> {
    if target.qtypes.is_empty() {
        plan.qtypes(configured_qtypes)
    } else {
        crate::active_doh_probe::normalize_qtypes(&target.qtypes)
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_candidate(
    candidate: &Candidate,
    targets: &[ProbeTarget],
    configured_qtypes: &[u16],
    plan: ProbePlan,
    timeout: Duration,
    cycle_deadline: Instant,
    checked_at: SystemTime,
    shutdown: &AtomicBool,
    transport: &dyn ProbeTransport,
) -> Vec<ProbeResult> {
    let bootstrap_ips = candidate
        .endpoint_probes
        .iter()
        .filter(|probe| probe.success)
        .filter_map(|probe| probe.ip.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    let mut output = Vec::with_capacity(targets.len());

    for target in targets {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let started = Instant::now();
        let target_qtypes = qtypes_for_target(target, plan, configured_qtypes);
        let mut dns_success = false;
        let mut website_ips = BTreeSet::new();
        let mut http_checked = false;
        let mut http_success = false;
        let mut http_status = None;
        let mut last_error = String::new();

        for qtype in &target_qtypes {
            let Ok(query) = build_query(&target.domain, *qtype) else {
                last_error = "invalid DNS probe target or QType".into();
                continue;
            };
            for bootstrap_ip in &bootstrap_ips {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(request_timeout) = bounded_request_timeout(timeout, cycle_deadline) else {
                    last_error = "probe cycle deadline exceeded".into();
                    break;
                };
                let response = match transport.send_dns_query_until(
                    &candidate.url,
                    *bootstrap_ip,
                    &query,
                    request_timeout,
                    shutdown,
                ) {
                    Ok(response) => response,
                    Err(error) => {
                        last_error = format!("DNS QType {qtype}: {error}");
                        continue;
                    }
                };
                if response.get(2).is_some_and(|flags| flags & 0x02 != 0)
                    || response.get(3).is_none_or(|rcode| rcode & 0x0f != 0)
                    || !crate::dns_cache::answer_contains_qtype(&response, *qtype)
                {
                    last_error = format!("DNS QType {qtype} returned no successful answer");
                    continue;
                }
                dns_success = true;
                if (*qtype == 1 || (*qtype == 28 && !plan.skip_ipv6))
                    && let Ok(parsed) =
                        crate::bootstrap_resolver::parse_response(&query, &response, *qtype)
                {
                    website_ips.extend(
                        parsed
                            .into_iter()
                            .filter(|ip| crate::active_doh_candidates::is_public_ip(*ip)),
                    );
                }
                break;
            }
            if cycle_deadline <= Instant::now() {
                break;
            }
            if website_ips.len() >= 8 {
                break;
            }
        }

        // DNS health is based only on the configured QTypes. If those QTypes
        // do not yield a public address, auxiliary A/AAAA lookups are used
        // solely to pin the HTTPS verification connection.
        if dns_success && website_ips.is_empty() && !shutdown.load(Ordering::Acquire) {
            for qtype in [1u16, 28u16] {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                if qtype == 28 && plan.skip_ipv6 {
                    continue;
                }
                if target_qtypes.contains(&qtype) {
                    continue;
                }
                let Ok(query) = build_query(&target.domain, qtype) else {
                    continue;
                };
                for bootstrap_ip in &bootstrap_ips {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(request_timeout) = bounded_request_timeout(timeout, cycle_deadline)
                    else {
                        last_error = "probe cycle deadline exceeded".into();
                        break;
                    };
                    let Ok(response) = transport.send_dns_query_until(
                        &candidate.url,
                        *bootstrap_ip,
                        &query,
                        request_timeout,
                        shutdown,
                    ) else {
                        continue;
                    };
                    if response.get(2).is_some_and(|flags| flags & 0x02 != 0)
                        || response.get(3).is_none_or(|rcode| rcode & 0x0f != 0)
                        || !crate::dns_cache::answer_contains_qtype(&response, qtype)
                    {
                        continue;
                    }
                    if let Ok(parsed) =
                        crate::bootstrap_resolver::parse_response(&query, &response, qtype)
                    {
                        website_ips.extend(
                            parsed
                                .into_iter()
                                .filter(|ip| crate::active_doh_candidates::is_public_ip(*ip)),
                        );
                    }
                    break;
                }
                if cycle_deadline <= Instant::now() {
                    break;
                }
                if !website_ips.is_empty() {
                    break;
                }
            }
        }

        let mut verified_addresses = BTreeSet::new();
        if dns_success && !website_ips.is_empty() {
            let default_url = format!("https://{}/", target.domain);
            let probe_url = target.http_url.as_deref().unwrap_or(&default_url);
            if target.verify_oidc
                && (!probe_url.ends_with("/.well-known/openid-configuration")
                    || probe_url.contains('?')
                    || probe_url.contains('#'))
            {
                last_error =
                    "OIDC discovery URL must be exact and contain no query or fragment".into();
            } else {
                for ip in &website_ips {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(request_timeout) = bounded_request_timeout(timeout, cycle_deadline)
                    else {
                        last_error = "probe cycle deadline exceeded".into();
                        break;
                    };
                    http_checked = true;
                    let (status, body) = match transport.send_pinned_https_get_until(
                        probe_url,
                        &target.domain,
                        *ip,
                        request_timeout,
                        shutdown,
                    ) {
                        Ok(response) => response,
                        Err(error) => {
                            last_error = format!("HTTPS probe {ip}: {error}");
                            continue;
                        }
                    };
                    http_status = Some(status);
                    if let Err(error) =
                        validate_http_response(target, &target.domain, probe_url, status, &body)
                    {
                        last_error = error;
                        continue;
                    }
                    http_success = true;
                    verified_addresses.insert(ip.to_string());
                    if plan.stop_at_first_success {
                        break;
                    }
                }
            }
        } else if !dns_success {
            if last_error.is_empty() {
                last_error = "none of the configured DNS QTypes returned an answer".into();
            }
        } else if website_ips.is_empty() && last_error.is_empty() {
            last_error =
                "DNS returned no globally routable address for pinned HTTPS verification".into();
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let success = !verified_addresses.is_empty();
        output.push(ProbeResult {
            server_id: candidate.server_id.clone(),
            domain: target.domain.clone(),
            success,
            required: target.required,
            checked_at,
            duration: started.elapsed(),
            addresses: verified_addresses.into_iter().collect(),
            dns_ok: dns_success,
            http_checked,
            http_ok: http_success,
            http_status,
            error: if success { String::new() } else { last_error },
        });
    }
    output
}

fn validate_http_response(
    target: &ProbeTarget,
    domain: &str,
    probe_url: &str,
    status: u16,
    body: &[u8],
) -> Result<(), String> {
    let is_gemini = domain.eq_ignore_ascii_case("gemini.google.com");
    let accepted = if target.expected_status.is_empty() {
        (200..400).contains(&status)
    } else {
        target.expected_status.contains(&status)
    };
    if is_gemini {
        if !(200..400).contains(&status) {
            return Err(format!("unexpected Gemini HTTP status {status}"));
        }
        let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        if [
            "not available in your country",
            "not supported in your country",
            "not available in your region",
            "not supported in your region",
            "gemini isn't currently supported",
        ]
        .iter()
        .any(|needle| body_lower.contains(needle))
        {
            return Err("Gemini regional restriction detected".into());
        }
    } else if !accepted {
        return Err(format!("unexpected HTTPS status {status}"));
    }
    if target.verify_oidc {
        let suffix = "/.well-known/openid-configuration";
        let expected_issuer = probe_url
            .strip_suffix(suffix)
            .filter(|_| !probe_url.contains('?') && !probe_url.contains('#'))
            .ok_or_else(|| {
                "OIDC discovery URL must be exact and contain no query or fragment".to_string()
            })?;
        let issuer = crate::config::json_string_field(body, "issuer");
        if issuer.as_deref() != Some(expected_issuer) {
            return Err("OIDC issuer does not match discovery URL".into());
        }
    }
    Ok(())
}

fn build_query(domain: &str, qtype: u16) -> Result<Vec<u8>, QueryBuildError> {
    if qtype == 0 {
        return Err(QueryBuildError::UnsupportedQType);
    }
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
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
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
    use crate::active_doh_selector::Selector;

    fn candidate(id: &str) -> Candidate {
        Candidate {
            server_id: id.into(),
            url: format!("https://{id}.example/dns-query"),
            hostname: format!("{id}.example"),
            ipv4: vec!["192.0.2.1".into()],
            ipv6: vec![],
            endpoint_probes: vec![crate::active_doh_selector::EndpointProbe {
                ip: "192.0.2.1".into(),
                success: true,
                duration: Duration::from_millis(5),
                source: "dns".into(),
                error: None,
            }],
            selected_endpoint_ip: Some("192.0.2.1".into()),
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: Some(SystemTime::now()),
            resolution_error: None,
            resolved_at: SystemTime::now(),
            config_generation: 1,
        }
    }

    #[test]
    fn explicit_per_domain_qtypes_override_ipv4_only_implicit_default() {
        let plan = ProbePlan::new(true, false);
        let explicit = ProbeTarget {
            domain: "v6.example".into(),
            qtypes: vec![28],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        let implicit = ProbeTarget {
            domain: "v4.example".into(),
            qtypes: Vec::new(),
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        assert_eq!(qtypes_for_target(&explicit, plan, &[]), vec![28]);
        assert_eq!(qtypes_for_target(&implicit, plan, &[]), vec![1]);
    }

    #[test]
    fn validates_http_status_oidc_issuer_and_gemini_region_policy() {
        let basic = ProbeTarget {
            domain: "example.com".into(),
            qtypes: vec![1],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        assert!(
            validate_http_response(&basic, "example.com", "https://example.com/", 200, b"ok")
                .is_ok()
        );
        let exact = ProbeTarget {
            expected_status: vec![204],
            ..basic.clone()
        };
        assert!(
            validate_http_response(&exact, "example.com", "https://example.com/", 200, b"ok")
                .is_err()
        );
        let oidc = ProbeTarget {
            domain: "accounts.example".into(),
            verify_oidc: true,
            ..basic.clone()
        };
        let discovery = "https://accounts.example/.well-known/openid-configuration";
        assert!(
            validate_http_response(
                &oidc,
                "accounts.example",
                discovery,
                200,
                br#"{"issuer":"https://accounts.example"}"#
            )
            .is_ok()
        );
        assert!(
            validate_http_response(
                &oidc,
                "accounts.example",
                discovery,
                200,
                br#"{"issuer":"https://wrong.example"}"#
            )
            .is_err()
        );
        let gemini = ProbeTarget {
            domain: "gemini.google.com".into(),
            expected_status: vec![503],
            ..basic
        };
        assert!(
            validate_http_response(
                &gemini,
                "gemini.google.com",
                "https://gemini.google.com/",
                200,
                b"Gemini is not available in your country"
            )
            .is_err()
        );
    }

    #[test]
    fn public_address_filter_rejects_private_and_documentation_ranges() {
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
        ] {
            assert!(
                !crate::active_doh_candidates::is_public_ip(raw.parse().unwrap()),
                "{raw}"
            );
        }
        assert!(crate::active_doh_candidates::is_public_ip(
            "1.1.1.1".parse().unwrap()
        ));
    }

    #[test]
    fn public_address_filter_rejects_ipv6_documentation_and_tunnel_ranges() {
        for raw in [
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
            "3f00::1",
            "3fff::1",
            "5f00::1",
        ] {
            assert!(
                !crate::active_doh_candidates::is_public_ip(raw.parse().unwrap()),
                "{raw}"
            );
        }
        assert!(crate::active_doh_candidates::is_public_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));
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
        let target = ProbeTarget {
            domain: "health.example".into(),
            qtypes: Vec::new(),
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        let plan = ProbePlan::new(true, true);
        assert_eq!(
            run_probe_cycle(
                &[candidate("one")],
                &[],
                plan,
                &[],
                Duration::from_secs(1),
                1,
                SystemTime::now()
            )
            .unwrap_err(),
            ProbeRunnerError::EmptyTargets
        );
        assert_eq!(
            run_probe_cycle(
                &[candidate("one")],
                std::slice::from_ref(&target),
                plan,
                &[],
                Duration::from_secs(1),
                0,
                SystemTime::now()
            )
            .unwrap_err(),
            ProbeRunnerError::InvalidConcurrency
        );
        assert_eq!(
            run_probe_cycle(
                &[candidate("one")],
                &[target],
                plan,
                &[],
                Duration::ZERO,
                1,
                SystemTime::now()
            )
            .unwrap_err(),
            ProbeRunnerError::InvalidTimeout
        );
    }

    #[test]
    fn empty_candidate_list_returns_empty_cycle() {
        let target = ProbeTarget {
            domain: "health.example".into(),
            qtypes: Vec::new(),
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        assert!(
            run_probe_cycle(
                &[],
                &[target],
                ProbePlan::new(true, true),
                &[],
                Duration::from_secs(1),
                2,
                SystemTime::now(),
            )
            .unwrap()
            .is_empty()
        );
    }

    #[derive(Default)]
    struct RecordingSuccessTransport {
        dns_pairs: Mutex<Vec<(String, String)>>,
        https_domains: Mutex<Vec<String>>,
        fail_dns_pair: Option<(String, String)>,
        truncated_dns: bool,
        answer_type: Option<u16>,
        dns_delay: Duration,
        https_delay: Duration,
    }

    impl ProbeTransport for RecordingSuccessTransport {
        fn send_dns_query(
            &self,
            endpoint_url: &str,
            _bootstrap_ip: IpAddr,
            query: &[u8],
            timeout: Duration,
        ) -> Result<Vec<u8>, String> {
            if !self.dns_delay.is_zero() {
                if self.dns_delay >= timeout {
                    std::thread::sleep(timeout);
                    return Err("synthetic DNS timeout".into());
                }
                std::thread::sleep(self.dns_delay);
            }
            let mut labels = Vec::new();
            let mut offset = 12;
            loop {
                let length = *query
                    .get(offset)
                    .ok_or_else(|| "truncated DNS question".to_string())?
                    as usize;
                offset += 1;
                if length == 0 {
                    break;
                }
                let end = offset + length;
                let label = query
                    .get(offset..end)
                    .ok_or_else(|| "truncated DNS label".to_string())?;
                labels.push(
                    std::str::from_utf8(label)
                        .map_err(|_| "non-UTF8 DNS label".to_string())?
                        .to_string(),
                );
                offset = end;
            }
            let domain = labels.join(".");
            self.dns_pairs
                .lock()
                .unwrap()
                .push((endpoint_url.to_string(), domain.clone()));
            if self
                .fail_dns_pair
                .as_ref()
                .is_some_and(|(candidate_url, failed_domain)| {
                    candidate_url == endpoint_url && failed_domain == &domain
                })
            {
                return Err("synthetic required-target DNS failure".into());
            }

            let qtype = u16::from_be_bytes([
                *query.get(query.len() - 4).ok_or("missing QType")?,
                *query.get(query.len() - 3).ok_or("missing QType")?,
            ]);
            let answer_type = self.answer_type.unwrap_or(qtype);
            if answer_type != 1 {
                return Err("test transport only supports A answer records".into());
            }
            let mut response = query.to_vec();
            response[2] |= 0x80;
            if self.truncated_dns {
                response[2] |= 0x02;
            }
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&answer_type.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&300u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&[1, 1, 1, 1]);
            Ok(response)
        }

        fn send_pinned_https_get(
            &self,
            _url: &str,
            expected_host: &str,
            _bootstrap_ip: IpAddr,
            timeout: Duration,
        ) -> Result<(u16, Vec<u8>), String> {
            if !self.https_delay.is_zero() {
                if self.https_delay >= timeout {
                    std::thread::sleep(timeout);
                    return Err("synthetic HTTPS timeout".into());
                }
                std::thread::sleep(self.https_delay);
            }
            self.https_domains
                .lock()
                .unwrap()
                .push(expected_host.to_string());
            Ok((200, b"ok".to_vec()))
        }
    }

    struct PanicOnceTransport {
        panicked: AtomicBool,
        success: RecordingSuccessTransport,
    }

    impl ProbeTransport for PanicOnceTransport {
        fn send_dns_query(
            &self,
            endpoint_url: &str,
            bootstrap_ip: IpAddr,
            query: &[u8],
            timeout: Duration,
        ) -> Result<Vec<u8>, String> {
            if !self.panicked.swap(true, Ordering::SeqCst) {
                panic!("injected ActiveDoH probe panic");
            }
            self.success
                .send_dns_query(endpoint_url, bootstrap_ip, query, timeout)
        }

        fn send_pinned_https_get(
            &self,
            url: &str,
            expected_host: &str,
            bootstrap_ip: IpAddr,
            timeout: Duration,
        ) -> Result<(u16, Vec<u8>), String> {
            self.success
                .send_pinned_https_get(url, expected_host, bootstrap_ip, timeout)
        }
    }

    #[test]
    fn probe_worker_survives_panicking_candidate_and_processes_next_candidate() {
        let candidates = [candidate("one"), candidate("two")];
        let target = ProbeTarget {
            domain: "health.example".into(),
            qtypes: vec![1],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        let transport = PanicOnceTransport {
            panicked: AtomicBool::new(false),
            success: RecordingSuccessTransport::default(),
        };

        let results = run_probe_cycle_with_transport(
            &candidates,
            &[target],
            ProbePlan::new(false, true),
            &[1],
            Duration::from_secs(1),
            1,
            SystemTime::now(),
            &AtomicBool::new(false),
            &transport,
        )
        .unwrap();

        assert_eq!(results.len(), 2);
        let failed = results
            .iter()
            .find(|result| result.server_id == "one")
            .unwrap();
        assert!(!failed.success);
        assert!(failed.error.contains("worker panicked"));
        let recovered = results
            .iter()
            .find(|result| result.server_id == "two")
            .unwrap();
        assert!(recovered.success && recovered.dns_ok && recovered.http_ok);
        assert!(transport.panicked.load(Ordering::SeqCst));
    }

    #[test]
    fn probe_worker_supervisor_restarts_after_unexpected_panic_with_backoff() {
        let shutdown = AtomicBool::new(false);
        let calls = AtomicUsize::new(0);
        let processed = AtomicUsize::new(0);

        run_probe_worker_supervised(13, &shutdown, || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("injected panic outside ActiveDoH candidate processing");
            }
            processed.fetch_add(1, Ordering::SeqCst);
        });

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(processed.load(Ordering::SeqCst), 1);
        assert_eq!(
            probe_worker_restart_backoff(1),
            Duration::from_millis(50)
        );
        assert_eq!(
            probe_worker_restart_backoff(2),
            Duration::from_millis(100)
        );
        assert_eq!(
            probe_worker_restart_backoff(10),
            Duration::from_millis(1600)
        );
    }

    #[test]
    fn probe_rejects_answer_section_without_requested_qtype() {
        let target = ProbeTarget {
            domain: "health.example".into(),
            qtypes: vec![2],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        let transport = RecordingSuccessTransport {
            answer_type: Some(1),
            ..Default::default()
        };
        let results = run_probe_cycle_with_transport(
            &[candidate("one")],
            &[target],
            ProbePlan::new(false, true),
            &[2],
            Duration::from_secs(1),
            1,
            SystemTime::now(),
            &AtomicBool::new(false),
            &transport,
        )
        .unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0].dns_ok);
        assert!(!results[0].success);
        assert!(!results[0].http_checked);
        assert!(transport.https_domains.lock().unwrap().is_empty());
    }

    #[test]
    fn queued_candidate_waves_receive_a_full_probe_budget() {
        let candidates = (0..7)
            .map(|index| candidate(&format!("server-{index}")))
            .collect::<Vec<_>>();
        let target = ProbeTarget {
            domain: "health.example".into(),
            qtypes: vec![1],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        };
        let transport = RecordingSuccessTransport {
            dns_delay: Duration::from_millis(20),
            https_delay: Duration::from_millis(10),
            ..Default::default()
        };
        let results = run_probe_cycle_with_transport(
            &candidates,
            &[target],
            ProbePlan::new(false, true),
            &[1],
            Duration::from_millis(50),
            6,
            SystemTime::now(),
            &AtomicBool::new(false),
            &transport,
        )
        .unwrap();
        assert_eq!(results.len(), 7);
        assert!(
            results
                .iter()
                .all(|result| result.success && result.dns_ok && result.http_ok)
        );
    }

    #[test]
    fn truncated_dns_probe_responses_are_not_counted_as_success() {
        let candidates = [candidate("one")];
        let now = SystemTime::now();
        let targets = [ProbeTarget {
            domain: "health.example".into(),
            qtypes: vec![1],
            required: true,
            http_url: None,
            expected_status: Vec::new(),
            verify_oidc: false,
        }];
        let transport = RecordingSuccessTransport {
            truncated_dns: true,
            ..Default::default()
        };
        let results = run_probe_cycle_with_transport(
            &candidates,
            &targets,
            ProbePlan::new(false, true),
            &[1],
            Duration::from_secs(1),
            1,
            now,
            &AtomicBool::new(false),
            &transport,
        )
        .unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0].dns_ok);
        assert!(!results[0].success);
        assert!(transport.https_domains.lock().unwrap().is_empty());
    }

    #[test]
    fn smartdns_disabled_still_probes_every_target_after_first_success() {
        let candidates = [candidate("one"), candidate("two")];
        let now = SystemTime::now();
        let targets = vec![
            ProbeTarget {
                domain: "first.example".into(),
                qtypes: vec![1],
                required: true,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            },
            ProbeTarget {
                domain: "second.example".into(),
                qtypes: vec![1],
                required: true,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            },
        ];
        let transport = RecordingSuccessTransport {
            fail_dns_pair: Some((
                "https://two.example/dns-query".into(),
                "second.example".into(),
            )),
            ..Default::default()
        };

        let results = run_probe_cycle_with_transport(
            &candidates,
            &targets,
            ProbePlan::new(false, true),
            &[1],
            Duration::from_secs(1),
            1,
            now,
            &AtomicBool::new(false),
            &transport,
        )
        .unwrap();

        let mut dns_pairs = transport.dns_pairs.lock().unwrap().clone();
        dns_pairs.sort();
        assert_eq!(
            dns_pairs,
            vec![
                (
                    "https://one.example/dns-query".to_string(),
                    "first.example".to_string()
                ),
                (
                    "https://one.example/dns-query".to_string(),
                    "second.example".to_string()
                ),
                (
                    "https://two.example/dns-query".to_string(),
                    "first.example".to_string()
                ),
                (
                    "https://two.example/dns-query".to_string(),
                    "second.example".to_string()
                )
            ]
        );

        let mut https_domains = transport.https_domains.lock().unwrap().clone();
        https_domains.sort();
        assert_eq!(
            https_domains,
            vec![
                "first.example".to_string(),
                "first.example".to_string(),
                "second.example".to_string()
            ]
        );
        assert_eq!(results.len(), 4);
        assert!(results.iter().any(|result| {
            result.server_id == "two" && result.domain == "second.example" && !result.success
        }));
        assert!(
            results
                .iter()
                .filter(|result| result.server_id == "one")
                .all(|result| result.success && result.required && result.dns_ok && result.http_ok)
        );

        let mut selector = Selector::new(Default::default());
        let selection = selector
            .select(&candidates, &results, now + Duration::from_millis(1))
            .expect("healthy candidate should qualify despite another candidate's failed target");
        assert_eq!(selection.candidate.server_id, "one");
        assert_eq!(selection.score, 2);
        assert_eq!(selection.check_count, 2);
    }

    #[test]
    fn results_are_deterministically_sorted_by_candidate_and_domain() {
        let targets = vec![
            ProbeTarget {
                domain: "z.example".into(),
                qtypes: Vec::new(),
                required: false,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            },
            ProbeTarget {
                domain: "a.example".into(),
                qtypes: Vec::new(),
                required: true,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            },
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
    #[test]
    fn cancelled_probe_cycle_does_not_start_transport_attempts() {
        let shutdown = AtomicBool::new(true);
        let transport = RecordingSuccessTransport::default();
        let results = run_probe_cycle_with_transport(
            &[candidate("one")],
            &[ProbeTarget {
                domain: "health.example".into(),
                qtypes: vec![1],
                required: true,
                http_url: None,
                expected_status: Vec::new(),
                verify_oidc: false,
            }],
            ProbePlan::new(false, true),
            &[1],
            Duration::from_secs(1),
            1,
            SystemTime::now(),
            &shutdown,
            &transport,
        )
        .unwrap();
        assert!(results.is_empty());
        assert!(transport.dns_pairs.lock().unwrap().is_empty());
        assert!(transport.https_domains.lock().unwrap().is_empty());
    }
}
