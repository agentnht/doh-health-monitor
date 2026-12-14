//! ActiveDoH bootstrap candidate refresh.
//!
//! Configured HTTPS upstreams are resolved only through literal bootstrap
//! resolver socket addresses. Work is bounded to six concurrent candidates and
//! sixty-four configured endpoints, then returned in deterministic ID order.

use crate::active_doh_selector::{Candidate, EndpointProbe};
use crate::bootstrap_resolver::BootstrapResolver;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_CANDIDATES: usize = 64;
pub const MAX_PARALLEL_LOOKUPS: usize = 6;
const MAX_ENDPOINT_IPS_PER_FAMILY: usize = 8;
const MAX_ENDPOINT_IPS: usize = MAX_ENDPOINT_IPS_PER_FAMILY * 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    pub server_id: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshError {
    NoBootstrapResolvers,
    InvalidTimeout,
}

#[cfg(test)]
pub fn refresh_candidates(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    timeout: Duration,
    config_generation: u64,
    now: SystemTime,
    previous_active: Option<&Candidate>,
) -> Result<Vec<Candidate>, RefreshError> {
    refresh_candidates_until(
        endpoints,
        bootstrap_resolvers,
        timeout,
        config_generation,
        now,
        previous_active,
        &AtomicBool::new(false),
    )
}

/// Cancellation-aware refresh used by the daemon shutdown path.
pub fn refresh_candidates_until(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    timeout: Duration,
    config_generation: u64,
    now: SystemTime,
    previous_active: Option<&Candidate>,
    shutdown: &AtomicBool,
) -> Result<Vec<Candidate>, RefreshError> {
    refresh_candidates_with_probe_until(
        endpoints,
        bootstrap_resolvers,
        timeout,
        config_generation,
        now,
        previous_active,
        shutdown,
        &|url, ip, probe_timeout| {
            crate::doh_client::probe_endpoint_ip_cancellable(url, ip, probe_timeout, shutdown)
                .map_err(|error| format!("{error:?}"))
        },
    )
}

/// Injectable refresh variant for deterministic tests.
#[cfg(test)]
pub fn refresh_candidates_with_probe<F>(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    timeout: Duration,
    config_generation: u64,
    now: SystemTime,
    previous_active: Option<&Candidate>,
    probe: &F,
) -> Result<Vec<Candidate>, RefreshError>
where
    F: Fn(&str, IpAddr, Duration) -> Result<Duration, String> + Sync,
{
    refresh_candidates_with_probe_until(
        endpoints,
        bootstrap_resolvers,
        timeout,
        config_generation,
        now,
        previous_active,
        &AtomicBool::new(false),
        probe,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn refresh_candidates_with_probe_until<F>(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    timeout: Duration,
    config_generation: u64,
    now: SystemTime,
    previous_active: Option<&Candidate>,
    shutdown: &AtomicBool,
    probe: &F,
) -> Result<Vec<Candidate>, RefreshError>
where
    F: Fn(&str, IpAddr, Duration) -> Result<Duration, String> + Sync,
{
    if bootstrap_resolvers.is_empty() {
        return Err(RefreshError::NoBootstrapResolvers);
    }
    if timeout.is_zero() {
        return Err(RefreshError::InvalidTimeout);
    }

    let mut ordered = endpoints.to_vec();
    ordered.sort_by(|a, b| a.server_id.cmp(&b.server_id));
    ordered.dedup_by(|a, b| a.server_id == b.server_id);
    ordered.truncate(MAX_CANDIDATES);
    if ordered.is_empty() {
        return Ok(Vec::new());
    }

    let next = AtomicUsize::new(0);
    let output = Mutex::new(Vec::with_capacity(ordered.len()));
    let workers = MAX_PARALLEL_LOOKUPS.min(ordered.len());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(endpoint) = ordered.get(index) else {
                        break;
                    };
                    let Some(hostname) = https_hostname(&endpoint.url) else {
                        continue;
                    };

                    let mut resolved_by = None;
                    let mut candidate_source = "dns".to_string();
                    let mut resolution_error = None;
                    let resolved = if shutdown.load(Ordering::Acquire) {
                        Vec::new()
                    } else {
                        match hostname.parse::<IpAddr>() {
                            Ok(ip) => {
                                candidate_source = "literal".into();
                                vec![ip]
                            }
                            Err(_) => {
                                match BootstrapResolver::new(bootstrap_resolvers.to_vec(), timeout)
                                    .and_then(|resolver| {
                                        resolver.resolve_detailed_until(&hostname, shutdown)
                                    }) {
                                    Ok(resolution) => {
                                        resolved_by =
                                            resolution.resolved_by.map(|server| server.to_string());
                                        resolution.addresses
                                    }
                                    Err(error) => {
                                        resolution_error = Some(format!("{error:?}"));
                                        Vec::new()
                                    }
                                }
                            }
                        }
                    };
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let mut ipv4 = BTreeSet::new();
                    let mut ipv6 = BTreeSet::new();
                    for ip in resolved.into_iter().filter(|ip| is_public_ip(*ip)) {
                        match ip {
                            IpAddr::V4(value) => {
                                ipv4.insert(value.to_string());
                            }
                            IpAddr::V6(value) => {
                                ipv6.insert(value.to_string());
                            }
                        }
                    }

                    // Revalidate the last pinned IPs of the selected endpoint if
                    // DNS refresh temporarily failed.
                    let mut resolved_at = now;
                    if ipv4.is_empty()
                        && ipv6.is_empty()
                        && let Some(previous) = previous_active
                        && previous.server_id == endpoint.server_id
                        && previous.hostname.eq_ignore_ascii_case(&hostname)
                        && (!previous.ipv4.is_empty() || !previous.ipv6.is_empty())
                    {
                        ipv4.extend(previous.ipv4.iter().cloned());
                        ipv6.extend(previous.ipv6.iter().cloned());
                        resolved_by = previous.resolved_by.clone();
                        resolved_at = previous.resolved_at;
                        candidate_source = "cache".into();
                    }
                    let ipv4 = ipv4
                        .into_iter()
                        .take(MAX_ENDPOINT_IPS_PER_FAMILY)
                        .collect::<BTreeSet<_>>();
                    let ipv6 = ipv6
                        .into_iter()
                        .take(MAX_ENDPOINT_IPS_PER_FAMILY)
                        .collect::<BTreeSet<_>>();
                    let probe_ips = ipv4
                        .iter()
                        .chain(ipv6.iter())
                        .filter_map(|value| value.parse::<IpAddr>().ok())
                        .collect::<Vec<_>>();
                    let (endpoint_probes, selected_endpoint_ip) = probe_endpoint_ips_until(
                        &endpoint.url,
                        &probe_ips,
                        timeout,
                        &candidate_source,
                        shutdown,
                        probe,
                    );
                    // Keep failed endpoint-probe results so the selector can
                    // apply required-check hysteresis and SmartDNS can retain a
                    // same-generation Last Known Good answer.
                    let last_probe_at = (!endpoint_probes.is_empty()).then(SystemTime::now);
                    let candidate = Candidate {
                        server_id: endpoint.server_id.clone(),
                        url: endpoint.url.clone(),
                        hostname,
                        ipv4: ipv4.into_iter().collect(),
                        ipv6: ipv6.into_iter().collect(),
                        endpoint_probes,
                        selected_endpoint_ip,
                        resolved_by,
                        candidate_source,
                        last_probe_at,
                        resolution_error,
                        resolved_at,
                        config_generation,
                    };
                    output
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(candidate);
                }
            });
        }
    });

    let mut candidates = output.into_inner().unwrap_or_else(|p| p.into_inner());
    candidates.sort_by(|a, b| a.server_id.cmp(&b.server_id));
    Ok(candidates)
}

#[cfg(test)]
fn probe_endpoint_ips<F>(
    endpoint_url: &str,
    ips: &[IpAddr],
    timeout: Duration,
    source: &str,
    probe: &F,
) -> (Vec<EndpointProbe>, Option<String>)
where
    F: Fn(&str, IpAddr, Duration) -> Result<Duration, String> + Sync,
{
    probe_endpoint_ips_until(
        endpoint_url,
        ips,
        timeout,
        source,
        &AtomicBool::new(false),
        probe,
    )
}

fn probe_endpoint_ips_until<F>(
    endpoint_url: &str,
    ips: &[IpAddr],
    timeout: Duration,
    source: &str,
    shutdown: &AtomicBool,
    probe: &F,
) -> (Vec<EndpointProbe>, Option<String>)
where
    F: Fn(&str, IpAddr, Duration) -> Result<Duration, String> + Sync,
{
    let ips = &ips[..ips.len().min(MAX_ENDPOINT_IPS)];
    if ips.is_empty() {
        return (Vec::new(), None);
    }
    let next = AtomicUsize::new(0);
    let output = Mutex::new(Vec::with_capacity(ips.len()));
    let workers = MAX_PARALLEL_LOOKUPS.min(ips.len());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(ip) = ips.get(index).copied() else {
                        break;
                    };
                    let started = Instant::now();
                    let result = probe(endpoint_url, ip, timeout.min(Duration::from_secs(5)));
                    let (success, duration, error) = match result {
                        Ok(duration) => (true, duration, None),
                        Err(error) => (false, started.elapsed(), Some(error)),
                    };
                    output
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(EndpointProbe {
                            ip: ip.to_string(),
                            success,
                            duration,
                            source: source.to_string(),
                            error,
                        });
                }
            });
        }
    });
    let mut probes = output.into_inner().unwrap_or_else(|p| p.into_inner());
    probes.sort_by(|a, b| {
        (!a.success)
            .cmp(&(!b.success))
            .then_with(|| a.duration.cmp(&b.duration))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    let selected = probes
        .iter()
        .find(|item| item.success)
        .map(|item| item.ip.clone());
    (probes, selected)
}
fn https_hostname(url: &str) -> Option<String> {
    let remainder = url.strip_prefix("https://")?;
    let authority = remainder.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || url.contains('#') {
        return None;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']')?;
        let host = &bracketed[..end];
        let suffix = &bracketed[end + 1..];
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':')?.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
        }
        host
    } else if let Some((host, raw_port)) = authority.rsplit_once(':') {
        if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if raw_port.parse::<u16>().ok()? == 0 {
            return None;
        }
        host
    } else {
        authority
    };
    if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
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
            let o = ip.octets();
            (o[0] & 0xe0) == 0x20
                && !(o[0] == 0x20 && o[1] == 0x01 && o[2] <= 0x01)
                && !(o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8)
                && !(o[0] == 0x20 && o[1] == 0x02)
                // 3f00::/8 is reserved, including the 3fff::/20 documentation prefix.
                && o[0] != 0x3f
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hostname_from_https_urls_and_handles_ip_literals() {
        assert_eq!(
            https_hostname("https://Dns.Example:8443/dns-query").as_deref(),
            Some("dns.example")
        );
        assert_eq!(
            https_hostname("https://[2606:4700:4700::1111]/dns-query").as_deref(),
            Some("2606:4700:4700::1111")
        );
        assert_eq!(https_hostname("http://dns.example/dns-query"), None);
        assert_eq!(https_hostname("https://user@dns.example/dns-query"), None);
        assert_eq!(https_hostname("https://dns.example:0/dns-query"), None);
        assert_eq!(https_hostname("https://dns.example/#fragment"), None);
    }

    #[test]
    fn validates_bootstrap_configuration_and_empty_candidate_set() {
        let now = SystemTime::now();
        assert_eq!(
            refresh_candidates(&[], &[], Duration::from_secs(1), 1, now, None),
            Err(RefreshError::NoBootstrapResolvers)
        );
        assert_eq!(
            refresh_candidates(
                &[],
                &["1.1.1.1:53".parse().unwrap()],
                Duration::ZERO,
                1,
                now,
                None
            ),
            Err(RefreshError::InvalidTimeout)
        );
        assert!(
            refresh_candidates(
                &[],
                &["1.1.1.1:53".parse().unwrap()],
                Duration::from_secs(1),
                1,
                now,
                None
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn endpoint_probe_count_is_bounded_for_large_dns_answers() {
        use std::sync::atomic::AtomicUsize;

        let ips = (1..=128)
            .map(|last| IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, last)))
            .collect::<Vec<_>>();
        let calls = AtomicUsize::new(0);
        let (probes, selected) = probe_endpoint_ips(
            "https://dns.example/dns-query",
            &ips,
            Duration::from_secs(1),
            "dns",
            &|_, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Duration::from_millis(5))
            },
        );
        assert_eq!(probes.len(), MAX_ENDPOINT_IPS);
        assert_eq!(calls.load(Ordering::Relaxed), MAX_ENDPOINT_IPS);
        assert!(selected.is_some());
    }

    #[test]
    fn rejects_reserved_and_non_global_ipv6_ranges() {
        for raw in ["3f00::1", "3fff::1", "5f00::1"] {
            assert!(!is_public_ip(raw.parse().unwrap()), "{raw}");
        }
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn endpoint_limit_is_applied_deterministically_before_resolution() {
        let endpoints = (0..70)
            .rev()
            .map(|n| UpstreamEndpoint {
                server_id: format!("server-{n:02}"),
                url: "https://1.1.1.1/dns-query".into(),
            })
            .collect::<Vec<_>>();
        let candidates = refresh_candidates_with_probe(
            &endpoints,
            &["1.1.1.1:53".parse().unwrap()],
            Duration::from_secs(1),
            7,
            SystemTime::now(),
            None,
            &|_, _, _| Ok(Duration::from_millis(5)),
        )
        .unwrap();
        assert_eq!(candidates.len(), MAX_CANDIDATES);
        assert_eq!(candidates.first().unwrap().server_id, "server-00");
        assert_eq!(candidates.last().unwrap().server_id, "server-63");
    }

    #[test]
    fn retains_previous_active_candidate_when_bootstrap_refresh_fails() {
        let now = SystemTime::now();
        let previous = Candidate {
            server_id: "active".into(),
            url: "https://active.example/dns-query".into(),
            hostname: "active.example".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec![],
            endpoint_probes: Vec::new(),
            selected_endpoint_ip: None,
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: None,
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        let candidates = refresh_candidates_with_probe(
            &[UpstreamEndpoint {
                server_id: "active".into(),
                url: previous.url.clone(),
            }],
            &["127.0.0.1:1".parse().unwrap()],
            Duration::from_millis(50),
            2,
            now,
            Some(&previous),
            &|_, _, _| Ok(Duration::from_millis(3)),
        )
        .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].ipv4, vec!["1.1.1.1"]);
        assert_eq!(candidates[0].config_generation, 2);
        assert_eq!(
            candidates[0].selected_endpoint_ip.as_deref(),
            Some("1.1.1.1")
        );
    }

    #[test]
    fn does_not_reuse_previous_ips_after_upstream_hostname_changes() {
        let now = SystemTime::now();
        let previous = Candidate {
            server_id: "active".into(),
            url: "https://old.example/dns-query".into(),
            hostname: "old.example".into(),
            ipv4: vec!["1.1.1.1".into()],
            ipv6: vec![],
            endpoint_probes: Vec::new(),
            selected_endpoint_ip: Some("1.1.1.1".into()),
            resolved_by: None,
            candidate_source: "test".into(),
            last_probe_at: None,
            resolution_error: None,
            resolved_at: now,
            config_generation: 1,
        };
        let candidates = refresh_candidates_with_probe(
            &[UpstreamEndpoint {
                server_id: "active".into(),
                url: "https://new.example/dns-query".into(),
            }],
            &["127.0.0.1:1".parse().unwrap()],
            Duration::from_millis(50),
            2,
            now,
            Some(&previous),
            &|_, _, _| panic!("stale IP must not be probed for a different hostname"),
        )
        .unwrap();

        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].ipv4.is_empty());
        assert!(candidates[0].ipv6.is_empty());
        assert_eq!(candidates[0].candidate_source, "dns");
        assert!(candidates[0].resolution_error.is_some());
        assert!(candidates[0].endpoint_probes.is_empty());
        assert!(candidates[0].selected_endpoint_ip.is_none());
    }

    #[test]
    fn keeps_unresolved_candidate_for_status_diagnostics_without_making_it_selectable() {
        let now = SystemTime::now();
        let candidates = refresh_candidates_with_probe(
            &[UpstreamEndpoint {
                server_id: "unresolved".into(),
                url: "https://unresolved.example/dns-query".into(),
            }],
            &["127.0.0.1:1".parse().unwrap()],
            Duration::from_millis(100),
            3,
            now,
            None,
            &|_, _, _| Ok(Duration::from_millis(1)),
        )
        .unwrap();
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].ipv4.is_empty());
        assert!(candidates[0].ipv6.is_empty());
        assert_eq!(candidates[0].candidate_source, "dns");
        assert!(candidates[0].resolution_error.is_some());
        assert!(candidates[0].last_probe_at.is_none());
        assert!(candidates[0].endpoint_probes.is_empty());
    }

    #[test]
    fn endpoint_probe_details_choose_fastest_success_and_keep_failures_separate() {
        let ips = [
            "1.1.1.1".parse::<IpAddr>().unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap(),
            "9.9.9.9".parse::<IpAddr>().unwrap(),
        ];
        let (probes, selected) = probe_endpoint_ips(
            "https://resolver.example/dns-query",
            &ips,
            Duration::from_secs(2),
            "dns",
            &|_, ip, _| match ip.to_string().as_str() {
                "1.1.1.1" => Ok(Duration::from_millis(25)),
                "8.8.8.8" => Ok(Duration::from_millis(10)),
                _ => Err("probe failed".into()),
            },
        );
        assert_eq!(selected.as_deref(), Some("8.8.8.8"));
        assert_eq!(probes.len(), 3);
        assert_eq!(probes[0].ip, "8.8.8.8");
        assert_eq!(probes[1].ip, "1.1.1.1");
        assert_eq!(probes[2].ip, "9.9.9.9");
        assert!(!probes[2].success);
        assert_eq!(probes[2].source, "dns");
        assert_eq!(probes[2].error.as_deref(), Some("probe failed"));
    }
}
