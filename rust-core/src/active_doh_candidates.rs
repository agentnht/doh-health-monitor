//! ActiveDoH bootstrap candidate refresh.
//!
//! Configured HTTPS upstreams are resolved only through literal bootstrap
//! resolver socket addresses. Work is bounded to six concurrent candidates and
//! sixty-four configured endpoints, then returned in deterministic ID order.

use crate::active_doh_selector::Candidate;
use crate::bootstrap_resolver::BootstrapResolver;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

pub const MAX_CANDIDATES: usize = 64;
pub const MAX_PARALLEL_LOOKUPS: usize = 6;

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

pub fn refresh_candidates(
    endpoints: &[UpstreamEndpoint],
    bootstrap_resolvers: &[SocketAddr],
    timeout: Duration,
    config_generation: u64,
    now: SystemTime,
    previous_active: Option<&Candidate>,
) -> Result<Vec<Candidate>, RefreshError> {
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
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(endpoint) = ordered.get(index) else { break };
                let Some(hostname) = https_hostname(&endpoint.url) else { continue };

                let resolved = match hostname.parse::<IpAddr>() {
                    Ok(ip) => vec![ip],
                    Err(_) => BootstrapResolver::new(bootstrap_resolvers.to_vec(), timeout)
                        .and_then(|resolver| resolver.resolve(&hostname))
                        .unwrap_or_default(),
                };
                let mut ipv4 = BTreeSet::new();
                let mut ipv6 = BTreeSet::new();
                for ip in resolved.into_iter().filter(|ip| is_public_ip(*ip)) {
                    match ip {
                        IpAddr::V4(value) => { ipv4.insert(value.to_string()); }
                        IpAddr::V6(value) => { ipv6.insert(value.to_string()); }
                    }
                }

                // A failed refresh is not proof that the currently selected
                // endpoint is unhealthy. Keep its previous pinned addresses,
                // matching the Go runtime's active-endpoint revalidation path.
                let mut resolved_at = now;
                if ipv4.is_empty() && ipv6.is_empty()
                    && let Some(previous) = previous_active
                    && previous.server_id == endpoint.server_id
                    && (!previous.ipv4.is_empty() || !previous.ipv6.is_empty())
                {
                    ipv4.extend(previous.ipv4.iter().cloned());
                    ipv6.extend(previous.ipv6.iter().cloned());
                    resolved_at = now;
                }

                if ipv4.is_empty() && ipv6.is_empty() { continue; }
                let candidate = Candidate {
                    server_id: endpoint.server_id.clone(),
                    url: endpoint.url.clone(),
                    hostname,
                    ipv4: ipv4.into_iter().collect(),
                    ipv6: ipv6.into_iter().collect(),
                    endpoint_probes: Vec::new(),
                    selected_endpoint_ip: None,
                    resolved_at,
                    config_generation,
                };
                output.lock().unwrap_or_else(|p| p.into_inner()).push(candidate);
            });
        }
    });

    let mut candidates = output.into_inner().unwrap_or_else(|p| p.into_inner());
    candidates.sort_by(|a, b| a.server_id.cmp(&b.server_id));
    Ok(candidates)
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
            if port == 0 { return None; }
        }
        host
    } else if let Some((host, raw_port)) = authority.rsplit_once(':') {
        if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if raw_port.parse::<u16>().ok()? == 0 { return None; }
        host
    } else {
        authority
    };
    if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn is_public_ip(ip: IpAddr) -> bool {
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hostname_from_https_urls_and_handles_ip_literals() {
        assert_eq!(https_hostname("https://Dns.Example:8443/dns-query").as_deref(), Some("dns.example"));
        assert_eq!(https_hostname("https://[2606:4700:4700::1111]/dns-query").as_deref(), Some("2606:4700:4700::1111"));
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
            refresh_candidates(&[], &["1.1.1.1:53".parse().unwrap()], Duration::ZERO, 1, now, None),
            Err(RefreshError::InvalidTimeout)
        );
        assert!(refresh_candidates(
            &[], &["1.1.1.1:53".parse().unwrap()], Duration::from_secs(1), 1, now, None
        ).unwrap().is_empty());
    }

    #[test]
    fn endpoint_limit_is_applied_deterministically_before_resolution() {
        let endpoints = (0..70).rev().map(|n| UpstreamEndpoint {
            server_id: format!("server-{n:02}"),
            url: "https://1.1.1.1/dns-query".into(),
        }).collect::<Vec<_>>();
        let candidates = refresh_candidates(
            &endpoints,
            &["1.1.1.1:53".parse().unwrap()],
            Duration::from_secs(1),
            7,
            SystemTime::now(),
            None,
        ).unwrap();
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
            resolved_at: now,
            config_generation: 1,
        };
        let candidates = refresh_candidates(
            &[UpstreamEndpoint {
                server_id: "active".into(),
                url: previous.url.clone(),
            }],
            &["127.0.0.1:1".parse().unwrap()],
            Duration::from_millis(50),
            2,
            now,
            Some(&previous),
        ).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].ipv4, vec!["1.1.1.1"]);
        assert_eq!(candidates[0].config_generation, 2);
    }
}
