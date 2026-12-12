//! DNS-over-HTTPS (RFC 8484) POST transport.
//!
//! The request uses the configured HTTPS hostname for TLS SNI and certificate
//! verification, while a supplied bootstrap IP is used for the TCP connection.
//! HTTP/2 is negotiated through TLS ALPN when supported by the endpoint. The
//! connected socket peer is checked against the bootstrap IP on every response.
//! Redirects and ambient proxy settings are disabled to preserve endpoint pinning.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MAX_DOH_RESPONSE: usize = 65_535;
pub const MAX_HTTPS_RESPONSE: usize = 2 * 1024 * 1024;

fn read_limited_body(mut reader: impl Read, max_bytes: usize) -> Result<Vec<u8>, DohError> {
    let mut body = Vec::new();
    reader
        .by_ref()
        .take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| DohError::Transport)?;
    if body.len() > max_bytes {
        return Err(DohError::ResponseTooLarge);
    }
    Ok(body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DohError {
    InvalidEndpoint,
    Transport,
    HttpStatus(u16),
    InvalidContentType,
    ResponseTooLarge,
    InvalidDnsResponse,
    PeerMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HttpsEndpoint {
    host: String,
    port: u16,
}

fn parse_https_endpoint(url: &str) -> Result<HttpsEndpoint, DohError> {
    if url.contains('#') {
        return Err(DohError::InvalidEndpoint);
    }
    let remainder = url
        .strip_prefix("https://")
        .ok_or(DohError::InvalidEndpoint)?;
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(DohError::InvalidEndpoint);
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']').ok_or(DohError::InvalidEndpoint)?;
        let host = &bracketed[..close];
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| DohError::InvalidEndpoint)?;
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            443
        } else {
            suffix
                .strip_prefix(':')
                .ok_or(DohError::InvalidEndpoint)?
                .parse::<u16>()
                .map_err(|_| DohError::InvalidEndpoint)?
        };
        (host.to_owned(), port)
    } else if let Some((host, raw_port)) = authority.rsplit_once(':') {
        if raw_port.is_empty() || !raw_port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DohError::InvalidEndpoint);
        }
        let port = raw_port
            .parse::<u16>()
            .map_err(|_| DohError::InvalidEndpoint)?;
        (host.to_owned(), port)
    } else {
        (authority.to_owned(), 443)
    };

    if host.is_empty() || port == 0 || host.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(DohError::InvalidEndpoint);
    }
    Ok(HttpsEndpoint { host, port })
}

fn validate_bootstrap_ip(endpoint: &HttpsEndpoint, bootstrap_ip: IpAddr) -> Result<(), DohError> {
    if endpoint
        .host
        .parse::<IpAddr>()
        .is_ok_and(|endpoint_ip| endpoint_ip != bootstrap_ip)
    {
        return Err(DohError::InvalidEndpoint);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClientKey {
    host: String,
    port: u16,
    bootstrap_ip: IpAddr,
    timeout: Duration,
}

static PINNED_CLIENTS: OnceLock<Mutex<HashMap<ClientKey, Arc<reqwest::blocking::Client>>>> =
    OnceLock::new();

fn pinned_client(
    endpoint: &HttpsEndpoint,
    bootstrap_ip: IpAddr,
    timeout: Duration,
) -> Result<Arc<reqwest::blocking::Client>, DohError> {
    let key = ClientKey {
        host: endpoint.host.to_ascii_lowercase(),
        port: endpoint.port,
        bootstrap_ip,
        timeout,
    };
    let clients = PINNED_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut clients = clients
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(client) = clients.get(&key) {
        return Ok(Arc::clone(client));
    }
    if clients.len() >= 256 {
        clients.clear();
    }
    let resolver_address = SocketAddr::new(bootstrap_ip, 0);
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .resolve_to_addrs(&endpoint.host, &[resolver_address])
        .build()
        .map_err(|_| DohError::Transport)?;
    let client = Arc::new(client);
    clients.insert(key, Arc::clone(&client));
    Ok(client)
}

fn validate_remote_peer(
    remote_addr: Option<SocketAddr>,
    expected_ip: IpAddr,
) -> Result<(), DohError> {
    match remote_addr {
        Some(address) if address.ip() == expected_ip => Ok(()),
        Some(_) => Err(DohError::PeerMismatch),
        None => Err(DohError::Transport),
    }
}

/// A successful DoH exchange, including the actual connected socket peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohExchange {
    pub response: Vec<u8>,
    pub peer: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DnsPoolKey {
    host: String,
    port: u16,
    bootstrap_ip: IpAddr,
}

struct DnsPoolEntry {
    client: Arc<reqwest::blocking::Client>,
    last_used: Instant,
    latency_ewma: Duration,
}

const DNS_POOL_ENTRY_MAX_IDLE_AGE: Duration = Duration::from_secs(10 * 60);
const DNS_POOL_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_POOL_MAX_ENTRIES: usize = 64;
const DNS_POOL_IDLE_PER_HOST: usize = 1;
const DNS_POOL_RETRY_MIN_BUDGET: Duration = Duration::from_millis(500);

static DNS_CLIENTS: OnceLock<Mutex<HashMap<DnsPoolKey, DnsPoolEntry>>> = OnceLock::new();

fn dns_client_builder(
    endpoint: &HttpsEndpoint,
    bootstrap_ip: IpAddr,
    pooled: bool,
) -> reqwest::blocking::ClientBuilder {
    let resolver_address = SocketAddr::new(bootstrap_ip, 0);
    let mut builder = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .resolve_to_addrs(&endpoint.host, &[resolver_address]);
    if pooled {
        builder = builder
            .pool_idle_timeout(Some(DNS_POOL_CONNECTION_IDLE_TIMEOUT))
            .pool_max_idle_per_host(DNS_POOL_IDLE_PER_HOST);
    }
    builder
}

fn build_dns_client(
    endpoint: &HttpsEndpoint,
    bootstrap_ip: IpAddr,
    pooled: bool,
) -> Result<Arc<reqwest::blocking::Client>, DohError> {
    dns_client_builder(endpoint, bootstrap_ip, pooled)
        .build()
        .map(Arc::new)
        .map_err(|_| DohError::Transport)
}

fn pooled_dns_client(
    endpoint: &HttpsEndpoint,
    bootstrap_ip: IpAddr,
) -> Result<Arc<reqwest::blocking::Client>, DohError> {
    let key = DnsPoolKey {
        host: endpoint.host.to_ascii_lowercase(),
        port: endpoint.port,
        bootstrap_ip: bootstrap_ip.to_canonical(),
    };
    let pool = DNS_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut entries = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let now = Instant::now();
    entries.retain(|_, entry| now.duration_since(entry.last_used) < DNS_POOL_ENTRY_MAX_IDLE_AGE);
    if let Some(entry) = entries.get_mut(&key) {
        entry.last_used = now;
        return Ok(Arc::clone(&entry.client));
    }
    if entries.len() >= DNS_POOL_MAX_ENTRIES
        && let Some(oldest_key) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
    {
        entries.remove(&oldest_key);
    }
    let client = build_dns_client(endpoint, bootstrap_ip, true)?;
    entries.insert(
        key,
        DnsPoolEntry {
            client: Arc::clone(&client),
            last_used: now,
            latency_ewma: Duration::ZERO,
        },
    );
    Ok(client)
}

fn dns_response_is_usable_for_latency(response: &[u8]) -> bool {
    if response.len() < 4 {
        return false;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let rcode = flags & 0x000f;
    rcode != 2 && rcode != 5 && flags & 0x0200 == 0
}

fn record_pooled_dns_latency(endpoint: &HttpsEndpoint, bootstrap_ip: IpAddr, elapsed: Duration) {
    if elapsed.is_zero() {
        return;
    }
    let key = DnsPoolKey {
        host: endpoint.host.to_ascii_lowercase(),
        port: endpoint.port,
        bootstrap_ip: bootstrap_ip.to_canonical(),
    };
    let Some(pool) = DNS_CLIENTS.get() else {
        return;
    };
    let mut entries = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(entry) = entries.get_mut(&key) {
        entry.latency_ewma = if entry.latency_ewma.is_zero() {
            elapsed
        } else {
            (entry.latency_ewma * 7 + elapsed * 3) / 10
        };
        entry.last_used = Instant::now();
    }
}

/// Return the adaptive hedge delay from observed successful requests for this
/// endpoint's pinned bootstrap IPs. Unknown identities use the conservative fallback.
pub fn pooled_dns_hedge_delay(
    endpoint_url: &str,
    bootstrap_ips: &[IpAddr],
    fallback: Duration,
) -> Duration {
    let Ok(endpoint) = parse_https_endpoint(endpoint_url) else {
        return fallback;
    };
    let Some(pool) = DNS_CLIENTS.get() else {
        return fallback;
    };
    let entries = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut samples = bootstrap_ips
        .iter()
        .filter_map(|ip| {
            let key = DnsPoolKey {
                host: endpoint.host.to_ascii_lowercase(),
                port: endpoint.port,
                bootstrap_ip: ip.to_canonical(),
            };
            entries.get(&key).map(|entry| entry.latency_ewma)
        })
        .filter(|sample| !sample.is_zero())
        .collect::<Vec<_>>();
    if samples.is_empty() {
        return fallback;
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    (median + median / 2).clamp(Duration::from_millis(100), Duration::from_millis(1500))
}

fn evict_pooled_dns_client(endpoint: &HttpsEndpoint, bootstrap_ip: IpAddr) {
    let key = DnsPoolKey {
        host: endpoint.host.to_ascii_lowercase(),
        port: endpoint.port,
        bootstrap_ip: bootstrap_ip.to_canonical(),
    };
    if let Some(pool) = DNS_CLIENTS.get() {
        pool.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key);
    }
}

fn validate_dns_peer(
    remote_addr: Option<SocketAddr>,
    endpoint: &HttpsEndpoint,
    expected_ip: IpAddr,
) -> Result<SocketAddr, DohError> {
    let expected_ip = expected_ip.to_canonical();
    match remote_addr {
        Some(peer) if peer.ip().to_canonical() == expected_ip && peer.port() == endpoint.port => {
            Ok(SocketAddr::new(expected_ip, endpoint.port))
        }
        Some(_) => Err(DohError::PeerMismatch),
        None => Err(DohError::Transport),
    }
}

fn validate_dns_query(query: &[u8], timeout: Duration) -> Result<(), DohError> {
    if query.len() < 12
        || query.len() > MAX_DOH_RESPONSE
        || timeout.is_zero()
        || read_u16(query, 2).is_none_or(|flags| flags & 0x8000 != 0)
        || question(query).is_none()
    {
        return Err(DohError::InvalidDnsResponse);
    }
    Ok(())
}

fn send_dns_exchange_with_client(
    client: &reqwest::blocking::Client,
    endpoint_url: &str,
    endpoint: &HttpsEndpoint,
    bootstrap_ip: IpAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<DohExchange, DohError> {
    let response = client
        .post(endpoint_url)
        .timeout(timeout)
        .header(reqwest::header::ACCEPT, "application/dns-message")
        .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
        .body(query.to_vec())
        .send()
        .map_err(|_| DohError::Transport)?;
    let peer = validate_dns_peer(response.remote_addr(), endpoint, bootstrap_ip)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(DohError::HttpStatus(status));
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/dns-message")
    {
        return Err(DohError::InvalidContentType);
    }
    let body = read_limited_body(response, MAX_DOH_RESPONSE)?;
    if !validate_dns_response(query, &body) {
        return Err(DohError::InvalidDnsResponse);
    }
    Ok(DohExchange {
        response: body,
        peer,
    })
}

/// Send a single DNS query using a fresh HTTP client (cold probe path).
pub fn send_dns_query_observed(
    endpoint_url: &str,
    bootstrap_ip: IpAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<DohExchange, DohError> {
    validate_dns_query(query, timeout)?;
    let endpoint = parse_https_endpoint(endpoint_url)?;
    validate_bootstrap_ip(&endpoint, bootstrap_ip)?;
    let client = build_dns_client(&endpoint, bootstrap_ip, false)?;
    send_dns_exchange_with_client(
        &client,
        endpoint_url,
        &endpoint,
        bootstrap_ip,
        query,
        timeout,
    )
}

/// Cold-path compatibility wrapper. The active forwarding path uses the pooled variant.
pub fn send_dns_query(
    endpoint_url: &str,
    bootstrap_ip: IpAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DohError> {
    send_dns_query_observed(endpoint_url, bootstrap_ip, query, timeout)
        .map(|exchange| exchange.response)
}

/// Send a DNS query through a bounded, reusable HTTP connection pool.
/// A failed transport gets one fresh-client retry if at least 500 ms remain.
pub fn send_dns_query_pooled(
    endpoint_url: &str,
    bootstrap_ip: IpAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DohError> {
    validate_dns_query(query, timeout)?;
    let endpoint = parse_https_endpoint(endpoint_url)?;
    validate_bootstrap_ip(&endpoint, bootstrap_ip)?;
    let started = Instant::now();
    let client = pooled_dns_client(&endpoint, bootstrap_ip)?;
    let result = match send_dns_exchange_with_client(
        &client,
        endpoint_url,
        &endpoint,
        bootstrap_ip,
        query,
        timeout,
    ) {
        Ok(exchange) => Ok(exchange.response),
        Err(error) => {
            if matches!(&error, DohError::Transport | DohError::PeerMismatch) {
                evict_pooled_dns_client(&endpoint, bootstrap_ip);
            }
            if error != DohError::Transport
                || timeout.saturating_sub(started.elapsed()) < DNS_POOL_RETRY_MIN_BUDGET
            {
                return Err(error);
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            let retry_client = build_dns_client(&endpoint, bootstrap_ip, false)?;
            send_dns_exchange_with_client(
                &retry_client,
                endpoint_url,
                &endpoint,
                bootstrap_ip,
                query,
                remaining,
            )
            .map(|exchange| exchange.response)
        }
    };
    if result
        .as_ref()
        .is_ok_and(|response| dns_response_is_usable_for_latency(response))
    {
        record_pooled_dns_latency(&endpoint, bootstrap_ip, started.elapsed());
    }
    result
}

/// Probe a specific IP of the configured DoH endpoint itself.
///
/// Website IPs returned by health-check domains are deliberately not used here.
pub fn probe_endpoint_ip(
    endpoint_url: &str,
    bootstrap_ip: IpAddr,
    timeout: Duration,
) -> Result<Duration, DohError> {
    const QUERY: [u8; 29] = [
        0x52, 0x54, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let started = Instant::now();
    send_dns_query(endpoint_url, bootstrap_ip, &QUERY, timeout)?;
    Ok(started.elapsed())
}

/// Perform a GET request against a checked website hostname while pinning
/// the TCP connection to one DNS-derived address. TLS SNI and certificate
/// verification continue to use the URL hostname; redirects and proxies are off.
pub fn send_pinned_https_get(
    url: &str,
    expected_host: &str,
    bootstrap_ip: IpAddr,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), DohError> {
    send_pinned_https_get_with_limit(
        url,
        expected_host,
        bootstrap_ip,
        timeout,
        MAX_HTTPS_RESPONSE,
    )
}

/// Bounded pinned HTTPS GET for catalogue downloads and other callers with
/// an explicit response-size contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedHttpsGetResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub location: Option<String>,
}

pub fn send_pinned_https_get_with_limit(
    url: &str,
    expected_host: &str,
    bootstrap_ip: IpAddr,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<(u16, Vec<u8>), DohError> {
    let response = send_pinned_https_get_detailed(
        url,
        expected_host,
        bootstrap_ip,
        timeout,
        max_response_bytes,
    )?;
    Ok((response.status, response.body))
}

/// Send a pinned HTTPS POST with explicit headers and bounded response body.
/// The configured hostname remains the TLS name; the socket connects only to
/// the supplied DNS-derived bootstrap IP. Redirects and proxy environment are disabled.
pub fn send_pinned_https_post(
    url: &str,
    expected_host: &str,
    bootstrap_ip: IpAddr,
    timeout: Duration,
    headers: &[(&str, &str)],
    request_body: &[u8],
    max_response_bytes: usize,
) -> Result<PinnedHttpsGetResponse, DohError> {
    if timeout.is_zero() || max_response_bytes == 0 {
        return Err(DohError::InvalidEndpoint);
    }
    let endpoint = parse_https_endpoint(url)?;
    if endpoint.port != 443 || !endpoint.host.eq_ignore_ascii_case(expected_host) {
        return Err(DohError::InvalidEndpoint);
    }
    validate_bootstrap_ip(&endpoint, bootstrap_ip)?;
    let client = pinned_client(&endpoint, bootstrap_ip, timeout)?;
    let user_agent = format!("LucX-DoH-HealthMonitor/{}", env!("CARGO_PKG_VERSION"));
    let mut request = client
        .post(url)
        .header(reqwest::header::USER_AGENT, &user_agent)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request
        .body(request_body.to_vec())
        .send()
        .map_err(|_| DohError::Transport)?;
    validate_remote_peer(response.remote_addr(), bootstrap_ip)?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    response
        .take(max_response_bytes.saturating_add(1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| DohError::Transport)?;
    if body.len() > max_response_bytes {
        return Err(DohError::ResponseTooLarge);
    }
    Ok(PinnedHttpsGetResponse {
        status,
        body,
        location,
    })
}

/// Detailed response variant retains Location for Go-compatible Gemini
/// redirects; connection pinning, SNI and body limits are unchanged.
pub fn send_pinned_https_get_detailed(
    url: &str,
    expected_host: &str,
    bootstrap_ip: IpAddr,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<PinnedHttpsGetResponse, DohError> {
    if timeout.is_zero() || max_response_bytes == 0 {
        return Err(DohError::InvalidEndpoint);
    }
    let endpoint = parse_https_endpoint(url)?;
    if endpoint.port != 443 || !endpoint.host.eq_ignore_ascii_case(expected_host) {
        return Err(DohError::InvalidEndpoint);
    }
    validate_bootstrap_ip(&endpoint, bootstrap_ip)?;
    let client = pinned_client(&endpoint, bootstrap_ip, timeout)?;
    let user_agent = format!("LucX-DoH-HealthMonitor/{}", env!("CARGO_PKG_VERSION"));
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, &user_agent)
        .send()
        .map_err(|_| DohError::Transport)?;
    validate_remote_peer(response.remote_addr(), bootstrap_ip)?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    response
        .take(max_response_bytes.saturating_add(1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| DohError::Transport)?;
    if body.len() > max_response_bytes {
        return Err(DohError::ResponseTooLarge);
    }
    Ok(PinnedHttpsGetResponse {
        status,
        body,
        location,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Question {
    name: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn decode_name(packet: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut labels = Vec::new();
    let mut cursor = start;
    let mut next = None;
    let mut visited = std::collections::HashSet::new();
    loop {
        let length = *packet.get(cursor)?;
        match length & 0xc0 {
            0xc0 => {
                let second = *packet.get(cursor + 1)?;
                let target = (((length & 0x3f) as usize) << 8) | second as usize;
                if target >= packet.len() || !visited.insert(target) {
                    return None;
                }
                next.get_or_insert(cursor + 2);
                cursor = target;
            }
            0x00 => {
                cursor += 1;
                if length == 0 {
                    return Some((labels, next.unwrap_or(cursor)));
                }
                if length > 63 {
                    return None;
                }
                let end = cursor.checked_add(length as usize)?;
                let label = packet.get(cursor..end)?;
                labels.extend(label.iter().map(u8::to_ascii_lowercase));
                labels.push(b'.');
                cursor = end;
            }
            _ => return None,
        }
        if visited.len() > packet.len() {
            return None;
        }
    }
}

fn question(packet: &[u8]) -> Option<Question> {
    if packet.len() < 12 || read_u16(packet, 4)? != 1 {
        return None;
    }
    let (name, end) = decode_name(packet, 12)?;
    Some(Question {
        name,
        qtype: read_u16(packet, end)?,
        qclass: read_u16(packet, end + 2)?,
    })
}

pub fn validate_dns_response(query: &[u8], response: &[u8]) -> bool {
    if query.len() < 12 || response.len() < 12 || query[..2] != response[..2] {
        return false;
    }
    let query_flags = read_u16(query, 2).unwrap_or(0);
    let response_flags = read_u16(response, 2).unwrap_or(0);
    if response_flags & 0x8000 == 0
        || response_flags & 0x7800 != query_flags & 0x7800
        || read_u16(response, 4) != Some(1)
    {
        return false;
    }
    matches!((question(query), question(response)), (Some(q), Some(r)) if q == r)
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

    fn response() -> Vec<u8> {
        let mut packet = query();
        packet[2] |= 0x80;
        packet
    }

    #[test]
    fn doh_response_body_accepts_exact_65535_byte_limit() {
        let body = vec![0x5a; MAX_DOH_RESPONSE];
        let read = read_limited_body(std::io::Cursor::new(body.clone()), MAX_DOH_RESPONSE)
            .expect("exactly-at-limit DoH response must be accepted");
        assert_eq!(read.len(), MAX_DOH_RESPONSE);
        assert_eq!(read, body);
    }

    #[test]
    fn doh_response_body_rejects_65536_bytes() {
        let body = vec![0x5a; MAX_DOH_RESPONSE + 1];
        assert_eq!(
            read_limited_body(std::io::Cursor::new(body), MAX_DOH_RESPONSE),
            Err(DohError::ResponseTooLarge)
        );
    }

    #[test]
    fn pinned_peer_validation_accepts_only_the_bootstrap_ip() {
        let expected = "192.0.2.10".parse::<IpAddr>().unwrap();
        let correct = SocketAddr::new(expected, 443);
        let wrong = SocketAddr::new("192.0.2.11".parse().unwrap(), 443);
        assert_eq!(validate_remote_peer(Some(correct), expected), Ok(()));
        assert_eq!(
            validate_remote_peer(Some(wrong), expected),
            Err(DohError::PeerMismatch)
        );
        assert_eq!(
            validate_remote_peer(None, expected),
            Err(DohError::Transport)
        );
    }

    #[test]
    fn observed_peer_validation_checks_ip_and_port_and_canonicalizes_ipv4_mapped() {
        let endpoint = HttpsEndpoint {
            host: "resolver.example".into(),
            port: 8443,
        };
        let expected = "192.0.2.10".parse::<IpAddr>().unwrap();
        assert_eq!(
            validate_dns_peer(Some(SocketAddr::new(expected, 8443)), &endpoint, expected),
            Ok(SocketAddr::new(expected, 8443))
        );
        assert_eq!(
            validate_dns_peer(Some(SocketAddr::new(expected, 443)), &endpoint, expected),
            Err(DohError::PeerMismatch)
        );
        assert_eq!(
            validate_dns_peer(
                Some(SocketAddr::new("192.0.2.11".parse().unwrap(), 8443)),
                &endpoint,
                expected
            ),
            Err(DohError::PeerMismatch)
        );
        let mapped = "::ffff:192.0.2.10".parse::<IpAddr>().unwrap();
        assert_eq!(
            validate_dns_peer(Some(SocketAddr::new(mapped, 8443)), &endpoint, expected),
            Ok(SocketAddr::new(expected, 8443))
        );
        assert_eq!(
            validate_dns_peer(None, &endpoint, expected),
            Err(DohError::Transport)
        );
    }

    #[test]
    fn dns_pool_key_is_independent_of_request_timeout_and_normalizes_ip() {
        let endpoint = HttpsEndpoint {
            host: "Resolver.Example".into(),
            port: 443,
        };
        let v4 = "192.0.2.10".parse::<IpAddr>().unwrap();
        let mapped = "::ffff:192.0.2.10".parse::<IpAddr>().unwrap();
        let first = DnsPoolKey {
            host: endpoint.host.to_ascii_lowercase(),
            port: endpoint.port,
            bootstrap_ip: v4.to_canonical(),
        };
        let second = DnsPoolKey {
            host: endpoint.host.to_ascii_lowercase(),
            port: endpoint.port,
            bootstrap_ip: mapped.to_canonical(),
        };
        assert_eq!(first, second);
    }

    #[test]
    fn pooled_dns_client_reuses_same_endpoint_and_separates_bootstrap_ips() {
        let endpoint = HttpsEndpoint {
            host: format!("dns-pool-{}.example", std::process::id()),
            port: 443,
        };
        let first_ip = "192.0.2.10".parse::<IpAddr>().unwrap();
        let second_ip = "192.0.2.11".parse::<IpAddr>().unwrap();

        let first = pooled_dns_client(&endpoint, first_ip).unwrap();
        let reused = pooled_dns_client(&endpoint, first_ip).unwrap();
        assert!(Arc::ptr_eq(&first, &reused));

        let separately_pinned = pooled_dns_client(&endpoint, second_ip).unwrap();
        assert!(!Arc::ptr_eq(&first, &separately_pinned));

        evict_pooled_dns_client(&endpoint, first_ip);
        evict_pooled_dns_client(&endpoint, second_ip);
    }

    #[test]
    fn quality_rejected_dns_responses_do_not_train_hedge_latency() {
        let mut response = vec![0u8; 12];
        response[2] = 0x80;
        assert!(dns_response_is_usable_for_latency(&response));
        response[3] = 2;
        assert!(!dns_response_is_usable_for_latency(&response));
        response[3] = 5;
        assert!(!dns_response_is_usable_for_latency(&response));
        response[3] = 0;
        response[2] |= 0x02;
        assert!(!dns_response_is_usable_for_latency(&response));
    }

    #[test]
    fn pooled_dns_hedge_delay_uses_per_ip_ewma_and_clamps() {
        let endpoint = HttpsEndpoint {
            host: format!("hedge-{}.example", std::process::id()),
            port: 443,
        };
        let ips = [
            "192.0.2.21".parse::<IpAddr>().unwrap(),
            "192.0.2.22".parse::<IpAddr>().unwrap(),
            "192.0.2.23".parse::<IpAddr>().unwrap(),
        ];
        let pool = DNS_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
        {
            let mut entries = pool.lock().unwrap();
            for (ip, latency) in ips.iter().zip([
                Duration::from_millis(100),
                Duration::from_millis(200),
                Duration::from_millis(300),
            ]) {
                entries.insert(
                    DnsPoolKey {
                        host: endpoint.host.clone(),
                        port: endpoint.port,
                        bootstrap_ip: ip.to_canonical(),
                    },
                    DnsPoolEntry {
                        client: Arc::new(reqwest::blocking::Client::new()),
                        last_used: Instant::now(),
                        latency_ewma: latency,
                    },
                );
            }
        }

        let url = format!("https://{}/dns-query", endpoint.host);
        assert_eq!(
            pooled_dns_hedge_delay(&url, &ips, Duration::from_millis(250)),
            Duration::from_millis(300)
        );
        assert_eq!(
            pooled_dns_hedge_delay(
                &url,
                &["192.0.2.24".parse().unwrap()],
                Duration::from_millis(250)
            ),
            Duration::from_millis(250)
        );
        record_pooled_dns_latency(&endpoint, ips[0], Duration::from_millis(200));
        {
            let mut entries = pool.lock().unwrap();
            let key = DnsPoolKey {
                host: endpoint.host.clone(),
                port: endpoint.port,
                bootstrap_ip: ips[0].to_canonical(),
            };
            assert_eq!(
                entries.get(&key).unwrap().latency_ewma,
                Duration::from_millis(130)
            );
            for ip in &ips {
                let key = DnsPoolKey {
                    host: endpoint.host.clone(),
                    port: endpoint.port,
                    bootstrap_ip: ip.to_canonical(),
                };
                entries.get_mut(&key).unwrap().latency_ewma = Duration::from_millis(20);
            }
        }
        assert_eq!(
            pooled_dns_hedge_delay(&url, &ips, Duration::from_millis(250)),
            Duration::from_millis(100)
        );
        {
            let mut entries = pool.lock().unwrap();
            for ip in &ips {
                let key = DnsPoolKey {
                    host: endpoint.host.clone(),
                    port: endpoint.port,
                    bootstrap_ip: ip.to_canonical(),
                };
                entries.get_mut(&key).unwrap().latency_ewma = Duration::from_secs(2);
            }
        }
        assert_eq!(
            pooled_dns_hedge_delay(&url, &ips, Duration::from_millis(250)),
            Duration::from_millis(1500)
        );
        let mut entries = pool.lock().unwrap();
        for ip in ips {
            entries.remove(&DnsPoolKey {
                host: endpoint.host.clone(),
                port: endpoint.port,
                bootstrap_ip: ip.to_canonical(),
            });
        }
    }

    #[test]
    fn dns_client_negotiates_http2_over_tls_alpn() {
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::thread;

        // Self-signed localhost test identity. It is trusted only by this test client.
        const CERT_DER: &[u8] = &[
            0x30,0x82,0x03,0x1f,0x30,0x82,0x02,0x07,0xa0,0x03,0x02,0x01,0x02,0x02,0x14,0x60,
            0x98,0x2c,0x96,0xae,0x2b,0xf6,0x8f,0x99,0x04,0xc5,0xbb,0x70,0x73,0xac,0xdc,0xa0,
            0x92,0x97,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,
            0x00,0x30,0x14,0x31,0x12,0x30,0x10,0x06,0x03,0x55,0x04,0x03,0x0c,0x09,0x6c,0x6f,
            0x63,0x61,0x6c,0x68,0x6f,0x73,0x74,0x30,0x1e,0x17,0x0d,0x32,0x36,0x31,0x32,0x31,
            0x32,0x31,0x32,0x32,0x33,0x33,0x31,0x5a,0x17,0x0d,0x33,0x36,0x31,0x32,0x30,0x39,
            0x31,0x32,0x32,0x33,0x33,0x31,0x5a,0x30,0x14,0x31,0x12,0x30,0x10,0x06,0x03,0x55,
            0x04,0x03,0x0c,0x09,0x6c,0x6f,0x63,0x61,0x6c,0x68,0x6f,0x73,0x74,0x30,0x82,0x01,
            0x22,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,
            0x03,0x82,0x01,0x0f,0x00,0x30,0x82,0x01,0x0a,0x02,0x82,0x01,0x01,0x00,0xb9,0xb0,
            0x47,0x5a,0x3c,0x80,0x2b,0x51,0x7e,0x1a,0x47,0x89,0x07,0x64,0x6d,0x6f,0x84,0x15,
            0x2b,0xeb,0x6f,0x38,0x1c,0xfe,0xbc,0xd2,0xad,0xdf,0x99,0x33,0x01,0x36,0x35,0xc8,
            0x1f,0x6f,0x65,0xa4,0xa2,0x3d,0x6f,0x29,0x86,0xb7,0x0e,0x77,0x51,0x86,0x0a,0xb0,
            0xe0,0x57,0xc2,0x4c,0x62,0x34,0x3e,0xe1,0x1c,0x14,0xef,0xc3,0xbf,0xe9,0xdb,0x2a,
            0x3a,0x69,0xa9,0x5d,0xe3,0xbe,0x53,0x40,0xfa,0xad,0x32,0x90,0xaa,0xfc,0xe1,0xd0,
            0x09,0xbf,0x3d,0xaa,0x25,0x34,0xe2,0x7b,0x69,0xc8,0x9a,0x81,0x7c,0x8c,0xc2,0xe5,
            0xe9,0x08,0xac,0xf1,0xcd,0x6e,0x51,0x7f,0xbe,0xdf,0x69,0x3f,0x33,0x9b,0x12,0x3e,
            0xb0,0x4b,0x2d,0x76,0x45,0x2f,0xea,0x92,0x09,0x77,0x05,0x22,0x73,0x7f,0x51,0x7a,
            0x89,0x6f,0x49,0x8e,0xfc,0x0d,0x4b,0x7c,0x7e,0x3d,0xa7,0x6f,0xd8,0xba,0x7a,0xe4,
            0x5f,0x32,0x5e,0x39,0xf0,0xd5,0x58,0xcb,0x0a,0xf9,0x0f,0x82,0xf0,0xb1,0xc8,0xd1,
            0x18,0x82,0x88,0x1f,0x9b,0x11,0x63,0x06,0xf4,0x31,0x3a,0xf3,0x44,0x99,0xd2,0xab,
            0xac,0xbd,0x36,0x83,0x5a,0x4a,0x55,0x10,0x7e,0x4d,0x2e,0xa8,0xf4,0xe0,0xe7,0x40,
            0xbf,0x15,0xa7,0x49,0xf2,0x3e,0x69,0x2f,0xba,0xa4,0x42,0x83,0x8c,0x24,0x78,0xc2,
            0x38,0xf8,0xff,0xf7,0x82,0x3d,0xa2,0x0b,0xc8,0x22,0xf8,0x1e,0xc7,0xcb,0x03,0xfd,
            0xb4,0x5d,0x15,0xca,0x35,0x40,0x55,0x7c,0x66,0xc8,0x80,0xa2,0xe0,0x99,0x03,0xee,
            0xd4,0x69,0xde,0x7d,0xff,0x56,0xbe,0x8f,0xed,0xf9,0x81,0x46,0xa1,0x10,0x20,0x30,
            0x20,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,
            0x03,0x82,0x01,0x01,0x00,0x6b,0xd6,0x29,0x55,0x79,0x38,0xec,0xfe,0xb1,0x10,0x37,
            0xb7,0x86,0x10,0xdf,0x9c,0x7d,0x33,0x2a,0xb9,0xd8,0x19,0x4e,0xf7,0xba,0x3f,0x69,
            0x47,0x59,0xc1,0x30,0x52,0x11,0x6f,0x12,0xec,0xc7,0x34,0xb0,0x74,0x1d,0x34,0xa6,
            0x4f,0x86,0xe6,0xb2,0xb6,0x19,0xeb,0x8f,0x74,0x5c,0x46,0xb6,0x85,0xfd,0xd6,0x09,
            0x22,0x34,0xdc,0x5d,0x8f,0x1a,0x06,0xdc,0xc5,0xbe,0x29,0x95,0x5d,0xfb,0x57,0x04,
            0x02,0xaa,0xb9,0xb2,0xda,0x5c,0x39,0x5b,0x9a,0x50,0x8c,0x7c,0x41,0x1f,0x4f,0x20,
            0x42,0x7c,0x6f,0xc0,0xdf,0x2e,0xbe,0xad,0xcd,0xcd,0x41,0x67,0x9f,0x0a,0x76,0xd1,
            0x6f,0x7f,0x8c,0x36,0xeb,0x2b,0x97,0xb3,0x45,0xc8,0x99,0xd9,0x2c,0x5b,0x5f,0xde,
            0xff,0xb3,0x9e,0x8a,0xa1,0x45,0xe4,0xf1,0x70,0x93,0xa4,0x1b,0x6f,0xd5,0xe3,0xa7,
            0x67,0x83,0x2c,0x8e,0x7a,0xdd,0x7b,0xc6,0xbb,0x08,0x42,0xb3,0x2b,0x3b,0x25,0x68,
            0x58,0x6e,0x89,0x26,0xa8,0x0d,0xe0,0x76,0x65,0xa6,0xd5,0x65,0x99,0x72,0xa4,0xd1,
            0x98,0x62,0xf9,0xbc,0xc3,0x58,0xff,0x99,0xfb,0xe9,0x10,0x4e,0x9e,0x4c,0x07,0xcd,
            0x77,0xf2,0x75,0x4d,0x94,0x8c,0xe8,0xfb,0x1a,0xfe,0xd9,0x0f,0xb0,0x17,0xb5,0xb5,
            0x18,0xcc,0xed,0x63,0x23,0x7e,0x3e,0x51,0xb1,0xe7,0xbb,0x6c,0x1e,0xd5,0x5d,0x99,
            0x03,0x44,0x8a,0x3d,0x1f,0xd4,0xc6,0xba,0xcf,0xe5,0xa3,0xd3,0xfb,0x98,0x4f,0x22,
            0xa5,0x2e,0x42,0xe3,0xd4,0xde,0x2d,0xe8,0xc2,0xd3,0xcd,0xe3,0xf4,0x82,0x88,0x09,
            0x02,0x03,0x01,0x00,0x01,0xa3,0x69,0x30,0x67,0x30,0x1d,0x06,0x03,0x55,0x1d,0x0e,
            0x04,0x16,0x04,0x14,0xb8,0x8d,0x12,0x0f,0x4d,0x1d,0x34,0xd2,0x11,0x0e,0xa3,0xd9,
            0xb8,0x78,0x4c,0x3f,0x60,0xa8,0x73,0xbe,0x30,0x1f,0x06,0x03,0x55,0x1d,0x23,0x04,
            0x18,0x30,0x16,0x80,0x14,0xb8,0x8d,0x12,0x0f,0x4d,0x1d,0x34,0xd2,0x11,0x0e,0xa3,
            0xd9,0xb8,0x78,0x4c,0x3f,0x60,0xa8,0x73,0xbe,0x30,0x0f,0x06,0x03,0x55,0x1d,0x13,
            0x01,0x01,0xff,0x04,0x05,0x30,0x03,0x01,0x01,0xff,0x30,0x14,0x06,0x03,0x55,0x1d,
            0x11,0x04,0x0d,0x30,0x0b,0x82,0x09,0x6c,0x6f,0x63,0x61,0x6c,0x68,0x6f,0x73,0x74,
            0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x03,
            0x82,0x01,0x01,0x00,0x6b,0xd6,0x29,0x55,0x79,0x38,0xec,0xfe,0xb1,0x10,0x37,0xb7,
            0x86,0x10,0xdf,0x9c,0x7d,0x33,0x2a,0xb9,0xd8,0x19,0x4e,0xf7,0xba,0x3f,0x69,0x47,
            0x59,0xc1,0x30,0x52,0x11,0x6f,0x12,0xec,0xc7,0x34,0xb0,0x74,0x1d,0x34,0xa6,0x4f,
            0x86,0xe6,0xb2,0xb6,0x19,0xeb,0x8f,0x74,0x5c,0x46,0xb6,0x85,0xfd,0xd6,0x09,0x22,
            0x34,0xdc,0x5d,0x8f,0x1a,0x06,0xdc,0xc5,0xbe,0x29,0x95,0x5d,0xfb,0x57,0x04,0x02,
            0xaa,0xb9,0xb2,0xda,0x5c,0x39,0x5b,0x9a,0x50,0x8c,0x7c,0x41,0x1f,0x4f,0x20,0x42,
            0x7c,0x6f,0xc0,0xdf,0x2e,0xbe,0xad,0xcd,0xcd,0x41,0x67,0x9f,0x0a,0x76,0xd1,0x6f,
            0x7f,0x8c,0x36,0xeb,0x2b,0x97,0xb3,0x45,0xc8,0x99,0xd9,0x2c,0x5b,0x5f,0xde,0xff,
            0xb3,0x9e,0x8a,0xa1,0x45,0xe4,0xf1,0x70,0x93,0xa4,0x1b,0x6f,0xd5,0xe3,0xa7,0x67,
            0x83,0x2c,0x8e,0x7a,0xdd,0x7b,0xc6,0xbb,0x08,0x42,0xb3,0x2b,0x3b,0x25,0x68,0x58,
            0x6e,0x89,0x26,0xa8,0x0d,0xe0,0x76,0x65,0xa6,0xd5,0x65,0x99,0x72,0xa4,0xd1,0x98,
            0x62,0xf9,0xbc,0xc3,0x58,0xff,0x99,0xfb,0xe9,0x10,0x4e,0x9e,0x4c,0x07,0xcd,0x77,
            0xf2,0x75,0x4d,0x94,0x8c,0xe8,0xfb,0x1a,0xfe,0xd9,0x0f,0xb0,0x17,0xb5,0xb5,0x18,
            0xcc,0xed,0x63,0x23,0x7e,0x3e,0x51,0xb1,0xe7,0xbb,0x6c,0x1e,0xd5,0x5d,0x99,0x03,
            0x44,0x8a,0x3d,0x1f,0xd4,0xc6,0xba,0xcf,0xe5,0xa3,0xd3,0xfb,0x98,0x4f,0x22,0xa5,
            0x2e,0x42,0xe3,0xd4,0xde,0x2d,0xe8,0xc2,0xd3,0xcd,0xe3,0xf4,0x82,0x88,0x09,
        ];
        const KEY_DER: &[u8] = &[
            0x30,0x82,0x04,0xa7,0x02,0x01,0x00,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,
            0x0d,0x01,0x01,0x01,0x05,0x00,0x04,0x82,0x04,0x91,0x30,0x82,0x04,0x8d,0x02,0x01,
            0x00,0x02,0x82,0x01,0x01,0x00,0xb9,0xb0,0x47,0x5a,0x3c,0x80,0x2b,0x51,0x7e,0x1a,
            0x47,0x89,0x07,0x64,0x6d,0x6f,0x84,0x15,0x2b,0xeb,0x6f,0x38,0x1c,0xfe,0xbc,0xd2,
            0xad,0xdf,0x99,0x33,0x01,0x36,0x35,0xc8,0x1f,0x6f,0x65,0xa4,0xa2,0x3d,0x6f,0x29,
            0x86,0xb7,0x0e,0x77,0x51,0x86,0x0a,0xb0,0xe0,0x57,0xc2,0x4c,0x62,0x34,0x3e,0xe1,
            0x1c,0x14,0xef,0xc3,0xbf,0xe9,0xdb,0x2a,0x3a,0x69,0xa9,0x5d,0xe3,0xbe,0x53,0x40,
            0xfa,0xad,0x32,0x90,0xaa,0xfc,0xe1,0xd0,0x09,0xbf,0x3d,0xaa,0x25,0x34,0xe2,0x7b,
            0x69,0xc8,0x9a,0x81,0x7c,0x8c,0xc2,0xe5,0xe9,0x08,0xac,0xf1,0xcd,0x6e,0x51,0x7f,
            0xbe,0xdf,0x69,0x3f,0x33,0x9b,0x12,0x3e,0xb0,0x4b,0x2d,0x76,0x45,0x2f,0xea,0x92,
            0x09,0x77,0x05,0x22,0x73,0x7f,0x51,0x7a,0x89,0x6f,0x49,0x8e,0xfc,0x0d,0x4b,0x7c,
            0x7e,0x3d,0xa7,0x6f,0xd8,0xba,0x7a,0xe4,0x5f,0x32,0x5e,0x39,0xf0,0xd5,0x58,0xcb,
            0x0a,0xf9,0x0f,0x82,0xf0,0xb1,0xc8,0xd1,0x18,0x82,0x88,0x1f,0x9b,0x11,0x63,0x06,
            0xf4,0x31,0x3a,0xf3,0x44,0x99,0xd2,0xab,0xac,0xbd,0x36,0x83,0x5a,0x4a,0x55,0x10,
            0x7e,0x4d,0x2e,0xa8,0xf4,0xe0,0xe7,0x40,0xbf,0x15,0xa7,0x49,0xf2,0x3e,0x69,0x2f,
            0xba,0xa4,0x42,0x83,0x8c,0x24,0x78,0xc2,0x38,0xf8,0xff,0xf7,0x82,0x3d,0xa2,0x0b,
            0xc8,0x22,0xf8,0x1e,0xc7,0xcb,0x03,0xfd,0xb4,0x5d,0x15,0xca,0x35,0x40,0x55,0x7c,
            0x66,0xc8,0x80,0xa2,0xe0,0x99,0x03,0xee,0xd4,0x69,0xde,0x7d,0xff,0x56,0xbe,0x8f,
            0xed,0xf9,0x81,0x46,0xa1,0x10,0x20,0x30,0x20,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,
            0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x03,0x82,0x01,0x01,0x00,0x6b,0xd6,0x29,
            0x55,0x79,0x38,0xec,0xfe,0xb1,0x10,0x37,0xb7,0x86,0x10,0xdf,0x9c,0x7d,0x33,0x2a,
            0xb9,0xd8,0x19,0x4e,0xf7,0xba,0x3f,0x69,0x47,0x59,0xc1,0x30,0x52,0x11,0x6f,0x12,
            0xec,0xc7,0x34,0xb0,0x74,0x1d,0x34,0xa6,0x4f,0x86,0xe6,0xb2,0xb6,0x19,0xeb,0x8f,
            0x74,0x5c,0x46,0xb6,0x85,0xfd,0xd6,0x09,0x22,0x34,0xdc,0x5d,0x8f,0x1a,0x06,0xdc,
            0xc5,0xbe,0x29,0x95,0x5d,0xfb,0x57,0x04,0x02,0xaa,0xb9,0xb2,0xda,0x5c,0x39,0x5b,
            0x9a,0x50,0x8c,0x7c,0x41,0x1f,0x4f,0x20,0x42,0x7c,0x6f,0xc0,0xdf,0x2e,0xbe,0xad,
            0xcd,0xcd,0x41,0x67,0x9f,0x0a,0x76,0xd1,0x6f,0x7f,0x8c,0x36,0xeb,0x2b,0x97,0xb3,
            0x45,0xc8,0x99,0xd9,0x2c,0x5b,0x5f,0xde,0xff,0xb3,0x9e,0x8a,0xa1,0x45,0xe4,0xf1,
            0x70,0x93,0xa4,0x1b,0x6f,0xd5,0xe3,0xa7,0x67,0x83,0x2c,0x8e,0x7a,0xdd,0x7b,0xc6,
            0xbb,0x08,0x42,0xb3,0x2b,0x3b,0x25,0x68,0x58,0x6e,0x89,0x26,0xa8,0x0d,0xe0,0x76,
            0x65,0xa6,0xd5,0x65,0x99,0x72,0xa4,0xd1,0x98,0x62,0xf9,0xbc,0xc3,0x58,0xff,0x99,
            0xfb,0xe9,0x10,0x4e,0x9e,0x4c,0x07,0xcd,0x77,0xf2,0x75,0x4d,0x94,0x8c,0xe8,0xfb,
            0x1a,0xfe,0xd9,0x0f,0xb0,0x17,0xb5,0xb5,0x18,0xcc,0xed,0x63,0x23,0x7e,0x3e,0x51,
            0xb1,0xe7,0xbb,0x6c,0x1e,0xd5,0x5d,0x99,0x03,0x44,0x8a,0x3d,0x1f,0xd4,0xc6,0xba,
            0xcf,0xe5,0xa3,0xd3,0xfb,0x98,0x4f,0x22,0xa5,0x2e,0x42,0xe3,0xd4,0xde,0x2d,0xe8,
            0xc2,0xd3,0xcd,0xe3,0xf4,0x82,0x88,0x09,
        ];
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(CERT_DER.to_vec())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(KEY_DER.to_vec()),
                ),
            )
            .expect("test TLS identity must be valid");
        let mut server_config = server_config;
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut connection =
                rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
            while connection.is_handshaking() {
                connection.complete_io(&mut socket).unwrap();
            }
            tx.send(connection.alpn_protocol().map(ToOwned::to_owned))
                .unwrap();
        });

        let endpoint = HttpsEndpoint {
            host: "localhost".to_owned(),
            port,
        };
        let root = reqwest::Certificate::from_der(CERT_DER).unwrap();
        let client = dns_client_builder(
            &endpoint,
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .add_root_certificate(root)
        .build()
        .unwrap();
        let url = format!("https://localhost:{port}/dns-query");
        // The server intentionally closes after TLS negotiation; the HTTP request
        // is not needed to prove the ALPN protocol selected by both TLS peers.
        let _ = client.get(url).send();
        let negotiated = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("TLS server must observe the completed handshake");
        server.join().unwrap();
        assert_eq!(negotiated.as_deref(), Some(b"h2".as_slice()));
    }

    #[test]
    fn pinned_client_reuses_connection_pool_for_same_endpoint_and_pin() {
        let host = format!("reuse-{}.example", std::process::id());
        let endpoint = HttpsEndpoint { host, port: 443 };
        let timeout = Duration::from_secs(2);
        let bootstrap_ip = "192.0.2.10".parse::<IpAddr>().unwrap();

        let first = pinned_client(&endpoint, bootstrap_ip, timeout).unwrap();
        let second = pinned_client(&endpoint, bootstrap_ip, timeout).unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        let other_pin =
            pinned_client(&endpoint, "192.0.2.11".parse::<IpAddr>().unwrap(), timeout).unwrap();
        assert!(!Arc::ptr_eq(&first, &other_pin));
    }

    #[test]
    fn parses_https_authority_and_default_port() {
        assert_eq!(
            parse_https_endpoint("https://dns.example/dns-query").unwrap(),
            HttpsEndpoint {
                host: "dns.example".into(),
                port: 443
            }
        );
    }

    #[test]
    fn parses_ipv6_literal_and_custom_port() {
        assert_eq!(
            parse_https_endpoint("https://[2001:db8::1]:8443/dns-query").unwrap(),
            HttpsEndpoint {
                host: "2001:db8::1".into(),
                port: 8443
            }
        );
    }

    #[test]
    fn rejects_non_https_and_ambiguous_authorities() {
        assert_eq!(
            parse_https_endpoint("http://dns.example/dns-query"),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            parse_https_endpoint("https://user@dns.example/dns-query"),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            parse_https_endpoint("https://dns.example:0/dns-query"),
            Err(DohError::InvalidEndpoint)
        );
    }

    #[test]
    fn rejects_url_ip_that_does_not_match_bootstrap_ip() {
        let endpoint = parse_https_endpoint("https://192.0.2.1/dns-query").unwrap();
        assert_eq!(
            validate_bootstrap_ip(&endpoint, "192.0.2.2".parse().unwrap()),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            validate_bootstrap_ip(&endpoint, "192.0.2.1".parse().unwrap()),
            Ok(())
        );
    }

    #[test]
    fn pinned_https_get_rejects_host_port_and_scheme_mismatches_before_network_io() {
        let ip = "1.1.1.1".parse().unwrap();
        let timeout = Duration::from_secs(1);
        assert_eq!(
            send_pinned_https_get("http://example.com/", "example.com", ip, timeout),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            send_pinned_https_get("https://other.example/", "example.com", ip, timeout),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            send_pinned_https_get("https://example.com:8443/", "example.com", ip, timeout),
            Err(DohError::InvalidEndpoint)
        );
        assert_eq!(
            send_pinned_https_get("https://user@example.com/", "example.com", ip, timeout),
            Err(DohError::InvalidEndpoint)
        );
    }

    #[test]
    fn validates_transaction_id_opcode_and_question() {
        let query = query();
        assert!(validate_dns_response(&query, &response()));

        let mut wrong_id = response();
        wrong_id[0] ^= 1;
        assert!(!validate_dns_response(&query, &wrong_id));

        let mut wrong_question = response();
        wrong_question[13] = b'x';
        assert!(!validate_dns_response(&query, &wrong_question));

        let mut not_response = response();
        not_response[2] &= !0x80;
        assert!(!validate_dns_response(&query, &not_response));
    }

    #[test]
    fn response_validator_rejects_malformed_query_and_wrong_opcode() {
        let query = query();
        let mut malformed = query.clone();
        malformed[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(!validate_dns_response(&malformed, &response()));

        let mut wrong_opcode = response();
        wrong_opcode[2] ^= 0x08;
        assert!(!validate_dns_response(&query, &wrong_opcode));
    }

    #[test]
    fn question_name_comparison_is_case_insensitive() {
        let query = query();
        let mut answer = response();
        answer[13] = b'W';
        answer[14] = b'W';
        answer[15] = b'W';
        assert!(validate_dns_response(&query, &answer));
    }

    #[test]
    fn malformed_compression_pointer_is_rejected() {
        let mut packet = response();
        packet[12] = 0xc0;
        packet[13] = 0x0c;
        assert!(!validate_dns_response(&query(), &packet));
    }
}
