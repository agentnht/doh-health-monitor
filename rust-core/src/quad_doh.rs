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
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_RESPONSE_BYTES: usize = 65_535;
const BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_BOOTSTRAP_CACHE_ENTRIES: usize = 256;
const MAX_HTTP_CLIENTS: usize = 32;
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static NOT_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuadDohError {
    InvalidQuery,
    Bootstrap,
    Transport,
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
    expires: Instant,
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

pub struct QuadDohRuntime {
    endpoint: Endpoint,
    bootstrap: BootstrapResolver,
    bootstrap_cache: Mutex<HashMap<String, BootstrapCacheEntry>>,
    clients: Mutex<HashMap<IpAddr, Arc<Client>>>,
    timeout: Duration,
    generation: u64,
    requests: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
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
            clients: Mutex::new(HashMap::new()),
            timeout,
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            requests: AtomicU64::new(0),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            available: std::sync::atomic::AtomicBool::new(false),
            last_error: Mutex::new(None),
        })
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

    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::Acquire)
    }

    pub fn last_error(&self) -> Option<QuadDohError> {
        self.last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn resolve_bootstrap(&self, shutdown: &AtomicBool) -> Result<Vec<IpAddr>, QuadDohError> {
        if let Some(ip) = self.endpoint.literal_ip {
            return Ok(vec![ip]);
        }
        let now = Instant::now();
        {
            let mut cache = self
                .bootstrap_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.retain(|_, entry| entry.expires > now);
            if let Some(entry) = cache.get(&self.endpoint.host) {
                return Ok(entry.addresses.clone());
            }
        }
        let resolution = self
            .bootstrap
            .resolve_detailed_until(&self.endpoint.host, shutdown)
            .map_err(|error| match error {
                crate::bootstrap_resolver::BootstrapError::Cancelled => QuadDohError::Cancelled,
                crate::bootstrap_resolver::BootstrapError::Timeout => QuadDohError::Timeout,
                _ => QuadDohError::Bootstrap,
            })?;
        let addresses = resolution.addresses;
        if addresses.is_empty() {
            return Err(QuadDohError::Bootstrap);
        }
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
                addresses: addresses.clone(),
                expires: Instant::now() + BOOTSTRAP_CACHE_TTL,
            },
        );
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
            .map_err(|_| QuadDohError::Transport)?;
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
                } else {
                    QuadDohError::Transport
                }
            })?;
        self.validate_http_response(&mut response, ip, query)
    }

    pub fn resolve_query(
        &self,
        query: &[u8],
        shutdown: Option<&AtomicBool>,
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
        let result = (|| {
            let addresses = self.resolve_bootstrap(shutdown)?;
            let mut last_error = QuadDohError::Transport;
            for ip in addresses {
                if shutdown.load(Ordering::Acquire) {
                    return Err(QuadDohError::Cancelled);
                }
                let remaining = self.timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    last_error = QuadDohError::Timeout;
                    break;
                }
                match self.exchange(ip, query, remaining) {
                    Ok(response) => return Ok(response),
                    Err(error) => {
                        if error == QuadDohError::Transport
                            || error == QuadDohError::Timeout
                            || error == QuadDohError::PeerMismatch
                        {
                            self.clients
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .remove(&ip.to_canonical());
                        }
                        last_error = error;
                    }
                }
            }
            Err(last_error)
        })();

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
                if self.endpoint.literal_ip.is_none() && error != QuadDohError::Cancelled {
                    self.bootstrap_cache
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .remove(&self.endpoint.host);
                }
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

    #[test]
    fn pinned_quad_client_rejects_untrusted_tls_certificate() {
        use base64::Engine as _;
        use std::net::TcpListener;
        use std::thread;

        const CERT_BASE64: &str = "MIIBkzCCATmgAwIBAgIUUREjlLg+AOMn0ANoJCpPqHdAzxgwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMjEyMjYzMVoXDTM2MTIwOTEyMjYzMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI1/l5vqnPx3ek/sjTSjOOfR1rjWmtaYZhpwmdy7hYCY+0SWKdMW33Eyc+8Tg4pDjbGMKwWEs+X88ihl4ODhgeqNpMGcwHQYDVR0OBBYEFG3rsDit+pYiFgR0ftyrKmyMQz8kMB8GA1UdIwQYMBaAFG3rsDit+pYiFgR0ftyrKmyMQz8kMA8GA1UdEwEB/wQFMAMBAf8wFAYDVR0RBA0wC4IJbG9jYWxob3N0MAoGCCqGSM49BAMCA0gAMEUCIELG6I5kvfl4OEwZQYepw541CHprsIDYX82uEw4RPM7lAiEA6TT9QuuebeKGMdUFa64EBYYaZFO85wTMp5an5jGiu3E=";
        const KEY_BASE64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxc+XlfHV9mewlffTPka9b2UaOirDT0z+5qi9Dd1VBSWhRANCAAQjX+Xm+qc/Hd6T+yNNKM459HWuNaa1phmGnCZ3LuFgJj7RJYp0xbfcTJz7xODikONsYwrBYSz5fzyKGXg4OGB6";
        let certificate = base64::engine::general_purpose::STANDARD
            .decode(CERT_BASE64)
            .unwrap();
        let private_key = base64::engine::general_purpose::STANDARD
            .decode(KEY_BASE64)
            .unwrap();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(certificate)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(private_key),
                ),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut connection = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
            while connection.is_handshaking() {
                if connection.complete_io(&mut socket).is_err() {
                    break;
                }
            }
        });

        let bootstrap = vec!["9.9.9.9:53".parse().unwrap()];
        let url = format!("https://127.0.0.1:{port}/dns-query");
        let runtime = QuadDohRuntime::new(&url, bootstrap, Duration::from_secs(2)).unwrap();
        let client = runtime.client_for_ip("127.0.0.1".parse().unwrap()).unwrap();
        assert!(client.get(url).send().is_err());
        server.join().unwrap();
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
}
