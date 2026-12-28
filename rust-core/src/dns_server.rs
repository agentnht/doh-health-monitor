//! Bounded UDP/TCP DNS listener runtime.
//!
//! The transport layer deliberately accepts a handler callback. This keeps
//! packet scheduling/framing independent from the resolver and makes it
//! possible to port and parity-test the Go request pipeline in isolation.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_DNS_MESSAGE: usize = 65_535;
pub const UDP_RESPONSE_LIMIT: usize = 512;
pub(crate) const SERVER_UDP_PAYLOAD_SIZE: u16 = 4096;
const MAX_UDP_RESPONSE_LIMIT: usize = SERVER_UDP_PAYLOAD_SIZE as usize;
const UDP_QUEUE_CAPACITY: usize = 256;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_READ_POLL_INTERVAL: Duration = Duration::from_millis(100);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
pub type DnsHandler = dyn Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static;
pub type PeerDnsHandler = dyn Fn(&[u8], SocketAddr) -> Vec<u8> + Send + Sync + 'static;

#[derive(Clone, Copy, Debug)]
pub struct DnsServerConfig {
    pub udp_workers: usize,
    pub tcp_max_connections: usize,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            udp_workers: 32,
            tcp_max_connections: 128,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsServerStats {
    pub udp_received: usize,
    pub udp_dropped: usize,
    pub tcp_accepted: usize,
    pub tcp_rejected: usize,
    pub active_udp: usize,
    pub udp_queue_depth: usize,
    pub active_tcp: usize,
}

#[derive(Default)]
pub struct DnsServerCounters {
    udp_received: AtomicUsize,
    udp_dropped: AtomicUsize,
    tcp_accepted: AtomicUsize,
    tcp_rejected: AtomicUsize,
    active_udp: AtomicUsize,
    udp_queue_depth: AtomicUsize,
    active_tcp: AtomicUsize,
}

impl DnsServerCounters {
    pub fn snapshot(&self) -> DnsServerStats {
        DnsServerStats {
            udp_received: self.udp_received.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            tcp_accepted: self.tcp_accepted.load(Ordering::Relaxed),
            tcp_rejected: self.tcp_rejected.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
            udp_queue_depth: self.udp_queue_depth.load(Ordering::Relaxed),
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
        }
    }
}

struct UdpJob {
    peer: SocketAddr,
    packet: Vec<u8>,
}

fn run_udp_worker_loop<F, P>(
    receiver: Arc<Mutex<mpsc::Receiver<UdpJob>>>,
    stop: Arc<AtomicBool>,
    counters: Arc<DnsServerCounters>,
    worker_index: usize,
    mut before_receive: P,
    mut handle_job: F,
) where
    F: FnMut(UdpJob),
    P: FnMut(),
{
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        before_receive();
        let job = {
            let guard = receiver.lock().unwrap_or_else(|p| p.into_inner());
            guard.recv_timeout(Duration::from_millis(100))
        };
        let job = match job {
            Ok(job) => job,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        counters.udp_queue_depth.fetch_sub(1, Ordering::Relaxed);
        counters.active_udp.fetch_add(1, Ordering::Relaxed);
        let _active = ActiveUdp(Arc::clone(&counters));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_job(job))).is_err() {
            crate::logging::emit(
                "ERROR",
                format_args!(
                    "DNS_UDP worker {worker_index} recovered from a request-processing panic"
                ),
            );
        }
    }
}

fn udp_worker_restart_backoff(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(5);
    Duration::from_millis(50).saturating_mul(1u32 << exponent)
}

fn run_udp_worker_supervised<F, P>(
    receiver: Arc<Mutex<mpsc::Receiver<UdpJob>>>,
    stop: Arc<AtomicBool>,
    counters: Arc<DnsServerCounters>,
    worker_index: usize,
    mut before_receive: P,
    mut handle_job: F,
) where
    F: FnMut(UdpJob),
    P: FnMut(),
{
    let mut failures = 0u32;
    while !stop.load(Ordering::Acquire) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_udp_worker_loop(
                Arc::clone(&receiver),
                Arc::clone(&stop),
                Arc::clone(&counters),
                worker_index,
                &mut before_receive,
                &mut handle_job,
            );
        }));
        if result.is_ok() || stop.load(Ordering::Acquire) {
            break;
        }
        failures = failures.saturating_add(1);
        crate::logging::emit(
            "ERROR",
            format_args!(
                "DNS_UDP worker supervisor restarting worker={worker_index} failures={failures}"
            ),
        );
        let deadline = Instant::now() + udp_worker_restart_backoff(failures);
        while !stop.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }
}

/// Serve DNS/UDP on an already-bound socket. The caller owns lifecycle and
/// supplies an atomic shutdown flag shared with the TCP listener.
#[cfg(test)]
pub fn serve_udp(
    socket: UdpSocket,
    handler: Arc<DnsHandler>,
    stop: Arc<AtomicBool>,
    config: DnsServerConfig,
    counters: Arc<DnsServerCounters>,
) -> io::Result<()> {
    let peer_handler: Arc<PeerDnsHandler> = Arc::new(move |packet, _peer| handler(packet));
    serve_udp_with_peer(socket, peer_handler, stop, config, counters)
}

pub fn serve_udp_with_peer(
    socket: UdpSocket,
    handler: Arc<PeerDnsHandler>,
    stop: Arc<AtomicBool>,
    config: DnsServerConfig,
    counters: Arc<DnsServerCounters>,
) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let sender_socket = socket.try_clone()?;
    let (tx, rx) = mpsc::sync_channel::<UdpJob>(UDP_QUEUE_CAPACITY);
    let receiver = Arc::new(Mutex::new(rx));
    let send_errors = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();

    for worker_index in 0..config.udp_workers.clamp(1, 64) {
        let receiver = Arc::clone(&receiver);
        let socket = sender_socket.try_clone()?;
        let handler = Arc::clone(&handler);
        let stop = Arc::clone(&stop);
        let counters = Arc::clone(&counters);
        let send_errors = Arc::clone(&send_errors);
        workers.push(thread::spawn(move || {
            run_udp_worker_supervised(
                receiver,
                stop,
                counters,
                worker_index,
                || {},
                move |job| {
                    if job.packet.len() < 12 || is_response(&job.packet) {
                        return;
                    }
                    let response = invoke_peer_handler(&handler, &job.packet, job.peer);
                    if response.is_empty() {
                        return;
                    }
                    let response = truncate_udp_response(response, udp_response_limit(&job.packet));
                    if socket.send_to(&response, job.peer).is_err() {
                        send_errors.fetch_add(1, Ordering::Relaxed);
                    }
                },
            );
        }));
    }

    let mut buffer = vec![0u8; MAX_DNS_MESSAGE];
    while !stop.load(Ordering::Acquire) {
        match socket.recv_from(&mut buffer) {
            Ok((length, peer)) => {
                counters.udp_received.fetch_add(1, Ordering::Relaxed);
                let packet = buffer[..length].to_vec();
                if packet.len() < 12 || is_response(&packet) {
                    continue;
                }
                counters.udp_queue_depth.fetch_add(1, Ordering::Relaxed);
                match tx.try_send(UdpJob { peer, packet }) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(job)) => {
                        counters.udp_queue_depth.fetch_sub(1, Ordering::Relaxed);
                        counters.udp_dropped.fetch_add(1, Ordering::Relaxed);
                        let response = servfail_response(&job.packet);
                        if sender_socket.send_to(&response, job.peer).is_err() {
                            send_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        counters.udp_queue_depth.fetch_sub(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => {
                crate::logging::emit(
                    "ERROR",
                    format_args!("DNS_UDP listener receive failed: {error}"),
                );
                drop(tx);
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(error);
            }
        }
    }
    drop(tx);
    for worker in workers {
        let _ = worker.join();
    }
    let stats = counters.snapshot();
    crate::logging::emit(
        if stats.udp_dropped > 0 {
            "WARN"
        } else {
            "INFO"
        },
        format_args!(
            "DNS_UDP listener stopped received={} dropped={} send_errors={} active={} queue_depth={}",
            stats.udp_received,
            stats.udp_dropped,
            send_errors.load(Ordering::Relaxed),
            stats.active_udp,
            stats.udp_queue_depth
        ),
    );
    Ok(())
}

/// Serve DNS/TCP with a hard connection cap and DNS-over-TCP length framing.
#[cfg(test)]
pub fn serve_tcp(
    listener: TcpListener,
    handler: Arc<DnsHandler>,
    stop: Arc<AtomicBool>,
    config: DnsServerConfig,
    counters: Arc<DnsServerCounters>,
) -> io::Result<()> {
    let peer_handler: Arc<PeerDnsHandler> = Arc::new(move |packet, _peer| handler(packet));
    serve_tcp_with_peer(listener, peer_handler, stop, config, counters)
}

pub fn serve_tcp_with_peer(
    listener: TcpListener,
    handler: Arc<PeerDnsHandler>,
    stop: Arc<AtomicBool>,
    config: DnsServerConfig,
    counters: Arc<DnsServerCounters>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    let connection_errors = Arc::new(AtomicUsize::new(0));
    let mut connections = Vec::new();

    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let previous = active.fetch_add(1, Ordering::AcqRel);
                if previous >= config.tcp_max_connections.clamp(1, 512) {
                    active.fetch_sub(1, Ordering::AcqRel);
                    counters.tcp_rejected.fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                }
                counters.tcp_accepted.fetch_add(1, Ordering::Relaxed);
                counters.active_tcp.fetch_add(1, Ordering::Relaxed);
                let handler = Arc::clone(&handler);
                let stop = Arc::clone(&stop);
                let active = Arc::clone(&active);
                let connection_counters = Arc::clone(&counters);
                let connection_errors = Arc::clone(&connection_errors);
                connections.push(thread::spawn(move || {
                    let _guard = ActiveConnection(active, connection_counters);
                    if handle_tcp_connection(stream, peer, &handler, &stop).is_err() {
                        connection_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                crate::logging::emit(
                    "ERROR",
                    format_args!("DNS_TCP listener accept failed: {error}"),
                );
                return Err(error);
            }
        }
        connections.retain(|thread| !thread.is_finished());
    }

    for connection in connections {
        let _ = connection.join();
    }
    let stats = counters.snapshot();
    crate::logging::emit(
        if stats.tcp_rejected > 0 || connection_errors.load(Ordering::Relaxed) > 0 {
            "WARN"
        } else {
            "INFO"
        },
        format_args!(
            "DNS_TCP listener stopped accepted={} rejected={} connection_errors={} active={}",
            stats.tcp_accepted,
            stats.tcp_rejected,
            connection_errors.load(Ordering::Relaxed),
            stats.active_tcp
        ),
    );
    Ok(())
}

struct ActiveConnection(Arc<AtomicUsize>, Arc<DnsServerCounters>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
        self.1.active_tcp.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ActiveUdp(Arc<DnsServerCounters>);

impl Drop for ActiveUdp {
    fn drop(&mut self) {
        self.0.active_udp.fetch_sub(1, Ordering::Relaxed);
    }
}

fn read_tcp_exact_or_shutdown(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    stop: &AtomicBool,
    last_activity: &mut Instant,
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buffer.len() {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                offset += read;
                *last_activity = Instant::now();
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                if last_activity.elapsed() >= TCP_IDLE_TIMEOUT {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    handler: &Arc<PeerDnsHandler>,
    stop: &AtomicBool,
) -> io::Result<()> {
    stream.set_read_timeout(Some(TCP_READ_POLL_INTERVAL))?;
    stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT))?;
    let mut last_activity = Instant::now();
    loop {
        let mut length = [0u8; 2];
        match read_tcp_exact_or_shutdown(&mut stream, &mut length, stop, &mut last_activity) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(error)
                if error.kind() == io::ErrorKind::UnexpectedEof
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let size = u16::from_be_bytes(length) as usize;
        if !(12..=MAX_DNS_MESSAGE).contains(&size) {
            return Ok(());
        }
        let mut query = vec![0u8; size];
        match read_tcp_exact_or_shutdown(&mut stream, &mut query, stop, &mut last_activity) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(error)
                if error.kind() == io::ErrorKind::UnexpectedEof
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        if is_response(&query) {
            continue;
        }
        let response = invoke_peer_handler(handler, &query, peer);
        if response.is_empty() || response.len() > u16::MAX as usize {
            return Ok(());
        }
        stream.write_all(&(response.len() as u16).to_be_bytes())?;
        stream.write_all(&response)?;
        last_activity = Instant::now();
    }
}

#[cfg(test)]
fn invoke_handler(handler: &Arc<DnsHandler>, packet: &[u8]) -> Vec<u8> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(packet)))
        .unwrap_or_else(|_| servfail_response(packet))
}

fn invoke_peer_handler(handler: &Arc<PeerDnsHandler>, packet: &[u8], peer: SocketAddr) -> Vec<u8> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(packet, peer)))
        .unwrap_or_else(|_| servfail_response(packet))
}

fn is_response(packet: &[u8]) -> bool {
    packet.len() >= 3 && packet[2] & 0x80 != 0
}

pub fn servfail_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    if crate::dns_cache::extract_edns_opt(query)
        .is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0))
    {
        return crate::smart_hosts::badvers_response(query);
    }
    let mut response = query[..12].to_vec();
    let flags = u16::from_be_bytes([query[2], query[3]]);
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8082).to_be_bytes());
    response[4..12].fill(0);
    if let Some(question_end) = question_end(query) {
        response.extend_from_slice(&query[12..question_end]);
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
    }
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

pub fn refused_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    if crate::dns_cache::extract_edns_opt(query)
        .is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0))
    {
        return crate::smart_hosts::badvers_response(query);
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8085).to_be_bytes());
    response[4..12].fill(0);
    if let Some(end) = question_end(query) {
        response.extend_from_slice(&query[12..end]);
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
    }
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

pub fn notimp_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    if crate::dns_cache::extract_edns_opt(query)
        .is_some_and(|opt| opt.get(6).is_some_and(|version| *version != 0))
    {
        return crate::smart_hosts::badvers_response(query);
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&((flags & 0x7910) | 0x8084).to_be_bytes());
    response[4..12].fill(0);
    if let Some(end) = question_end(query) {
        response.extend_from_slice(&query[12..end]);
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
    }
    crate::smart_hosts::append_minimal_opt(&mut response, query, 0);
    response
}

fn question_end(packet: &[u8]) -> Option<usize> {
    crate::dns_cache::question_info(packet).map(|(_, _, _, end)| end)
}

fn udp_response_limit(query: &[u8]) -> usize {
    let Some(opt) = crate::dns_cache::extract_edns_opt(query) else {
        return UDP_RESPONSE_LIMIT;
    };
    let advertised = opt
        .get(3..5)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
        .map(usize::from)
        .unwrap_or(UDP_RESPONSE_LIMIT);
    advertised.clamp(UDP_RESPONSE_LIMIT, MAX_UDP_RESPONSE_LIMIT)
}

fn truncate_udp_response(mut response: Vec<u8>, limit: usize) -> Vec<u8> {
    if response.len() <= limit || response.len() < 12 {
        return response;
    }
    let Some(end) = question_end(&response) else {
        return response;
    };
    let opt = crate::dns_cache::extract_edns_opt(&response);
    response.truncate(end);
    let mut additional_count = 0u16;
    if let Some(mut opt) = opt {
        if end.saturating_add(opt.len()) > limit && opt.len() >= 11 {
            // Keep the mandatory OPT pseudo-record on truncated EDNS replies,
            // dropping options only when the complete OPT RR cannot fit.
            opt.truncate(11);
            opt[9..11].fill(0);
        }
        if end.saturating_add(opt.len()) <= limit {
            response.extend_from_slice(&opt);
            additional_count = 1;
        }
    }
    let flags = u16::from_be_bytes([response[2], response[3]]) | 0x0200;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[6..10].fill(0);
    response[10..12].copy_from_slice(&additional_count.to_be_bytes());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpStream, UdpSocket};
    use std::time::Instant;

    fn query() -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
        p
    }

    fn echo_handler() -> Arc<DnsHandler> {
        Arc::new(|packet| {
            let mut response = packet.to_vec();
            response[2] |= 0x80;
            response
        })
    }

    #[test]
    fn response_packets_are_never_answered() {
        let mut response = query();
        response[2] |= 0x80;
        assert!(is_response(&response));
        assert!(!servfail_response(&response).is_empty());
    }

    #[test]
    fn servfail_preserves_edns_do_and_returns_badvers_for_unknown_version() {
        let mut query = query();
        query[3] |= 0x10; // DNSSEC Checking Disabled.
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);

        let response = servfail_response(&query);
        let opt = crate::dns_cache::extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
        assert_eq!(opt[7], 0x80);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0010, 0);
        assert_eq!(opt[8], 0);

        let mut unsupported = query;
        let opt_offset = unsupported.len() - 11;
        unsupported[opt_offset + 6] = 1;
        let response = servfail_response(&unsupported);
        let opt = crate::dns_cache::extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
        assert_eq!(opt[5], 1);
        assert_eq!(opt[6], 0);
        assert_eq!(opt[7], 0x80);
        assert_eq!(opt[8], 0);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn handler_panic_is_contained_as_servfail() {
        let handler: Arc<DnsHandler> = Arc::new(|_| panic!("test handler panic"));
        let response = invoke_handler(&handler, &query());
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
    }

    #[test]
    fn servfail_does_not_echo_question_with_compression_pointer_into_header() {
        let mut malformed = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        malformed.extend_from_slice(&[0xc0, 0x04, 0, 1, 0, 1]);

        let response = servfail_response(&malformed);
        assert_eq!(response.len(), 12);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 0);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
    }

    #[test]
    fn notimp_preserves_edns_do_and_returns_badvers_for_unknown_version() {
        let mut query = query();
        query[3] |= 0x10; // DNSSEC Checking Disabled.
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);

        let response = notimp_response(&query);
        let opt = crate::dns_cache::extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 4);
        assert_eq!(opt[7], 0x80);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0010, 0);
        assert_eq!(opt[8], 0);

        let opt_offset = query.len() - 11;
        query[opt_offset + 6] = 1;
        let response = notimp_response(&query);
        let opt = crate::dns_cache::extract_edns_opt(&response).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
        assert_eq!(opt[5], 1);
        assert_eq!(opt[6], 0);
        assert_eq!(opt[7], 0x80);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn refused_response_preserves_question_and_transaction_id() {
        let query = query();
        let response = refused_response(&query);
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 5);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert_eq!(&response[12..], &query[12..]);
        assert!(crate::dns_cache::validate_dns_sections(&response));
    }

    #[test]
    fn servfail_preserves_question_and_transaction_id() {
        let query = query();
        let response = servfail_response(&query);
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
        assert_eq!(&response[12..], &query[12..]);
    }

    #[test]
    fn dns_message_limit_matches_full_wire_size() {
        assert_eq!(MAX_DNS_MESSAGE, u16::MAX as usize);
    }

    #[test]
    fn udp_limit_uses_client_edns_payload_size_and_defaults_to_512() {
        let mut query = query();
        assert_eq!(udp_response_limit(&query), 512);
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x05, 0xdc, 0, 0, 0, 0, 0, 0]);
        assert_eq!(udp_response_limit(&query), 1500);
        let class_offset = query.len() - 8;
        query[class_offset..class_offset + 2].copy_from_slice(&8192u16.to_be_bytes());
        assert_eq!(udp_response_limit(&query), SERVER_UDP_PAYLOAD_SIZE as usize);
        query[class_offset..class_offset + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(udp_response_limit(&query), SERVER_UDP_PAYLOAD_SIZE as usize);
        query[class_offset..class_offset + 2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(udp_response_limit(&query), 512);
    }

    #[test]
    fn udp_truncation_sets_tc_and_drops_sections() {
        let mut response = query();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.resize(1400, 0);
        let truncated = truncate_udp_response(response, UDP_RESPONSE_LIMIT);
        assert!(truncated.len() <= UDP_RESPONSE_LIMIT);
        assert_ne!(u16::from_be_bytes([truncated[2], truncated[3]]) & 0x0200, 0);
        assert_eq!(&truncated[12..], &query()[12..]);
        assert_eq!(&truncated[6..12], &[0; 6]);
    }

    #[test]
    fn udp_truncation_preserves_minimal_opt_when_options_do_not_fit() {
        let mut response = query();
        response[2] |= 0x80;
        response[10..12].copy_from_slice(&1u16.to_be_bytes());
        // OPT with one 500-byte EDNS option: the complete RR exceeds 512,
        // but its 11-byte fixed pseudo-record fits after the question.
        response.extend_from_slice(&[
            0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0x01, 0xf8, 0, 15, 0x01, 0xf4,
        ]);
        response.extend(std::iter::repeat_n(0xaa, 500));
        assert!(response.len() > UDP_RESPONSE_LIMIT);

        let truncated = truncate_udp_response(response, UDP_RESPONSE_LIMIT);
        assert!(truncated.len() <= UDP_RESPONSE_LIMIT);
        assert_ne!(u16::from_be_bytes([truncated[2], truncated[3]]) & 0x0200, 0);
        assert_eq!(u16::from_be_bytes([truncated[10], truncated[11]]), 1);
        assert_eq!(
            &truncated[truncated.len() - 10..truncated.len() - 8],
            &[0, 41]
        );
        assert_eq!(&truncated[truncated.len() - 2..], &[0, 0]);
    }

    #[test]
    fn udp_worker_survives_panicking_job_and_processes_next_job() {
        let (tx, rx) = mpsc::sync_channel(UDP_QUEUE_CAPACITY);
        let receiver = Arc::new(Mutex::new(rx));
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(DnsServerCounters::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let processed = Arc::new(AtomicUsize::new(0));
        let peer = "127.0.0.1:53000".parse().unwrap();

        for _ in 0..2 {
            counters.udp_queue_depth.fetch_add(1, Ordering::Relaxed);
            tx.send(UdpJob {
                peer,
                packet: query(),
            })
            .unwrap();
        }
        drop(tx);

        let worker_calls = Arc::clone(&calls);
        let worker_processed = Arc::clone(&processed);
        let worker_counters = Arc::clone(&counters);
        let worker = thread::spawn(move || {
            run_udp_worker_loop(
                receiver,
                stop,
                worker_counters,
                0,
                || {},
                move |_job| {
                    if worker_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                        panic!("injected UDP request-processing panic");
                    }
                    worker_processed.fetch_add(1, Ordering::Relaxed);
                },
            );
        });

        worker.join().unwrap();

        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(processed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.snapshot().active_udp, 0);
        assert_eq!(counters.snapshot().udp_queue_depth, 0);
    }

    #[test]
    fn udp_worker_supervisor_restarts_after_unexpected_worker_panic_with_backoff() {
        let (tx, rx) = mpsc::sync_channel(UDP_QUEUE_CAPACITY);
        let receiver = Arc::new(Mutex::new(rx));
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(DnsServerCounters::default());
        let before_calls = Arc::new(AtomicUsize::new(0));
        let processed = Arc::new(AtomicUsize::new(0));

        counters.udp_queue_depth.fetch_add(1, Ordering::Relaxed);
        tx.send(UdpJob {
            peer: "127.0.0.1:53000".parse().unwrap(),
            packet: query(),
        })
        .unwrap();
        drop(tx);

        let worker_before_calls = Arc::clone(&before_calls);
        let worker_processed = Arc::clone(&processed);
        let worker_stop = Arc::clone(&stop);
        let worker_counters = Arc::clone(&counters);
        let worker = thread::spawn(move || {
            run_udp_worker_supervised(
                receiver,
                worker_stop,
                worker_counters,
                11,
                move || {
                    if worker_before_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("injected panic outside UDP job processing");
                    }
                },
                move |_job| {
                    worker_processed.fetch_add(1, Ordering::SeqCst);
                },
            );
        });

        worker.join().unwrap();

        assert!(before_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(processed.load(Ordering::SeqCst), 1);
        assert_eq!(counters.snapshot().active_udp, 0);
        assert_eq!(counters.snapshot().udp_queue_depth, 0);
        assert_eq!(udp_worker_restart_backoff(1), Duration::from_millis(50));
        assert_eq!(udp_worker_restart_backoff(2), Duration::from_millis(100));
        assert_eq!(udp_worker_restart_backoff(10), Duration::from_millis(1600));
    }

    #[test]
    fn udp_listener_answers_queries_and_shuts_down() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(DnsServerCounters::default());
        let thread_stop = Arc::clone(&stop);
        let thread_counters = Arc::clone(&counters);
        let thread = thread::spawn(move || {
            serve_udp(
                socket,
                echo_handler(),
                thread_stop,
                DnsServerConfig::default(),
                thread_counters,
            )
        });
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.send_to(&query(), address).unwrap();
        let mut response = [0u8; 512];
        let (_n, _) = client.recv_from(&mut response).unwrap();
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_ne!(response[2] & 0x80, 0);
        stop.store(true, Ordering::Release);
        thread.join().unwrap().unwrap();
        assert_eq!(counters.snapshot().udp_received, 1);
    }

    #[test]
    fn tcp_listener_answers_length_prefixed_query() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let counters = Arc::new(DnsServerCounters::default());
        let thread_counters = Arc::clone(&counters);
        let thread = thread::spawn(move || {
            serve_tcp(
                listener,
                echo_handler(),
                thread_stop,
                DnsServerConfig::default(),
                thread_counters,
            )
        });
        let mut client = TcpStream::connect(address).unwrap();
        let packet = query();
        client
            .write_all(&(packet.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&packet).unwrap();
        let mut length = [0u8; 2];
        client.read_exact(&mut length).unwrap();
        let size = u16::from_be_bytes(length) as usize;
        let mut response = vec![0u8; size];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_ne!(response[2] & 0x80, 0);
        stop.store(true, Ordering::Release);
        drop(client);
        thread.join().unwrap().unwrap();
        assert_eq!(counters.snapshot().tcp_accepted, 1);
    }

    #[test]
    fn tcp_rejects_invalid_length_without_calling_handler() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let calls = Arc::new(AtomicUsize::new(0));
        let thread_calls = Arc::clone(&calls);
        let handler: Arc<DnsHandler> = Arc::new(move |_| {
            thread_calls.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        });
        let counters = Arc::new(DnsServerCounters::default());
        let thread_counters = Arc::clone(&counters);
        let thread = thread::spawn(move || {
            serve_tcp(
                listener,
                handler,
                thread_stop,
                DnsServerConfig::default(),
                thread_counters,
            )
        });
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(&0u16.to_be_bytes()).unwrap();
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(1);
        while counters.snapshot().tcp_accepted == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Release);
        thread.join().unwrap().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn tcp_listener_shutdown_interrupts_idle_connection_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let counters = Arc::new(DnsServerCounters::default());
        let thread_counters = Arc::clone(&counters);
        let thread = thread::spawn(move || {
            serve_tcp(
                listener,
                echo_handler(),
                thread_stop,
                DnsServerConfig::default(),
                thread_counters,
            )
        });
        let _idle_client = TcpStream::connect(address).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while counters.snapshot().tcp_accepted == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counters.snapshot().tcp_accepted, 1);
        let started = Instant::now();
        stop.store(true, Ordering::Release);
        thread.join().unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
