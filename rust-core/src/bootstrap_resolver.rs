//! Bounded DNS bootstrap resolver for DoH endpoint hostnames.
//!
//! The caller supplies literal resolver socket addresses so this path never
//! depends on the system resolver (and therefore cannot recurse through the
//! DoH endpoint it is trying to bootstrap). Truncated UDP replies retry over TCP.

use futures_util::future::{Either, select};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_DNS_PACKET: usize = 65_535;

static TCP_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, ()>> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    InvalidName,
    NoResolvers,
    Timeout,
    Transport,
    InvalidResponse,
    ServerFailure(u8),
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapResolution {
    pub addresses: Vec<IpAddr>,
    /// Resolver that supplied the first usable A or AAAA answer.
    pub resolved_by: Option<SocketAddr>,
}

pub struct BootstrapResolver {
    resolvers: Vec<SocketAddr>,
    timeout: Duration,
}

impl BootstrapResolver {
    pub fn new(resolvers: Vec<SocketAddr>, timeout: Duration) -> Result<Self, BootstrapError> {
        if resolvers.is_empty() {
            return Err(BootstrapError::NoResolvers);
        }
        if timeout.is_zero() {
            return Err(BootstrapError::Timeout);
        }
        Ok(Self { resolvers, timeout })
    }

    pub fn resolve_detailed_until(
        &self,
        hostname: &str,
        shutdown: &AtomicBool,
    ) -> Result<BootstrapResolution, BootstrapError> {
        self.resolve_detailed_until_deadline(hostname, shutdown, Instant::now() + self.timeout)
    }

    pub(crate) fn resolve_detailed_until_deadline(
        &self,
        hostname: &str,
        shutdown: &AtomicBool,
        deadline: Instant,
    ) -> Result<BootstrapResolution, BootstrapError> {
        let mut addresses = BTreeSet::new();
        let mut resolved_by = None;
        let mut last_error = BootstrapError::Transport;
        for qtype in [1u16, 28u16] {
            if Instant::now() >= deadline {
                last_error = BootstrapError::Timeout;
                break;
            }
            if shutdown.load(Ordering::Acquire) {
                return Err(BootstrapError::Cancelled);
            }
            let query = build_query(hostname, qtype)?;
            let mut answered = false;
            for resolver in &self.resolvers {
                if shutdown.load(Ordering::Acquire) {
                    return Err(BootstrapError::Cancelled);
                }
                if Instant::now() >= deadline {
                    last_error = BootstrapError::Timeout;
                    break;
                }
                match self.exchange_until(*resolver, &query, shutdown, deadline) {
                    Ok(response) => match parse_response(&query, &response, qtype) {
                        Ok(found) if !found.is_empty() => {
                            addresses.extend(found);
                            resolved_by.get_or_insert(*resolver);
                            answered = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(error) => last_error = error,
                    },
                    Err(error) => last_error = error,
                }
            }
            if !answered && addresses.is_empty() {
                // Still try the other address family; a resolver may only fail one query.
                continue;
            }
        }
        if addresses.is_empty() {
            Err(last_error)
        } else {
            Ok(BootstrapResolution {
                addresses: addresses.into_iter().collect(),
                resolved_by,
            })
        }
    }

    fn exchange_until(
        &self,
        resolver: SocketAddr,
        query: &[u8],
        shutdown: &AtomicBool,
        deadline: Instant,
    ) -> Result<Vec<u8>, BootstrapError> {
        if shutdown.load(Ordering::Acquire) {
            return Err(BootstrapError::Cancelled);
        }
        let bind = if resolver.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).map_err(|_| BootstrapError::Transport)?;
        socket
            .connect(resolver)
            .map_err(|_| BootstrapError::Transport)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BootstrapError::Timeout);
        }
        socket
            .set_write_timeout(Some(remaining))
            .map_err(|_| BootstrapError::Transport)?;
        socket.send(query).map_err(|_| BootstrapError::Transport)?;
        let mut buffer = vec![0u8; MAX_DNS_PACKET];
        let length = loop {
            if shutdown.load(Ordering::Acquire) {
                return Err(BootstrapError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(BootstrapError::Timeout);
            }
            socket
                .set_read_timeout(Some(Duration::from_millis(100).min(remaining)))
                .map_err(|_| BootstrapError::Transport)?;
            match socket.recv(&mut buffer) {
                Ok(length) => break length,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(BootstrapError::Timeout);
                    }
                }
                Err(_) => return Err(BootstrapError::Transport),
            }
        };
        buffer.truncate(length);
        if buffer.len() < 4 || buffer[2] & 0x02 == 0 {
            return Ok(buffer);
        }
        self.exchange_tcp_until(resolver, query, shutdown, deadline)
    }

    fn exchange_tcp_until(
        &self,
        resolver: SocketAddr,
        query: &[u8],
        shutdown: &AtomicBool,
        deadline: Instant,
    ) -> Result<Vec<u8>, BootstrapError> {
        if shutdown.load(Ordering::Acquire) {
            return Err(BootstrapError::Cancelled);
        }
        let length = u16::try_from(query.len()).map_err(|_| BootstrapError::InvalidName)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BootstrapError::Timeout);
        }
        let runtime = TCP_RUNTIME.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| ())
        });
        let runtime = runtime.as_ref().map_err(|_| BootstrapError::Transport)?;
        runtime.block_on(async {
            let operation = async {
                let mut stream = tokio::net::TcpStream::connect(resolver)
                    .await
                    .map_err(|_| BootstrapError::Transport)?;
                stream
                    .write_all(&length.to_be_bytes())
                    .await
                    .map_err(|_| BootstrapError::Transport)?;
                stream
                    .write_all(query)
                    .await
                    .map_err(|_| BootstrapError::Transport)?;
                let mut prefix = [0u8; 2];
                stream
                    .read_exact(&mut prefix)
                    .await
                    .map_err(|_| BootstrapError::Transport)?;
                let response_length = u16::from_be_bytes(prefix) as usize;
                if !(12..=MAX_DNS_PACKET).contains(&response_length) {
                    return Err(BootstrapError::InvalidResponse);
                }
                let mut response = vec![0u8; response_length];
                stream
                    .read_exact(&mut response)
                    .await
                    .map_err(|_| BootstrapError::Transport)?;
                Ok(response)
            };
            let mut pending = Box::pin(tokio::time::timeout(remaining, operation));
            loop {
                if shutdown.load(Ordering::Acquire) {
                    return Err(BootstrapError::Cancelled);
                }
                let timer = Box::pin(tokio::time::sleep(Duration::from_millis(10)));
                match select(pending, timer).await {
                    Either::Left((result, _)) => {
                        return result.unwrap_or(Err(BootstrapError::Timeout));
                    }
                    Either::Right(((), still_pending)) => pending = still_pending,
                }
            }
        })
    }
}

pub fn build_query(hostname: &str, qtype: u16) -> Result<Vec<u8>, BootstrapError> {
    let name = hostname.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !matches!(qtype, 1 | 28) {
        return Err(BootstrapError::InvalidName);
    }
    let mut packet = vec![0u8; 12];
    let mut random_id = [0u8; 2];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random_id))
        .map_err(|_| BootstrapError::Transport)?;
    packet[..2].copy_from_slice(&random_id);
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.is_ascii()
            || label
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(BootstrapError::InvalidName);
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}

fn decode_name(packet: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut cursor = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut visited = BTreeSet::new();
    let mut expanded_len = 0usize;
    loop {
        let length = *packet.get(cursor)?;
        match length & 0xc0 {
            0xc0 => {
                let target = (((length & 0x3f) as usize) << 8) | *packet.get(cursor + 1)? as usize;
                // RFC 1035 compression pointers must reference a prior occurrence.
                if target < 12
                    || target >= cursor
                    || target >= packet.len()
                    || !visited.insert(target)
                {
                    return None;
                }
                next.get_or_insert(cursor.checked_add(2)?);
                cursor = target;
            }
            0x00 => {
                cursor += 1;
                if length == 0 {
                    return (expanded_len < 255).then_some((labels, next.unwrap_or(cursor)));
                }
                if length > 63 {
                    return None;
                }
                expanded_len = expanded_len.checked_add(length as usize + 1)?;
                if expanded_len > 255 {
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

fn extended_rcode(packet: &[u8]) -> Option<u8> {
    let question_count = crate::dns_cache::read_u16(packet, 4)? as usize;
    let section_counts = [
        crate::dns_cache::read_u16(packet, 6)? as usize,
        crate::dns_cache::read_u16(packet, 8)? as usize,
        crate::dns_cache::read_u16(packet, 10)? as usize,
    ];
    let mut cursor = 12usize;
    for _ in 0..question_count {
        cursor = decode_name(packet, cursor)?.1.checked_add(4)?;
        if cursor > packet.len() {
            return None;
        }
    }
    let mut result = 0;
    for (section, count) in section_counts.into_iter().enumerate() {
        for _ in 0..count {
            let (owner, fixed) = decode_name(packet, cursor)?;
            let _ = owner;
            let kind = crate::dns_cache::read_u16(packet, fixed)?;
            let ttl_offset = fixed.checked_add(4)?;
            let rdlength = crate::dns_cache::read_u16(packet, fixed.checked_add(8)?)? as usize;
            let data_start = fixed.checked_add(10)?;
            let end = data_start.checked_add(rdlength)?;
            if end > packet.len() {
                return None;
            }
            if kind == 41 {
                if section != 2 || result != 0 {
                    return None;
                }
                result = *packet.get(ttl_offset)?;
            }
            cursor = end;
        }
    }
    (cursor == packet.len()).then_some(result)
}

pub fn parse_response(
    query: &[u8],
    response: &[u8],
    qtype: u16,
) -> Result<Vec<IpAddr>, BootstrapError> {
    if query.len() < 12
        || response.len() < 12
        || query[..2] != response[..2]
        || response[2] & 0x80 == 0
        || response[2] & 0x02 != 0
        || response[3] & 0x40 != 0
        || response[2] & 0x78 != query[2] & 0x78
        || crate::dns_cache::read_u16(response, 4) != Some(1)
        || !crate::dns_cache::validate_dns_sections(response)
    {
        return Err(BootstrapError::InvalidResponse);
    }
    let extended = extended_rcode(response).ok_or(BootstrapError::InvalidResponse)?;
    if extended != 0 {
        return Err(BootstrapError::InvalidResponse);
    }
    let rcode = response[3] & 0x0f;
    if rcode != 0 {
        return Err(BootstrapError::ServerFailure(rcode));
    }
    let (query_name, query_name_end) =
        decode_name(query, 12).ok_or(BootstrapError::InvalidResponse)?;
    let (response_name, question_end) =
        decode_name(response, 12).ok_or(BootstrapError::InvalidResponse)?;
    if query_name != response_name
        || crate::dns_cache::read_u16(query, query_name_end) != Some(qtype)
        || crate::dns_cache::read_u16(query, query_name_end + 2) != Some(1)
        || crate::dns_cache::read_u16(response, question_end) != Some(qtype)
        || crate::dns_cache::read_u16(response, question_end + 2) != Some(1)
    {
        return Err(BootstrapError::InvalidResponse);
    }
    let answer_count =
        crate::dns_cache::read_u16(response, 6).ok_or(BootstrapError::InvalidResponse)? as usize;
    let mut cursor = question_end
        .checked_add(4)
        .ok_or(BootstrapError::InvalidResponse)?;
    let mut cname_targets: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    let mut addresses: BTreeMap<Vec<u8>, BTreeSet<IpAddr>> = BTreeMap::new();
    for _ in 0..answer_count {
        let (owner, owner_end) =
            decode_name(response, cursor).ok_or(BootstrapError::InvalidResponse)?;
        cursor = owner_end;
        let rr_type =
            crate::dns_cache::read_u16(response, cursor).ok_or(BootstrapError::InvalidResponse)?;
        let rr_class = crate::dns_cache::read_u16(response, cursor + 2)
            .ok_or(BootstrapError::InvalidResponse)?;
        let data_len = crate::dns_cache::read_u16(response, cursor + 8)
            .ok_or(BootstrapError::InvalidResponse)? as usize;
        let data_start = cursor
            .checked_add(10)
            .ok_or(BootstrapError::InvalidResponse)?;
        let data_end = data_start
            .checked_add(data_len)
            .ok_or(BootstrapError::InvalidResponse)?;
        let data = response
            .get(data_start..data_end)
            .ok_or(BootstrapError::InvalidResponse)?;
        if rr_class == 1 && rr_type == 5 {
            let (target, target_end) =
                decode_name(response, data_start).ok_or(BootstrapError::InvalidResponse)?;
            if target_end != data_end {
                return Err(BootstrapError::InvalidResponse);
            }
            cname_targets.entry(owner).or_default().push(target);
        } else if rr_class == 1 && rr_type == qtype {
            let address = match (qtype, data.len()) {
                (1, 4) => IpAddr::from([data[0], data[1], data[2], data[3]]),
                (28, 16) => {
                    let octets: [u8; 16] = data
                        .try_into()
                        .map_err(|_| BootstrapError::InvalidResponse)?;
                    IpAddr::from(octets)
                }
                _ => return Err(BootstrapError::InvalidResponse),
            };
            addresses.entry(owner).or_default().insert(address);
        }
        cursor = data_end;
    }

    // Answer RR order is not significant. Resolve the CNAME chain only after
    // collecting every owner/target and address RRset from the full section.
    let mut current = query_name.clone();
    let mut visited = BTreeSet::from([current.clone()]);
    while let Some(targets) = cname_targets.get(&current) {
        if targets.len() != 1 || addresses.contains_key(&current) {
            return Err(BootstrapError::InvalidResponse);
        }
        let target = targets[0].clone();
        if !visited.insert(target.clone()) {
            return Err(BootstrapError::InvalidResponse);
        }
        current = target;
    }
    if addresses.keys().any(|owner| !visited.contains(owner)) {
        return Err(BootstrapError::InvalidResponse);
    }
    Ok(addresses
        .remove(&current)
        .unwrap_or_default()
        .into_iter()
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(query: &[u8], qtype: u16, data: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&(data.len() as u16).to_be_bytes());
        response.extend_from_slice(data);
        response
    }

    #[test]
    fn bootstrap_name_parser_rejects_pointers_into_dns_header() {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[0xc0, 0x00]);
        assert!(decode_name(&packet, 12).is_none());
    }

    #[test]
    fn bootstrap_name_parser_rejects_forward_pointers_and_oversized_names() {
        let forward = [0xc0, 0x02, 0x00, 0x01, 0x00, 0x01];
        assert!(decode_name(&forward, 0).is_none());

        let mut oversized = Vec::new();
        for _ in 0..4 {
            oversized.push(63);
            oversized.extend(std::iter::repeat_n(b'a', 63));
        }
        oversized.push(0);
        assert!(decode_name(&oversized, 0).is_none());
    }

    #[test]
    fn bootstrap_packet_limit_matches_full_wire_size() {
        assert_eq!(MAX_DNS_PACKET, u16::MAX as usize);
    }

    #[test]
    fn builds_a_and_aaaa_queries() {
        let a = build_query("dns.example", 1).unwrap();
        let aaaa = build_query("dns.example.", 28).unwrap();
        assert_eq!(crate::dns_cache::read_u16(&a, a.len() - 4), Some(1));
        assert_eq!(crate::dns_cache::read_u16(&aaaa, aaaa.len() - 4), Some(28));
        assert_eq!(
            &a[12..],
            &[
                3, b'd', b'n', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1
            ]
        );
    }

    #[test]
    fn accepts_service_labels_with_underscores() {
        let query = build_query("_service._tcp.dns.example", 1).unwrap();
        assert_eq!(crate::dns_cache::read_u16(&query, query.len() - 4), Some(1));
    }

    #[test]
    fn rejects_invalid_hostnames_and_qtypes() {
        assert_eq!(build_query("", 1), Err(BootstrapError::InvalidName));
        assert_eq!(
            build_query("bad..example", 1),
            Err(BootstrapError::InvalidName)
        );
        assert_eq!(
            build_query("dns.example", 15),
            Err(BootstrapError::InvalidName)
        );
    }

    #[test]
    fn extracts_ipv4_and_ipv6_answers() {
        let a = build_query("dns.example", 1).unwrap();
        let a_response = answer(&a, 1, &[192, 0, 2, 10]);
        assert_eq!(
            parse_response(&a, &a_response, 1).unwrap(),
            vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
        );
        let aaaa = build_query("dns.example", 28).unwrap();
        let aaaa_response = answer(
            &aaaa,
            28,
            &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        assert_eq!(
            parse_response(&aaaa, &aaaa_response, 28).unwrap(),
            vec!["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn rejects_malformed_authority_additional_sections_and_trailing_bytes() {
        let query = build_query("dns.example", 1).unwrap();
        let valid = answer(&query, 1, &[192, 0, 2, 10]);

        let mut malformed_authority = valid.clone();
        malformed_authority[8..10].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response(&query, &malformed_authority, 1),
            Err(BootstrapError::InvalidResponse)
        );

        let mut malformed_additional = valid.clone();
        malformed_additional[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response(&query, &malformed_additional, 1),
            Err(BootstrapError::InvalidResponse)
        );

        let mut trailing = valid;
        trailing.push(0);
        assert_eq!(
            parse_response(&query, &trailing, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_address_records_with_unrelated_owner_names() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = answer(&query, 1, &[192, 0, 2, 1]);
        let owner_offset = query.len();
        let unrelated_offset = response.len();
        response.extend_from_slice(&[3, b'b', b'a', b'd', 0]);
        response[owner_offset] = 0xc0 | ((unrelated_offset >> 8) as u8 & 0x3f);
        response[owner_offset + 1] = unrelated_offset as u8;
        assert_eq!(
            parse_response(&query, &response, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn resolves_cname_chain_when_answer_records_are_reordered() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());

        // The target's A RR intentionally appears before the CNAME that
        // introduces the target name in the chain.
        response.extend_from_slice(&[
            5, b'a', b'l', b'i', b'a', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 10]);

        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&15u16.to_be_bytes());
        response.extend_from_slice(&[
            5, b'a', b'l', b'i', b'a', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);

        assert_eq!(
            parse_response(&query, &response, 1).unwrap(),
            vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn rejects_conflicting_cname_targets_and_cname_address_owner_conflicts() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&4u16.to_be_bytes());

        // The same owner points at two distinct targets.
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        let first_target = response.len();
        response.extend_from_slice(&[1, b'a', 0]);

        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        let second_target = response.len();
        response.extend_from_slice(&[1, b'b', 0]);

        // Both targets carry an A record; neither may be accepted as the
        // unique resolution of the original owner.
        for (target, address) in [
            (first_target, [192, 0, 2, 1]),
            (second_target, [192, 0, 2, 2]),
        ] {
            response.extend_from_slice(&[0xc0 | ((target >> 8) as u8 & 0x3f), target as u8]);
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&60u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&address);
        }

        assert_eq!(
            parse_response(&query, &response, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn accepts_cname_chain_when_address_rr_precedes_alias_rr() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());

        // The target's address RR is deliberately placed before the CNAME.
        response.extend_from_slice(&[1, b'a', 0]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 42]);

        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        response.extend_from_slice(&[1, b'a', 0]);

        assert_eq!(
            parse_response(&query, &response, 1).unwrap(),
            vec!["192.0.2.42".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn rejects_address_records_for_cname_owners() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = answer(&query, 1, &[192, 0, 2, 1]);
        response[6..8].copy_from_slice(&2u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        response.extend_from_slice(&[1, b'a', 0]);
        assert_eq!(
            parse_response(&query, &response, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_cname_cycles() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());

        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        let alias_offset = response.len();
        response.extend_from_slice(&[1, b'a', 0]);

        response.extend_from_slice(&[
            0xc0 | ((alias_offset >> 8) as u8 & 0x3f),
            alias_offset as u8,
        ]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&2u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);

        assert_eq!(
            parse_response(&query, &response, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_cname_rdata_with_trailing_octets() {
        let query = build_query("dns.example", 1).unwrap();
        let mut response = query.clone();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());

        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&8u16.to_be_bytes());
        let alias_offset = response.len();
        response.extend_from_slice(&[5, b'a', b'l', b'i', b'a', b's', 0, 0xff]);

        response.extend_from_slice(&[
            0xc0 | ((alias_offset >> 8) as u8 & 0x3f),
            alias_offset as u8,
        ]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 1]);

        assert_eq!(
            parse_response(&query, &response, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_truncated_response_after_tcp_fallback() {
        let query = build_query("dns.example", 1).unwrap();
        let mut truncated = answer(&query, 1, &[192, 0, 2, 1]);
        truncated[2] |= 0x02;
        assert_eq!(
            parse_response(&query, &truncated, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_reserved_dns_header_bit_and_extended_edns_rcode() {
        let query = build_query("dns.example", 1).unwrap();
        let valid = answer(&query, 1, &[192, 0, 2, 10]);

        let mut reserved = valid.clone();
        reserved[3] |= 0x40;
        assert_eq!(
            parse_response(&query, &reserved, 1),
            Err(BootstrapError::InvalidResponse)
        );

        let mut extended_error = valid;
        extended_error[10..12].copy_from_slice(&1u16.to_be_bytes());
        extended_error.extend_from_slice(&[0]); // OPT owner: root.
        extended_error.extend_from_slice(&41u16.to_be_bytes());
        extended_error.extend_from_slice(&1232u16.to_be_bytes());
        extended_error.extend_from_slice(&0x0100_0000u32.to_be_bytes()); // Extended RCODE = 1.
        extended_error.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            parse_response(&query, &extended_error, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_wrong_id_question_and_malformed_answer() {
        let query = build_query("dns.example", 1).unwrap();
        let mut wrong_id = answer(&query, 1, &[192, 0, 2, 1]);
        wrong_id[0] ^= 1;
        assert_eq!(
            parse_response(&query, &wrong_id, 1),
            Err(BootstrapError::InvalidResponse)
        );
        let mut malformed = answer(&query, 1, &[192, 0, 2, 1]);
        let last = malformed.len() - 1;
        malformed[last] = 1;
        malformed.truncate(malformed.len() - 1);
        assert_eq!(
            parse_response(&query, &malformed, 1),
            Err(BootstrapError::InvalidResponse)
        );
    }

    #[test]
    fn bootstrap_timeout_is_shared_across_resolvers_and_address_families() {
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver = BootstrapResolver::new(
            vec![first.local_addr().unwrap(), second.local_addr().unwrap()],
            Duration::from_millis(150),
        )
        .unwrap();
        let started = Instant::now();
        let result = resolver.resolve_detailed_until("dns.example", &AtomicBool::new(false));
        assert_eq!(result, Err(BootstrapError::Timeout));
        assert!(started.elapsed() < Duration::from_millis(350));
    }

    #[test]
    fn detailed_resolution_reports_the_server_that_supplied_the_answer() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let responder = std::thread::spawn(move || {
            for _ in 0..2 {
                let mut buffer = [0u8; 512];
                let (length, peer) = server.recv_from(&mut buffer).unwrap();
                let query = &buffer[..length];
                let qtype = crate::dns_cache::read_u16(query, query.len() - 4).unwrap();
                let response = if qtype == 1 {
                    answer(query, 1, &[1, 1, 1, 1])
                } else {
                    let mut response = query.to_vec();
                    response[2] |= 0x80;
                    response
                };
                server.send_to(&response, peer).unwrap();
            }
        });

        let resolver = BootstrapResolver::new(vec![address], Duration::from_secs(1)).unwrap();
        let result = resolver
            .resolve_detailed_until("dns.example", &AtomicBool::new(false))
            .unwrap();
        responder.join().unwrap();

        assert_eq!(result.addresses, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(result.resolved_by, Some(address));
    }

    #[test]
    fn bootstrap_tcp_fallback_is_cancelled_during_pending_response() {
        use std::io::Read;
        use std::sync::mpsc;

        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp_listener.local_addr().unwrap();
        let udp_server = UdpSocket::bind(address).unwrap();
        udp_server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let tcp_thread = std::thread::spawn(move || {
            let (mut stream, _) = tcp_listener.accept().unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).unwrap();
            let mut query = vec![0; u16::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut query).unwrap();
            accepted_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(250));
        });
        let udp_thread = std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (length, peer) = udp_server.recv_from(&mut buffer).unwrap();
            let mut truncated = buffer[..length].to_vec();
            truncated[2] |= 0x82;
            udp_server.send_to(&truncated, peer).unwrap();
        });

        let resolver = BootstrapResolver::new(vec![address], Duration::from_secs(2)).unwrap();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let thread_shutdown = std::sync::Arc::clone(&shutdown);
        let resolution = std::thread::spawn(move || {
            resolver.resolve_detailed_until("dns.example", &thread_shutdown)
        });
        accepted_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        shutdown.store(true, Ordering::Release);
        assert_eq!(resolution.join().unwrap(), Err(BootstrapError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(1));
        udp_thread.join().unwrap();
        tcp_thread.join().unwrap();
    }

    #[test]
    fn resolver_requires_literal_bootstrap_servers() {
        assert_eq!(
            BootstrapResolver::new(vec![], Duration::from_secs(1)).err(),
            Some(BootstrapError::NoResolvers)
        );
        assert_eq!(
            BootstrapResolver::new(vec!["1.1.1.1:53".parse().unwrap()], Duration::ZERO).err(),
            Some(BootstrapError::Timeout)
        );
    }
    #[test]
    fn bootstrap_resolution_observes_shutdown_while_waiting_for_udp_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver =
            BootstrapResolver::new(vec![server.local_addr().unwrap()], Duration::from_secs(5))
                .unwrap();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let trigger = std::sync::Arc::clone(&shutdown);
        let setter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let result = resolver.resolve_detailed_until("dns.example", &shutdown);
        setter.join().unwrap();
        assert_eq!(result, Err(BootstrapError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
