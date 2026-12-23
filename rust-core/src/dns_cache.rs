//! DNS response validation and TTL normalization used by the bounded response cache.
//!
//! This is a byte-for-byte semantic port of the established Go cache policy:
//! only NOERROR/NXDOMAIN are cacheable; negative answers require an SOA-derived
//! TTL; all RR TTLs are clamped before the packet is admitted.

use std::collections::HashSet;

const DNS_HEADER_LEN: usize = 12;
const TYPE_SOA: u16 = 6;

#[derive(Clone, Copy, Debug)]
struct Record {
    start: usize,
    kind: u16,
    ttl_offset: usize,
    rdata_offset: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug)]
struct Question {
    qtype: u16,
}

pub(crate) fn read_u16(packet: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_be_bytes(packet.get(at..end)?.try_into().ok()?))
}

fn read_u32(packet: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(packet.get(at..at + 4)?.try_into().ok()?))
}

/// Skip a possibly compressed DNS name and return the first byte after its
/// on-wire representation. When a name-offset set is supplied, compression
/// pointers must target a label boundary parsed earlier in this DNS message.
fn skip_name(packet: &[u8], start: usize) -> Option<usize> {
    skip_name_internal(packet, start, None)
}

fn skip_name_with_known_offsets(
    packet: &[u8],
    start: usize,
    known_offsets: &mut HashSet<usize>,
) -> Option<usize> {
    skip_name_internal(packet, start, Some(known_offsets))
}

fn skip_name_internal(
    packet: &[u8],
    start: usize,
    mut known_offsets: Option<&mut HashSet<usize>>,
) -> Option<usize> {
    if start >= packet.len() {
        return None;
    }
    let mut cursor = start;
    let mut next = None;
    let mut visited = HashSet::new();
    let mut expanded_len = 0usize;
    loop {
        let length = *packet.get(cursor)?;
        match length & 0xc0 {
            0xc0 => {
                let second = *packet.get(cursor + 1)?;
                let target = (((length & 0x3f) as usize) << 8) | second as usize;
                // RFC 1035 pointers must target a previously parsed label
                // boundary, not merely any byte at a lower packet offset.
                if target < DNS_HEADER_LEN
                    || target >= cursor
                    || target >= packet.len()
                    || !visited.insert(target)
                    || known_offsets
                        .as_deref()
                        .is_some_and(|offsets| !offsets.contains(&target))
                {
                    return None;
                }
                if let Some(offsets) = known_offsets.as_deref_mut() {
                    // A compressed name is itself a valid prior occurrence;
                    // later names may point to this pointer and follow its chain.
                    offsets.insert(cursor);
                }
                next.get_or_insert(cursor + 2);
                cursor = target;
            }
            0x00 => {
                if let Some(offsets) = known_offsets.as_deref_mut() {
                    offsets.insert(cursor);
                }
                cursor += 1;
                if length == 0 {
                    return (expanded_len < 255).then_some(next.unwrap_or(cursor));
                }
                if length > 63 {
                    return None;
                }
                expanded_len = expanded_len.checked_add(length as usize + 1)?;
                if expanded_len > 255 {
                    return None;
                }
                cursor = cursor.checked_add(length as usize)?;
                if cursor > packet.len() {
                    return None;
                }
            }
            _ => return None,
        }
        if visited.len() > packet.len() {
            return None;
        }
    }
}

/// Decode a DNS wire name into lowercase labels and return the end of its
/// on-wire representation. Compression pointers must refer backwards and
/// the expanded wire name must not exceed the DNS 255-octet limit.
pub(crate) fn decode_name(packet: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut cursor = start;
    let mut next = None;
    let mut visited = HashSet::new();
    let mut expanded_len = 0usize;
    loop {
        let length = *packet.get(cursor)?;
        match length & 0xc0 {
            0xc0 => {
                let second_offset = cursor.checked_add(1)?;
                let second = *packet.get(second_offset)?;
                let target = (((length & 0x3f) as usize) << 8) | second as usize;
                // RFC 1035 compression pointers refer to a prior occurrence.
                // Reject forward references rather than interpreting arbitrary
                // bytes later in the packet as a compressed domain name.
                if target < DNS_HEADER_LEN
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
                cursor = cursor.checked_add(1)?;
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
                labels.push(label.iter().map(u8::to_ascii_lowercase).collect());
                cursor = end;
            }
            _ => return None,
        }
        if visited.len() > packet.len() {
            return None;
        }
    }
}

/// Return the normalized IN question name, type, class and end offset.
pub fn question_info(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    if packet.len() < DNS_HEADER_LEN || read_u16(packet, 4)? != 1 {
        return None;
    }
    let (labels, end) = decode_name(packet, DNS_HEADER_LEN)?;
    let qtype = read_u16(packet, end)?;
    let qclass = read_u16(packet, end + 2)?;
    let name = labels
        .into_iter()
        .map(|label| {
            String::from_utf8(label)
                .ok()
                .map(|value| value.to_ascii_lowercase())
        })
        .collect::<Option<Vec<_>>>()?
        .join(".");
    Some((name, qtype, qclass, end + 4))
}

/// Copy the first EDNS OPT record from the request's additional section.
pub fn extract_edns_opt(packet: &[u8]) -> Option<Vec<u8>> {
    records_in_section(packet, 2)?
        .into_iter()
        .find(|rr| rr.kind == 41)
        .and_then(|rr| packet.get(rr.start..rr.end).map(ToOwned::to_owned))
}

/// Canonical cache key. Match Go's semantics: ignore transaction IDs,
/// QNAME letter case for a single uncompressed question, and EDNS Padding;
/// preserve every other query byte because it may affect the response.
fn strip_edns_padding_for_cache_key(packet: &[u8]) -> Vec<u8> {
    let Some(records) = records_in_section(packet, 2) else {
        return packet.to_vec();
    };
    let opt_records = records
        .iter()
        .filter(|record| record.kind == 41)
        .collect::<Vec<_>>();
    if opt_records.len() != 1 {
        return packet.to_vec();
    }
    let record = opt_records[0];
    let mut filtered = Vec::with_capacity(record.end.saturating_sub(record.rdata_offset));
    let mut offset = record.rdata_offset;
    let mut removed_padding = false;
    while offset < record.end {
        let Some(code) = read_u16(packet, offset) else {
            return packet.to_vec();
        };
        let Some(length) = read_u16(packet, offset.saturating_add(2)) else {
            return packet.to_vec();
        };
        let Some(end) = offset
            .checked_add(4)
            .and_then(|start| start.checked_add(length as usize))
        else {
            return packet.to_vec();
        };
        if end > record.end {
            return packet.to_vec();
        }
        if code == 12 {
            removed_padding = true;
        } else {
            filtered.extend_from_slice(&packet[offset..end]);
        }
        offset = end;
    }
    if !removed_padding {
        return packet.to_vec();
    }
    let Some(rdlength_offset) = record.rdata_offset.checked_sub(2) else {
        return packet.to_vec();
    };
    let mut canonical = Vec::with_capacity(packet.len());
    canonical.extend_from_slice(&packet[..rdlength_offset]);
    canonical.extend_from_slice(&(filtered.len() as u16).to_be_bytes());
    canonical.extend_from_slice(&filtered);
    canonical.extend_from_slice(&packet[record.end..]);
    canonical
}

pub fn cache_key(query: &[u8]) -> Option<String> {
    if query.len() < DNS_HEADER_LEN || read_u16(query, 4)? != 1 {
        return None;
    }
    let (_, question_end) = decode_name(query, DNS_HEADER_LEN)?;
    read_u16(query, question_end)?;
    read_u16(query, question_end + 2)?;

    let mut canonical = query.to_vec();
    canonical[..2].fill(0);
    if canonical.len() > DNS_HEADER_LEN && canonical[DNS_HEADER_LEN] & 0xc0 == 0 {
        let name_end = skip_name(&canonical, DNS_HEADER_LEN)?;
        if name_end + 4 <= canonical.len() {
            let mut offset = DNS_HEADER_LEN;
            while offset < name_end {
                let label_len = canonical[offset] as usize;
                offset += 1;
                if label_len == 0 {
                    break;
                }
                if label_len > 63 || offset + label_len > name_end {
                    break;
                }
                for byte in &mut canonical[offset..offset + label_len] {
                    *byte = byte.to_ascii_lowercase();
                }
                offset += label_len;
            }
        }
    }
    canonical = strip_edns_padding_for_cache_key(&canonical);
    let digest = ring::digest::digest(&ring::digest::SHA256, &canonical);
    Some(
        digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < DNS_HEADER_LEN || read_u16(packet, 4)? != 1 {
        return None;
    }
    let end = skip_name(packet, DNS_HEADER_LEN)?;
    Some(Question {
        qtype: read_u16(packet, end)?,
    })
}

/// Validate an uncompressed DNS name whose wire representation ends at `end`.
/// SRV and SVCB/HTTPS explicitly prohibit compression in their target names.
fn uncompressed_name_end(
    packet: &[u8],
    start: usize,
    known_offsets: &mut HashSet<usize>,
) -> Option<usize> {
    let mut cursor = start;
    let mut expanded_len = 0usize;
    loop {
        known_offsets.insert(cursor);
        let length = *packet.get(cursor)?;
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        cursor = cursor.checked_add(1)?;
        if length == 0 {
            return (expanded_len < 255).then_some(cursor);
        }
        expanded_len = expanded_len.checked_add(length as usize + 1)?;
        if expanded_len > 255 {
            return None;
        }
        cursor = cursor.checked_add(length as usize)?;
        if cursor > packet.len() {
            return None;
        }
    }
}

fn valid_ecs_option(packet: &[u8], start: usize, end: usize) -> bool {
    let Some(family) = read_u16(packet, start) else {
        return false;
    };
    let Some(&source_prefix) = packet.get(start + 2) else {
        return false;
    };
    let Some(&scope_prefix) = packet.get(start + 3) else {
        return false;
    };
    let max_prefix = match family {
        1 => 32,
        2 => 128,
        _ => return true,
    };
    if source_prefix > max_prefix || scope_prefix > source_prefix {
        return false;
    }
    let address_length = usize::from(source_prefix).div_ceil(8);
    let Some(expected_end) = start.checked_add(4 + address_length) else {
        return false;
    };
    if expected_end != end {
        return false;
    }
    if source_prefix % 8 != 0 && address_length > 0 {
        let unused_bits = 8 - (source_prefix % 8);
        let unused_mask = (1u8 << unused_bits) - 1;
        if packet[end - 1] & unused_mask != 0 {
            return false;
        }
    }
    true
}

fn valid_rdata(
    packet: &[u8],
    kind: u16,
    start: usize,
    end: usize,
    known_offsets: &mut HashSet<usize>,
) -> bool {
    if start > end || end > packet.len() {
        return false;
    }
    let length = end - start;
    match kind {
        1 => length == 4,   // A
        28 => length == 16, // AAAA
        2 | 5 | 12 | 39 => skip_name_with_known_offsets(packet, start, known_offsets) == Some(end), // NS/CNAME/PTR/DNAME
        TYPE_SOA => {
            let Some(mname_end) = skip_name_with_known_offsets(packet, start, known_offsets) else {
                return false;
            };
            let Some(rname_end) = skip_name_with_known_offsets(packet, mname_end, known_offsets)
            else {
                return false;
            };
            rname_end.checked_add(20) == Some(end)
        }
        15 => {
            start.checked_add(2).and_then(|name_start| {
                skip_name_with_known_offsets(packet, name_start, known_offsets)
            }) == Some(end)
        } // MX
        16 => {
            if length == 0 {
                return false;
            }
            let mut cursor = start;
            while cursor < end {
                let Some(string_length) = packet.get(cursor).copied() else {
                    return false;
                };
                let Some(next) = cursor
                    .checked_add(1)
                    .and_then(|value| value.checked_add(string_length as usize))
                else {
                    return false;
                };
                if next > end {
                    return false;
                }
                cursor = next;
            }
            cursor == end
        }
        33 => {
            start
                .checked_add(6)
                .and_then(|name_start| uncompressed_name_end(packet, name_start, known_offsets))
                == Some(end)
        } // SRV
        46 => {
            let Some(name_start) = start.checked_add(18) else {
                return false;
            };
            uncompressed_name_end(packet, name_start, known_offsets)
                .is_some_and(|name_end| name_end < end)
        } // RRSIG signer name is uncompressed; signature follows it.
        47 => uncompressed_name_end(packet, start, known_offsets)
            .is_some_and(|name_end| name_end <= end), // NSEC next-domain name
        41 => {
            let mut cursor = start;
            while cursor < end {
                let Some(option_code) = read_u16(packet, cursor) else {
                    return false;
                };
                let Some(option_length) = read_u16(packet, cursor.saturating_add(2)) else {
                    return false;
                };
                let Some(next) = cursor
                    .checked_add(4)
                    .and_then(|value| value.checked_add(option_length as usize))
                else {
                    return false;
                };
                if next > end {
                    return false;
                }
                if option_code == 8 && !valid_ecs_option(packet, cursor + 4, next) {
                    return false;
                }
                // RFC 7830 §3 requires receivers to accept Padding octets
                // with any value; only the option's framing is validated here.
                cursor = next;
            }
            cursor == end
        }
        64 | 65 => {
            let Some(params_start) = start
                .checked_add(2)
                .and_then(|name_start| uncompressed_name_end(packet, name_start, known_offsets))
            else {
                return false;
            };
            let mut cursor = params_start;
            let mut previous_key = None;
            while cursor < end {
                let Some(key) = read_u16(packet, cursor) else {
                    return false;
                };
                if previous_key.is_some_and(|previous| key <= previous) {
                    return false;
                }
                previous_key = Some(key);
                let Some(parameter_length) = read_u16(packet, cursor.saturating_add(2)) else {
                    return false;
                };
                let Some(next) = cursor
                    .checked_add(4)
                    .and_then(|value| value.checked_add(parameter_length as usize))
                else {
                    return false;
                };
                if next > end {
                    return false;
                }
                cursor = next;
            }
            cursor == end
        }
        _ => true, // Unknown RR types have opaque RDATA defined by their own RFC.
    }
}

fn records_in_section(packet: &[u8], wanted: usize) -> Option<Vec<Record>> {
    if packet.len() < DNS_HEADER_LEN || wanted > 2 {
        return None;
    }
    let qd = read_u16(packet, 4)? as usize;
    let counts = [
        read_u16(packet, 6)? as usize,
        read_u16(packet, 8)? as usize,
        read_u16(packet, 10)? as usize,
    ];
    let mut offset = DNS_HEADER_LEN;
    let mut known_name_offsets = HashSet::new();
    for _ in 0..qd {
        offset = skip_name_with_known_offsets(packet, offset, &mut known_name_offsets)?
            .checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }
    let mut found = Vec::new();
    let mut opt_seen = false;
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let fixed = skip_name_with_known_offsets(packet, offset, &mut known_name_offsets)?;
            let kind = read_u16(packet, fixed)?;
            if kind == 41 {
                // EDNS OPT is a pseudo-record: exactly one, in Additional,
                // with the uncompressed root owner name.
                let invalid_opt = section != 2
                    || opt_seen
                    || packet.get(offset) != Some(&0)
                    || fixed != offset + 1;
                if invalid_opt {
                    return None;
                }
                opt_seen = true;
            }
            let rdlength = read_u16(packet, fixed + 8)? as usize;
            let rdata_offset = fixed.checked_add(10)?;
            let end = rdata_offset.checked_add(rdlength)?;
            if end > packet.len()
                || !valid_rdata(packet, kind, rdata_offset, end, &mut known_name_offsets)
            {
                return None;
            }
            if section == wanted {
                found.push(Record {
                    start: offset,
                    kind,
                    ttl_offset: fixed + 4,
                    rdata_offset,
                    end,
                });
            }
            offset = end;
        }
    }
    (offset == packet.len()).then_some(found)
}

/// Return whether the Answer section contains the requested RR type or a
/// CNAME that can satisfy the question through alias resolution. The caller
/// must validate the DNS header, question, and complete message first.
pub(crate) fn answer_contains_qtype(packet: &[u8], qtype: u16) -> bool {
    let Some((mut current, question_end)) = decode_name(packet, DNS_HEADER_LEN) else {
        return false;
    };
    if read_u16(packet, question_end) != Some(qtype) {
        return false;
    }
    let Some(records) = records_in_section(packet, 0) else {
        return false;
    };
    let mut visited = HashSet::new();
    loop {
        if !visited.insert(current.clone()) {
            return false;
        }
        let mut alias: Option<Vec<Vec<u8>>> = None;
        for record in &records {
            let Some((owner, _)) = decode_name(packet, record.start) else {
                return false;
            };
            if owner != current {
                continue;
            }
            if qtype == 255 || record.kind == qtype {
                return true;
            }
            if record.kind == 5 {
                let Some((target, end)) = decode_name(packet, record.rdata_offset) else {
                    return false;
                };
                if end != record.end || alias.as_ref().is_some_and(|known| known != &target) {
                    return false;
                }
                alias = Some(target);
            }
        }
        let Some(target) = alias else {
            return false;
        };
        current = target;
    }
}

/// Follow the Answer-section CNAME chain for an A question.
/// Returns every alias target in order, an empty vector when no CNAME is present,
/// and None for malformed, conflicting, cyclic, or overlong chains.
pub(crate) fn cname_chain_targets(packet: &[u8], max_depth: usize) -> Option<Vec<String>> {
    let (_, qtype, qclass, _) = question_info(packet)?;
    if qtype != 1 || qclass != 1 {
        return Some(Vec::new());
    }
    let (mut current, _) = decode_name(packet, DNS_HEADER_LEN)?;
    let records = records_in_section(packet, 0)?;
    let mut visited = HashSet::from([current.clone()]);
    let mut targets = Vec::new();

    loop {
        let mut alias: Option<Vec<Vec<u8>>> = None;
        let mut has_address = false;
        for record in &records {
            let (owner, _) = decode_name(packet, record.start)?;
            if owner != current {
                continue;
            }
            if record.kind == 1 {
                has_address = true;
            } else if record.kind == 5 {
                let (target, end) = decode_name(packet, record.rdata_offset)?;
                if end != record.end || alias.as_ref().is_some_and(|known| known != &target) {
                    return None;
                }
                alias = Some(target);
            }
        }
        let Some(target) = alias else {
            break;
        };
        if has_address || targets.len() >= max_depth || !visited.insert(target.clone()) {
            return None;
        }
        let target_name = target
            .iter()
            .map(|label| String::from_utf8(label.clone()).ok())
            .collect::<Option<Vec<_>>>()?
            .join(".");
        if target_name.is_empty() || target_name.len() > 253 {
            return None;
        }
        targets.push(target_name);
        current = target;
    }
    Some(targets)
}

/// Validate that all declared DNS resource-record sections are fully present
/// and that the message has no unparsed trailing bytes.
pub fn validate_dns_sections(packet: &[u8]) -> bool {
    packet.len() >= DNS_HEADER_LEN && records_in_section(packet, 2).is_some()
}

fn negative_soa_ttl(packet: &[u8]) -> Option<u32> {
    let mut best: Option<u32> = None;
    for rr in records_in_section(packet, 1)? {
        if rr.kind != TYPE_SOA {
            continue;
        }
        let mname_end = skip_name(packet, rr.rdata_offset)?;
        let rname_end = skip_name(packet, mname_end)?;
        if rname_end.checked_add(20)? != rr.end {
            continue;
        }
        let soa_ttl = read_u32(packet, rr.ttl_offset)?;
        let minimum = read_u32(packet, rname_end + 16)?;
        let ttl = soa_ttl.min(minimum);
        best = Some(best.map_or(ttl, |current| current.min(ttl)));
    }
    best
}

fn set_soa_ttls(packet: &mut [u8], ttl: u32) -> bool {
    let Some(records) = records_in_section(packet, 1) else {
        return false;
    };
    let mut found = false;
    for rr in records {
        if rr.kind == TYPE_SOA {
            packet[rr.ttl_offset..rr.ttl_offset + 4].copy_from_slice(&ttl.to_be_bytes());
            found = true;
        }
    }
    found
}

pub fn minimum_response_ttl(packet: &[u8]) -> Option<u32> {
    let mut minimum = None;
    for section in 0..3 {
        for rr in records_in_section(packet, section)? {
            if rr.kind == 41 {
                continue; // EDNS OPT TTL carries extended RCODE/version/flags, not a cache TTL.
            }
            let ttl = read_u32(packet, rr.ttl_offset)?;
            minimum = Some(minimum.map_or(ttl, |current: u32| current.min(ttl)));
        }
    }
    minimum
}

/// Return TTL offsets for ordinary resource records, excluding EDNS OPT pseudo-records.
pub fn rr_ttl_positions(packet: &[u8]) -> Option<Vec<usize>> {
    let mut positions = Vec::new();
    for section in 0..3 {
        positions.extend(
            records_in_section(packet, section)?
                .into_iter()
                .filter(|rr| rr.kind != 41)
                .map(|rr| rr.ttl_offset),
        );
    }
    (!positions.is_empty()).then_some(positions)
}

/// Decrement all ordinary RR TTLs by elapsed seconds, saturating at zero.
pub fn decrement_ttls(packet: &mut [u8], elapsed_seconds: u32) -> bool {
    let Some(positions) = rr_ttl_positions(packet) else {
        return false;
    };
    for offset in positions {
        let Some(ttl) = read_u32(packet, offset) else {
            return false;
        };
        packet[offset..offset + 4]
            .copy_from_slice(&ttl.saturating_sub(elapsed_seconds).to_be_bytes());
    }
    true
}

/// Test-only default-policy helper for the cache normalization unit tests.
/// Returns false for malformed, incomplete, unsupported, or zero-TTL answers.
#[cfg(test)]
pub fn prepare_dns_response_for_cache(response: &mut [u8], max_ttl: u32) -> bool {
    prepare_dns_response_for_cache_with_policy(response, 1, max_ttl, max_ttl)
}

/// Apply positive/negative TTL bounds before cache insertion. `min_ttl` is an
/// admission threshold for positive answers, never a TTL floor. Zero-TTL
/// authoritative records remain uncacheable.
pub fn prepare_dns_response_for_cache_with_policy(
    response: &mut [u8],
    min_ttl: u32,
    max_ttl: u32,
    negative_ttl: u32,
) -> bool {
    if response.len() < DNS_HEADER_LEN || max_ttl == 0 || min_ttl > max_ttl {
        return false;
    }
    let Some(flags) = read_u16(response, 2) else {
        return false;
    };
    let rcode = flags & 0x000f;
    if rcode != 0 && rcode != 3 {
        return false;
    }

    let answer_count = read_u16(response, 6).unwrap_or(0);
    let negative = if rcode == 3 {
        true
    } else {
        let Some(question) = parse_question(response) else {
            return false;
        };
        match records_in_section(response, 0) {
            Some(answers) => !answers.iter().any(|rr| rr.kind == question.qtype),
            None => return false,
        }
    };

    if negative {
        if negative_ttl == 0 {
            return false;
        }
        let Some(ttl) = negative_soa_ttl(response) else {
            return false;
        };
        let ttl = ttl.min(negative_ttl).min(max_ttl);
        if ttl == 0 || !set_soa_ttls(response, ttl) {
            return false;
        }
    } else if answer_count == 0 {
        return false;
    }

    let Some(positions) = rr_ttl_positions(response) else {
        return false;
    };
    for offset in positions {
        let Some(ttl) = read_u32(response, offset) else {
            return false;
        };
        if ttl == 0 || (!negative && ttl < min_ttl) {
            return false;
        }
        let bounded = ttl.min(max_ttl);
        response[offset..offset + 4].copy_from_slice(&bounded.to_be_bytes());
    }
    minimum_response_ttl(response).is_some_and(|ttl| ttl > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_u16_is_big_endian_and_bounds_checked() {
        assert_eq!(read_u16(&[0x12, 0x34], 0), Some(0x1234));
        assert_eq!(read_u16(&[0x12, 0x34], 1), None);
        assert_eq!(read_u16(&[], 0), None);
        assert_eq!(read_u16(&[0x12, 0x34], usize::MAX), None);
    }

    fn base_packet(flags: u16, qtype: u16, answers: u16, authority: u16) -> Vec<u8> {
        let mut p = vec![0x12, 0x34];
        p.extend_from_slice(&flags.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&answers.to_be_bytes());
        p.extend_from_slice(&authority.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&[1, b'x', 0]);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    fn append_soa(p: &mut Vec<u8>, ttl: u32, minimum: u32) {
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&TYPE_SOA.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&22u16.to_be_bytes());
        p.extend_from_slice(&[0, 0]); // MNAME and RNAME: root
        p.extend_from_slice(&1u32.to_be_bytes()); // serial
        p.extend_from_slice(&2u32.to_be_bytes()); // refresh
        p.extend_from_slice(&3u32.to_be_bytes()); // retry
        p.extend_from_slice(&4u32.to_be_bytes()); // expire
        p.extend_from_slice(&minimum.to_be_bytes());
    }

    fn append_a(p: &mut Vec<u8>, ttl: u32) {
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&[192, 0, 2, 1]);
    }

    fn wire_name(label: &str) -> Vec<u8> {
        let mut wire = vec![label.len() as u8];
        wire.extend_from_slice(label.as_bytes());
        wire.push(0);
        wire
    }

    fn append_cname_record(packet: &mut Vec<u8>, owner: &[u8], target: &[u8]) {
        packet.extend_from_slice(owner);
        packet.extend_from_slice(&5u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&30u32.to_be_bytes());
        packet.extend_from_slice(&(target.len() as u16).to_be_bytes());
        packet.extend_from_slice(target);
    }

    fn cname_chain_packet(labels: &[String]) -> Vec<u8> {
        let mut packet = base_packet(0x8180, 1, (labels.len() + 1) as u16, 0);
        let mut owner = vec![0xc0, 0x0c];
        let mut final_name = wire_name("x");
        for label in labels {
            let target = wire_name(label);
            append_cname_record(&mut packet, &owner, &target);
            owner = target.clone();
            final_name = target;
        }
        packet.extend_from_slice(&final_name);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&30u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 0, 2, 1]);
        packet
    }

    #[test]
    fn cname_chain_targets_accepts_one_two_and_eight_hops() {
        for depth in [1usize, 2, 8] {
            let labels = (0..depth)
                .map(|index| format!("a{index}"))
                .collect::<Vec<_>>();
            let packet = cname_chain_packet(&labels);
            assert!(validate_dns_sections(&packet));
            assert_eq!(cname_chain_targets(&packet, 8).unwrap(), labels);
        }
    }

    #[test]
    fn cname_chain_targets_rejects_cycles_overlong_and_conflicting_aliases() {
        let mut cycle = base_packet(0x8180, 1, 2, 0);
        append_cname_record(&mut cycle, &[0xc0, 0x0c], &wire_name("a"));
        append_cname_record(&mut cycle, &wire_name("a"), &wire_name("x"));
        assert_eq!(cname_chain_targets(&cycle, 8), None);

        let labels = (0..9).map(|index| format!("b{index}")).collect::<Vec<_>>();
        let overlong = cname_chain_packet(&labels);
        assert_eq!(cname_chain_targets(&overlong, 8), None);

        let mut conflicting = base_packet(0x8180, 1, 2, 0);
        append_cname_record(&mut conflicting, &[0xc0, 0x0c], &wire_name("a"));
        append_cname_record(&mut conflicting, &[0xc0, 0x0c], &wire_name("b"));
        assert_eq!(cname_chain_targets(&conflicting, 8), None);
    }

    #[test]
    fn answer_qtype_must_belong_to_question_name_or_its_cname_chain() {
        let mut unrelated_owner = base_packet(0x8180, 1, 1, 0);
        unrelated_owner.extend_from_slice(&[1, b'y', 0]);
        unrelated_owner.extend_from_slice(&1u16.to_be_bytes());
        unrelated_owner.extend_from_slice(&1u16.to_be_bytes());
        unrelated_owner.extend_from_slice(&60u32.to_be_bytes());
        unrelated_owner.extend_from_slice(&4u16.to_be_bytes());
        unrelated_owner.extend_from_slice(&[192, 0, 2, 1]);
        assert!(validate_dns_sections(&unrelated_owner));
        assert!(!answer_contains_qtype(&unrelated_owner, 1));

        let mut cname = base_packet(0x8180, 1, 2, 0);
        cname.extend_from_slice(&[0xc0, 0x0c]);
        cname.extend_from_slice(&5u16.to_be_bytes());
        cname.extend_from_slice(&1u16.to_be_bytes());
        cname.extend_from_slice(&60u32.to_be_bytes());
        cname.extend_from_slice(&3u16.to_be_bytes());
        cname.extend_from_slice(&[1, b'a', 0]);
        cname.extend_from_slice(&[1, b'a', 0]);
        cname.extend_from_slice(&1u16.to_be_bytes());
        cname.extend_from_slice(&1u16.to_be_bytes());
        cname.extend_from_slice(&60u32.to_be_bytes());
        cname.extend_from_slice(&4u16.to_be_bytes());
        cname.extend_from_slice(&[192, 0, 2, 1]);
        assert!(validate_dns_sections(&cname));
        assert!(answer_contains_qtype(&cname, 1));
    }

    #[test]
    fn dns_section_validator_rejects_invalid_common_rdata_shapes() {
        let mut invalid_a = base_packet(0x8180, 1, 1, 0);
        let question_end = invalid_a.len();
        append_a(&mut invalid_a, 60);
        invalid_a[question_end + 10..question_end + 12].copy_from_slice(&5u16.to_be_bytes());
        invalid_a.push(0x99);
        assert!(!validate_dns_sections(&invalid_a));

        let mut invalid_aaaa = base_packet(0x8180, 28, 1, 0);
        let question_end = invalid_aaaa.len();
        invalid_aaaa.extend_from_slice(&[0xc0, 0x0c]);
        invalid_aaaa.extend_from_slice(&28u16.to_be_bytes());
        invalid_aaaa.extend_from_slice(&1u16.to_be_bytes());
        invalid_aaaa.extend_from_slice(&60u32.to_be_bytes());
        invalid_aaaa.extend_from_slice(&15u16.to_be_bytes());
        invalid_aaaa.extend_from_slice(&[0; 15]);
        assert!(!validate_dns_sections(&invalid_aaaa));
        assert_eq!(question_end + 27, invalid_aaaa.len());
    }

    #[test]
    fn dns_section_validator_accepts_pointer_to_prior_compressed_name() {
        let mut packet = base_packet(0x8180, 1, 2, 0);
        let first_owner = packet.len();
        append_a(&mut packet, 60);
        packet.extend_from_slice(&[0xc0 | ((first_owner >> 8) as u8 & 0x3f), first_owner as u8]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 0, 2, 2]);
        assert!(validate_dns_sections(&packet));
    }

    #[test]
    fn dns_section_validator_rejects_compression_pointer_into_question_type() {
        let mut packet = base_packet(0x8180, 1, 1, 0);
        // Offset 15 is the first QTYPE byte (zero), not a DNS-name boundary.
        packet.extend_from_slice(&[0xc0, 0x0f]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 0, 2, 1]);
        assert!(!validate_dns_sections(&packet));
    }

    #[test]
    fn dns_section_validator_rejects_compressed_srv_and_svcb_target_names() {
        for (kind, prefix) in [(33u16, vec![0, 0, 0, 0, 0, 0]), (64u16, vec![0, 1])] {
            let mut packet = base_packet(0x8180, 1, 1, 0);
            packet.extend_from_slice(&[0xc0, 0x0c]);
            packet.extend_from_slice(&kind.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&60u32.to_be_bytes());
            let mut rdata = prefix.clone();
            rdata.extend_from_slice(&[0xc0, 0x0c]);
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(&rdata);
            assert!(
                !validate_dns_sections(&packet),
                "compressed target name unexpectedly accepted for RR type {kind}"
            );

            let mut valid = base_packet(0x8180, 1, 1, 0);
            valid.extend_from_slice(&[0xc0, 0x0c]);
            valid.extend_from_slice(&kind.to_be_bytes());
            valid.extend_from_slice(&1u16.to_be_bytes());
            valid.extend_from_slice(&60u32.to_be_bytes());
            let mut rdata = prefix;
            rdata.extend_from_slice(&[1, b'a', 0]);
            valid.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            valid.extend_from_slice(&rdata);
            assert!(validate_dns_sections(&valid));
        }
    }

    #[test]
    fn dns_section_validator_allows_compression_to_prior_rrsig_signer_name() {
        let mut packet = base_packet(0x8180, 1, 2, 0);
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&46u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&22u16.to_be_bytes());
        packet.extend_from_slice(&[0; 18]);
        let signer_name_offset = packet.len();
        packet.extend_from_slice(&[1, b'a', 0, 0xaa]);

        packet.extend_from_slice(&[
            0xc0 | ((signer_name_offset >> 8) as u8 & 0x3f),
            signer_name_offset as u8,
        ]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 0, 2, 1]);

        assert!(validate_dns_sections(&packet));
    }

    #[test]
    fn dns_section_validator_validates_edns_client_subnet_prefixes() {
        let make_packet = |ecs: &[u8]| {
            let mut packet = base_packet(0x8180, 1, 0, 0);
            packet[10..12].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
            let option_length = ecs.len() as u16;
            packet.extend_from_slice(&(4 + option_length).to_be_bytes());
            packet.extend_from_slice(&8u16.to_be_bytes());
            packet.extend_from_slice(&option_length.to_be_bytes());
            packet.extend_from_slice(ecs);
            packet
        };

        let valid_ipv4 = make_packet(&[0, 1, 24, 0, 192, 0, 2]);
        assert!(validate_dns_sections(&valid_ipv4));

        // Response scope may be nonzero when it is no more specific than source.
        let valid_response_scope = make_packet(&[0, 1, 24, 16, 192, 0, 2]);
        assert!(validate_dns_sections(&valid_response_scope));

        let valid_ipv6 = make_packet(&[0, 2, 64, 0, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0]);
        assert!(validate_dns_sections(&valid_ipv6));

        let oversized_ipv4_prefix = make_packet(&[0, 1, 33, 0, 192, 0, 2, 0, 0]);
        assert!(!validate_dns_sections(&oversized_ipv4_prefix));

        let short_ipv4_address = make_packet(&[0, 1, 24, 0, 192, 0]);
        assert!(!validate_dns_sections(&short_ipv4_address));

        let nonzero_host_bits = make_packet(&[0, 1, 25, 0, 192, 0, 2, 1]);
        assert!(!validate_dns_sections(&nonzero_host_bits));

        let oversized_scope = make_packet(&[0, 1, 24, 25, 192, 0, 2]);
        assert!(!validate_dns_sections(&oversized_scope));
    }

    #[test]
    fn dns_section_validator_accepts_arbitrary_edns_padding_octets() {
        let make_packet = |padding: &[u8]| {
            let mut packet = base_packet(0x8180, 1, 0, 0);
            packet[10..12].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
            packet.extend_from_slice(&((4 + padding.len()) as u16).to_be_bytes());
            packet.extend_from_slice(&12u16.to_be_bytes());
            packet.extend_from_slice(&(padding.len() as u16).to_be_bytes());
            packet.extend_from_slice(padding);
            packet
        };

        assert!(validate_dns_sections(&make_packet(&[])));
        assert!(validate_dns_sections(&make_packet(&[0, 0])));
        assert!(validate_dns_sections(&make_packet(&[0, 1])));
        assert!(validate_dns_sections(&make_packet(&[0xff, 0xff])));
    }

    #[test]
    fn dns_section_validator_enforces_svcb_parameter_order_and_uniqueness() {
        let make_packet = |params: &[u8]| {
            let mut packet = base_packet(0x8180, 65, 1, 0);
            packet.extend_from_slice(&[0xc0, 0x0c]);
            packet.extend_from_slice(&65u16.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&60u32.to_be_bytes());
            let mut rdata = vec![0, 1, 0]; // priority 1, root target name
            rdata.extend_from_slice(params);
            packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            packet.extend_from_slice(&rdata);
            packet
        };

        // Unknown parameter keys are valid, but must still be strictly ordered.
        let ascending = make_packet(&[0xff, 0x00, 0, 0, 0xff, 0x01, 0, 0]);
        assert!(validate_dns_sections(&ascending));

        let descending = make_packet(&[0xff, 0x01, 0, 0, 0xff, 0x00, 0, 0]);
        assert!(!validate_dns_sections(&descending));

        let duplicate = make_packet(&[0xff, 0x00, 0, 0, 0xff, 0x00, 0, 0]);
        assert!(!validate_dns_sections(&duplicate));
    }

    #[test]
    fn dns_section_validator_enforces_opt_record_placement_and_uniqueness() {
        let opt = [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];

        let mut answer_opt = base_packet(0x8180, 1, 1, 0);
        answer_opt.extend_from_slice(&opt);
        assert!(!validate_dns_sections(&answer_opt));

        let mut duplicate_opt = base_packet(0x8180, 1, 0, 0);
        duplicate_opt[10..12].copy_from_slice(&2u16.to_be_bytes());
        duplicate_opt.extend_from_slice(&opt);
        duplicate_opt.extend_from_slice(&opt);
        assert!(!validate_dns_sections(&duplicate_opt));

        let mut non_root_opt = base_packet(0x8180, 1, 0, 0);
        non_root_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        non_root_opt.extend_from_slice(&[1, b'x', 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0]);
        assert!(!validate_dns_sections(&non_root_opt));

        let mut valid_opt = base_packet(0x8180, 1, 0, 0);
        valid_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        valid_opt.extend_from_slice(&opt);
        assert!(validate_dns_sections(&valid_opt));
    }

    #[test]
    fn dns_section_validator_rejects_truncated_records_and_trailing_bytes() {
        let mut truncated = base_packet(0x8180, 1, 1, 0);
        assert!(!validate_dns_sections(&truncated));

        append_a(&mut truncated, 60);
        assert!(validate_dns_sections(&truncated));

        truncated.push(0);
        assert!(!validate_dns_sections(&truncated));
    }

    #[test]
    fn shared_name_decoder_preserves_label_boundaries_and_normalizes_case() {
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            3, b'W', b'W', b'W', 7, b'E', b'x', b'A', b'M', b'P', b'L', b'E', 0,
            0xc0, 0x0c,
        ];
        let (labels, end) = decode_name(&packet, DNS_HEADER_LEN).unwrap();
        assert_eq!(labels, vec![b"www".to_vec(), b"example".to_vec()]);
        assert_eq!(end, 25);

        let (compressed, compressed_end) = decode_name(&packet, 25).unwrap();
        assert_eq!(compressed, labels);
        assert_eq!(compressed_end, 27);

        let (root, root_end) = decode_name(&[0], 0).unwrap();
        assert!(root.is_empty());
        assert_eq!(root_end, 1);
    }

    #[test]
    fn shared_name_decoder_rejects_compression_cycles() {
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xc0, 0x0e, 0xc0, 0x0c,
        ];
        assert!(decode_name(&packet, DNS_HEADER_LEN).is_none());
    }

    #[test]
    fn question_parser_rejects_names_longer_than_255_octets() {
        let mut packet = vec![0u8; DNS_HEADER_LEN];
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        for _ in 0..4 {
            packet.push(63);
            packet.extend(std::iter::repeat_n(b'a', 63));
        }
        packet.push(0);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        assert!(question_info(&packet).is_none());
        assert!(cache_key(&packet).is_none());
    }

    #[test]
    fn question_parser_rejects_compression_pointer_into_dns_header() {
        let mut packet = vec![0u8; DNS_HEADER_LEN];
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(question_info(&packet).is_none());
        assert!(cache_key(&packet).is_none());
    }

    #[test]
    fn question_parser_rejects_forward_compression_pointer() {
        let mut packet = vec![0u8; DNS_HEADER_LEN];
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        // The QNAME pointer at offset 12 points forward into the QTYPE field.
        packet.extend_from_slice(&[0xc0, 0x0e, 0x00, 0x01, 0x00, 0x01]);
        assert!(question_info(&packet).is_none());
        assert!(cache_key(&packet).is_none());
    }

    #[test]
    fn minimum_positive_ttl_is_an_admission_threshold_and_negative_ttl_is_capped() {
        let mut below_minimum = base_packet(0x8180, 1, 1, 0);
        append_a(&mut below_minimum, 2);
        assert!(!prepare_dns_response_for_cache_with_policy(
            &mut below_minimum,
            5,
            120,
            15
        ));

        let mut positive = base_packet(0x8180, 1, 1, 0);
        append_a(&mut positive, 10);
        assert!(prepare_dns_response_for_cache_with_policy(
            &mut positive,
            5,
            120,
            15
        ));
        assert_eq!(read_u32(&positive, 25).unwrap(), 10);

        let mut negative = base_packet(0x8183, 1, 0, 1);
        append_soa(&mut negative, 300, 180);
        assert!(prepare_dns_response_for_cache_with_policy(
            &mut negative,
            5,
            90,
            15
        ));
        assert_eq!(read_u32(&negative, 25).unwrap(), 15);
    }

    #[test]
    fn zero_minimum_ttl_is_valid_and_does_not_raise_upstream_ttl() {
        let mut packet = base_packet(0x8180, 1, 1, 0);
        append_a(&mut packet, 2);
        assert!(prepare_dns_response_for_cache_with_policy(
            &mut packet,
            0,
            120,
            15
        ));
        assert_eq!(read_u32(&packet, 25).unwrap(), 2);
    }

    #[test]
    fn zero_ttl_remains_uncacheable_even_with_minimum_ttl() {
        let mut packet = base_packet(0x8180, 1, 1, 0);
        append_a(&mut packet, 0);
        assert!(!prepare_dns_response_for_cache_with_policy(
            &mut packet,
            5,
            120,
            15
        ));
    }

    #[test]
    fn cache_key_is_case_insensitive_and_separates_dnssec_and_query_flags() {
        let mut query = base_packet(0x0100, 1, 0, 0);
        let key = cache_key(&query).unwrap();
        query[13] = b'X';
        assert_eq!(cache_key(&query).unwrap(), key);

        query[2..4].copy_from_slice(&0x0020u16.to_be_bytes());
        assert_ne!(cache_key(&query).unwrap(), key);
        query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());

        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        let dnssec_key = cache_key(&query).unwrap();
        assert_ne!(dnssec_key, key);

        let mut ecs = base_packet(0x0100, 1, 0, 0);
        ecs[10..12].copy_from_slice(&1u16.to_be_bytes());
        ecs.extend_from_slice(&[
            0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2,
        ]);
        let ecs_key = cache_key(&ecs).unwrap();
        *ecs.last_mut().unwrap() = 1;
        assert_ne!(cache_key(&ecs).unwrap(), ecs_key);
    }

    #[test]
    fn cache_key_ignores_edns_padding_and_preserves_other_query_bytes() {
        let mut padded = base_packet(0x0100, 1, 0, 0);
        padded[10..12].copy_from_slice(&1u16.to_be_bytes());
        padded.extend_from_slice(&[
            0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 8, 0, 12, 0, 4, 0, 0, 0, 0,
        ]);

        let mut unpadded = base_packet(0x0100, 1, 0, 0);
        unpadded[10..12].copy_from_slice(&1u16.to_be_bytes());
        let opt_start = unpadded.len();
        unpadded.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(cache_key(&padded), cache_key(&unpadded));

        let mut different_id = unpadded.clone();
        different_id[..2].copy_from_slice(&[0xaa, 0x55]);
        assert_eq!(cache_key(&different_id), cache_key(&unpadded));

        let mut different_edns_version = unpadded.clone();
        different_edns_version[opt_start + 6] = 1;
        assert_ne!(cache_key(&different_edns_version), cache_key(&unpadded));

        let mut different_header_flags = unpadded.clone();
        different_header_flags[3] |= 0x02;
        assert_ne!(cache_key(&different_header_flags), cache_key(&unpadded));
    }

    #[test]
    fn positive_answer_ttl_is_clamped() {
        let mut p = base_packet(0x8180, 1, 1, 0);
        append_a(&mut p, 900);
        assert!(prepare_dns_response_for_cache(&mut p, 120));
        assert_eq!(read_u32(&p, 12 + 3 + 4 + 6).unwrap(), 120);
    }

    #[test]
    fn nxdomain_uses_soa_minimum_and_clamps_it() {
        let mut p = base_packet(0x8183, 1, 0, 1);
        append_soa(&mut p, 300, 180);
        assert!(prepare_dns_response_for_cache(&mut p, 90));
        assert_eq!(read_u32(&p, 12 + 3 + 4 + 6).unwrap(), 90);
    }

    #[test]
    fn edns_opt_flags_are_not_treated_as_a_record_ttl() {
        let mut p = base_packet(0x8180, 1, 1, 0);
        append_a(&mut p, 120);
        p[10..12].copy_from_slice(&1u16.to_be_bytes());
        // Root owner, OPT type, UDP payload size, EDNS flags/version, empty options.
        p.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        let opt_ttl_offset = p.len() - 6;
        assert!(prepare_dns_response_for_cache(&mut p, 60));
        assert_eq!(read_u32(&p, 25).unwrap(), 60);
        assert_eq!(read_u32(&p, opt_ttl_offset).unwrap(), 0x8000);
    }

    #[test]
    fn nodata_without_soa_is_not_cacheable() {
        let mut p = base_packet(0x8180, 1, 0, 0);
        assert!(!prepare_dns_response_for_cache(&mut p, 300));
    }

    #[test]
    fn unsupported_rcode_is_not_cacheable() {
        let mut p = base_packet(0x8182, 1, 0, 0);
        assert!(!prepare_dns_response_for_cache(&mut p, 300));
    }

    #[test]
    fn malformed_compression_pointer_is_rejected() {
        let mut p = base_packet(0x8180, 1, 1, 0);
        p.truncate(12);
        p.extend_from_slice(&[0xc0, 0xff]);
        assert!(!prepare_dns_response_for_cache(&mut p, 300));
    }
}
