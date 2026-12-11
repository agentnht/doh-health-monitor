//! Loopback-only DNS diagnostic EDNS option support.
use std::net::SocketAddr;

pub const DIAGNOSTIC_OPTION_CODE: u16 = 65001;
pub const DIAGNOSTIC_OPTION_VALUE: &[u8; 8] = b"LUCXDNS1";

#[derive(Clone, Copy)]
struct OptBounds {
    rdlength_offset: usize,
    rdata_start: usize,
    rdata_end: usize,
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn skip_name(packet: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    loop {
        let length = *packet.get(offset)?;
        match length & 0xc0 {
            0xc0 => {
                let target =
                    (((length & 0x3f) as usize) << 8) | (*packet.get(offset + 1)? as usize);
                if target >= packet.len() {
                    return None;
                }
                return offset.checked_add(2);
            }
            0x00 => {
                offset = offset.checked_add(1)?;
                if length == 0 {
                    return Some(offset);
                }
                if length > 63 {
                    return None;
                }
                offset = offset.checked_add(length as usize)?;
                if offset > packet.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

fn locate_opt(packet: &[u8]) -> Option<OptBounds> {
    if packet.len() < 12 {
        return None;
    }
    let counts = [
        read_u16(packet, 4)? as usize,
        read_u16(packet, 6)? as usize,
        read_u16(packet, 8)? as usize,
        read_u16(packet, 10)? as usize,
    ];
    let mut offset = 12usize;
    for _ in 0..counts[0] {
        offset = skip_name(packet, offset)?.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }
    for (section, count) in counts.iter().enumerate().skip(1) {
        for _ in 0..*count {
            let fixed = skip_name(packet, offset)?;
            let kind = read_u16(packet, fixed)?;
            let rdlength_offset = fixed.checked_add(8)?;
            let rdlength = read_u16(packet, rdlength_offset)? as usize;
            let rdata_start = fixed.checked_add(10)?;
            let rdata_end = rdata_start.checked_add(rdlength)?;
            if rdata_end > packet.len() {
                return None;
            }
            if section == 3 && kind == 41 {
                return Some(OptBounds {
                    rdlength_offset,
                    rdata_start,
                    rdata_end,
                });
            }
            offset = rdata_end;
        }
    }
    None
}

fn marker_option_range(packet: &[u8], bounds: OptBounds) -> Option<(usize, usize)> {
    let mut offset = bounds.rdata_start;
    while offset < bounds.rdata_end {
        let code = read_u16(packet, offset)?;
        let length = read_u16(packet, offset.checked_add(2)?)? as usize;
        let value_start = offset.checked_add(4)?;
        let option_end = value_start.checked_add(length)?;
        if option_end > bounds.rdata_end {
            return None;
        }
        if code == DIAGNOSTIC_OPTION_CODE
            && packet.get(value_start..option_end)? == DIAGNOSTIC_OPTION_VALUE
        {
            return Some((offset, option_end));
        }
        offset = option_end;
    }
    None
}

/// Recognize and strip the diagnostic marker only for loopback transport peers.
pub fn strip_loopback_marker(packet: &mut Vec<u8>, peer: SocketAddr) -> bool {
    let loopback = match peer.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    };
    if !loopback {
        return false;
    }
    let Some(bounds) = locate_opt(packet) else {
        return false;
    };
    let Some((remove_start, remove_end)) = marker_option_range(packet, bounds) else {
        return false;
    };
    let Some(new_length) = (bounds.rdata_end - bounds.rdata_start)
        .checked_sub(remove_end - remove_start)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return false;
    };
    packet.drain(remove_start..remove_end);
    packet[bounds.rdlength_offset..bounds.rdlength_offset + 2]
        .copy_from_slice(&new_length.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(code: u16, value: &[u8]) -> Vec<u8> {
        let mut p = vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 1, b'a', 0, 0, 1, 0, 1,
        ];
        let size = value.len() + 4;
        p.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, (size >> 8) as u8, size as u8]);
        p.extend_from_slice(&code.to_be_bytes());
        p.extend_from_slice(&(value.len() as u16).to_be_bytes());
        p.extend_from_slice(value);
        p
    }
    #[test]
    fn exact_marker_is_stripped_only_for_ipv4_and_ipv6_loopback() {
        for raw in ["127.0.0.1:53000", "[::1]:53000"] {
            let peer = raw.parse().unwrap();
            let mut p = packet(DIAGNOSTIC_OPTION_CODE, DIAGNOSTIC_OPTION_VALUE);
            assert!(strip_loopback_marker(&mut p, peer));
            let b = locate_opt(&p).unwrap();
            assert_eq!(b.rdata_start, b.rdata_end);
            assert_eq!(p.len(), b.rdata_end);
        }
    }
    #[test]
    fn remote_peer_wrong_code_or_wrong_payload_does_not_match() {
        let mut p = packet(DIAGNOSTIC_OPTION_CODE, DIAGNOSTIC_OPTION_VALUE);
        assert!(!strip_loopback_marker(
            &mut p,
            "192.0.2.1:53000".parse().unwrap()
        ));
        let mut p = packet(DIAGNOSTIC_OPTION_CODE, b"NOPE0000");
        assert!(!strip_loopback_marker(
            &mut p,
            "127.0.0.1:53000".parse().unwrap()
        ));
        let mut p = packet(65000, DIAGNOSTIC_OPTION_VALUE);
        assert!(!strip_loopback_marker(
            &mut p,
            "127.0.0.1:53000".parse().unwrap()
        ));
    }
    #[test]
    fn stripping_keeps_unrelated_options_in_the_same_opt_record() {
        let mut p = packet(DIAGNOSTIC_OPTION_CODE, DIAGNOSTIC_OPTION_VALUE);
        let bounds = locate_opt(&p).unwrap();
        p.extend_from_slice(&[0, 10, 0, 4, 1, 2, 3, 4]);
        let new_rdlen = (bounds.rdata_end - bounds.rdata_start + 8) as u16;
        p[bounds.rdlength_offset..bounds.rdlength_offset + 2]
            .copy_from_slice(&new_rdlen.to_be_bytes());
        assert!(strip_loopback_marker(
            &mut p,
            "127.0.0.1:53000".parse().unwrap()
        ));
        let after = locate_opt(&p).unwrap();
        assert_eq!(after.rdata_end - after.rdata_start, 8);
        assert_eq!(
            &p[after.rdata_start..after.rdata_end],
            &[0, 10, 0, 4, 1, 2, 3, 4]
        );
    }

    #[test]
    fn malformed_edns_option_length_is_rejected_without_mutation() {
        let mut p = packet(DIAGNOSTIC_OPTION_CODE, DIAGNOSTIC_OPTION_VALUE);
        let offset = locate_opt(&p).unwrap().rdlength_offset;
        p[offset..offset + 2].copy_from_slice(&3u16.to_be_bytes());
        let original = p.clone();
        assert!(!strip_loopback_marker(
            &mut p,
            "127.0.0.1:53000".parse().unwrap()
        ));
        assert_eq!(p, original);
    }
}
