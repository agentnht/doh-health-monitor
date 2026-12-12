//! DNS answers for explicit local-host mappings.
use crate::config_sources::LocalHost;
use crate::dns_cache::{extract_edns_opt, question_info};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

const LOCAL_HOSTS_TTL: u32 = 60;

pub fn response(query: &[u8], hosts: &BTreeMap<String, LocalHost>) -> Option<Vec<u8>> {
    let (name, qtype, qclass, question_end) = question_info(query)?;
    if qclass != 1 || !matches!(qtype, 1 | 28 | 64 | 65) {
        return None;
    }
    let entry = hosts.get(&name)?;
    let flags = u16::from_be_bytes(query.get(2..4)?.try_into().ok()?);
    let response_flags = (flags & 0x7900) | 0x8080;
    let mut packet = Vec::with_capacity(query.len().saturating_add(512));
    packet.extend_from_slice(&query[..2]);
    packet.extend_from_slice(&response_flags.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    packet.extend_from_slice(query.get(12..question_end)?);

    let mut answers = 0u16;
    match qtype {
        1 => {
            for raw in &entry.ipv4 {
                if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
                    append_rr(&mut packet, 1, &ip.octets());
                    answers = answers.saturating_add(1);
                }
            }
        }
        28 => {
            for raw in &entry.ipv6 {
                if let Ok(ip) = raw.trim().parse::<Ipv6Addr>()
                    && ip.to_ipv4_mapped().is_none()
                {
                    append_rr(&mut packet, 28, &ip.octets());
                    answers = answers.saturating_add(1);
                }
            }
        }
        64 | 65 => {}
        _ => return None,
    }
    packet[6..8].copy_from_slice(&answers.to_be_bytes());
    if answers == 0 {
        append_soa(&mut packet);
        packet[8..10].copy_from_slice(&1u16.to_be_bytes());
    }
    if let Some(opt) = extract_edns_opt(query) {
        packet.extend_from_slice(&opt);
        packet[10..12].copy_from_slice(&1u16.to_be_bytes());
    }
    Some(packet)
}

fn append_rr(packet: &mut Vec<u8>, qtype: u16, address: &[u8]) {
    packet.extend_from_slice(&[0xc0, 0x0c]); // owner name points at QNAME
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&LOCAL_HOSTS_TTL.to_be_bytes());
    packet.extend_from_slice(&(address.len() as u16).to_be_bytes());
    packet.extend_from_slice(address);
}

fn append_soa(packet: &mut Vec<u8>) {
    packet.extend_from_slice(&[0xc0, 0x0c]); // SOA owner name
    packet.extend_from_slice(&6u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&LOCAL_HOSTS_TTL.to_be_bytes());
    let mut rdata = Vec::with_capacity(64);
    append_dns_name(&mut rdata, "ns.local-hosts.invalid");
    append_dns_name(&mut rdata, "hostmaster.local-hosts.invalid");
    for value in [
        1u32,
        LOCAL_HOSTS_TTL,
        LOCAL_HOSTS_TTL,
        LOCAL_HOSTS_TTL,
        LOCAL_HOSTS_TTL,
    ] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    packet.extend_from_slice(&rdata);
}

fn append_dns_name(packet: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16, with_opt: bool) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
        if with_opt {
            packet[10..12].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        }
        packet
    }

    #[test]
    fn returns_family_specific_local_a_and_aaaa_answers() {
        let hosts = BTreeMap::from([(
            "local.example".into(),
            LocalHost {
                ipv4: vec!["192.0.2.10".into()],
                ipv6: vec!["2001:4860:4860::8888".into()],
            },
        )]);
        let a = response(&query("LOCAL.example", 1, false), &hosts).unwrap();
        assert_eq!(u16::from_be_bytes(a[6..8].try_into().unwrap()), 1);
        assert_eq!(&a[a.len() - 4..], &[192, 0, 2, 10]);
        let aaaa = response(&query("local.example", 28, false), &hosts).unwrap();
        assert_eq!(u16::from_be_bytes(aaaa[6..8].try_into().unwrap()), 1);
        assert_eq!(
            &aaaa[aaaa.len() - 16..],
            &"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets()
        );
    }

    #[test]
    fn returns_nodata_with_soa_for_empty_family_and_svcb_https() {
        let hosts = BTreeMap::from([(
            "empty.example".into(),
            LocalHost {
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            },
        )]);
        for qtype in [1, 28, 64, 65] {
            let packet = response(&query("empty.example", qtype, false), &hosts).unwrap();
            assert_eq!(u16::from_be_bytes(packet[6..8].try_into().unwrap()), 0);
            assert_eq!(u16::from_be_bytes(packet[8..10].try_into().unwrap()), 1);
        }
    }

    #[test]
    fn preserves_edns_opt_and_does_not_intercept_other_types_or_unknown_hosts() {
        let hosts = BTreeMap::from([(
            "local.example".into(),
            LocalHost {
                ipv4: vec!["192.0.2.10".into()],
                ipv6: Vec::new(),
            },
        )]);
        let packet = response(&query("local.example", 1, true), &hosts).unwrap();
        assert_eq!(u16::from_be_bytes(packet[10..12].try_into().unwrap()), 1);
        assert!(packet.ends_with(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]));
        assert!(response(&query("local.example", 16, false), &hosts).is_none());
        assert!(response(&query("other.example", 1, false), &hosts).is_none());
    }
}
