//! Bounded DNS response cache with FIFO eviction and RFC 8767 stale serving.
//! The policy mirrors the production Go cache: insertion copies packets, hits
//! restore the request ID and decrement RR TTLs, and stale hits rewrite RR TTLs to 1.

use crate::dns_cache::{decrement_ttls, rr_ttl_positions};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ITEM_OVERHEAD_ESTIMATE: usize = 128;

#[derive(Clone, Copy, Debug)]
pub struct CacheLimits {
    pub enabled: bool,
    pub max_entries: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: usize,
    pub hits: u64,
    pub stale_hits: u64,
}

struct CacheEntry {
    packet: Vec<u8>,
    expires: Instant,
    inserted: Instant,
    size: usize,
    generation: u64,
}

struct CacheOrderEntry {
    key: String,
    generation: u64,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<String, CacheEntry>,
    order: Vec<CacheOrderEntry>,
    order_head: usize,
    bytes: usize,
    sequence: u64,
    hits: u64,
    stale_hits: u64,
}

/// Thread-safe bounded cache. FIFO generations prevent an old queue entry
/// from evicting a newer replacement for the same key.
#[derive(Default)]
pub struct DnsCache {
    state: Mutex<CacheState>,
}

impl DnsCache {
    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn store_with_ttl(
        &self,
        key: &str,
        packet: &[u8],
        ttl: Duration,
        limits: CacheLimits,
    ) -> bool {
        if !limits.enabled
            || ttl.is_zero()
            || packet.len() < 12
            || limits.max_entries == 0
            || limits.max_bytes < 1024
        {
            return false;
        }
        let Some(cost) = key
            .len()
            .checked_add(packet.len())
            .and_then(|value| value.checked_add(ITEM_OVERHEAD_ESTIMATE))
        else {
            return false;
        };
        if cost > limits.max_bytes {
            return false;
        }

        let now = Instant::now();
        let mut state = self.lock();
        if let Some(previous) = state.entries.remove(key) {
            state.bytes = state.bytes.saturating_sub(previous.size);
        }
        state.sequence = state.sequence.wrapping_add(1);
        let generation = state.sequence;
        state.entries.insert(
            key.to_owned(),
            CacheEntry {
                packet: packet.to_vec(),
                expires: now + ttl,
                inserted: now,
                size: cost,
                generation,
            },
        );
        state.bytes = state.bytes.saturating_add(cost);
        state.order.push(CacheOrderEntry {
            key: key.to_owned(),
            generation,
        });

        while state.entries.len() > limits.max_entries || state.bytes > limits.max_bytes {
            if !evict_oldest(&mut state) {
                break;
            }
        }
        compact_order(&mut state, limits.max_entries);
        true
    }

    /// Return a fresh answer with the caller's transaction ID and aged TTLs.
    /// Expired answers remain available only through the explicit stale path.
    pub fn get(&self, key: &str, request_id: u16, stale_window: Duration) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut state = self.lock();
        let expired_at = state.entries.get(key).map(|entry| entry.expires)?;
        if now >= expired_at {
            if stale_window.is_zero() || now.duration_since(expired_at) > stale_window {
                remove_entry(&mut state, key);
            }
            return None;
        }

        state.hits = state.hits.saturating_add(1);
        let entry = state.entries.get(key)?;
        let mut packet = entry.packet.clone();
        let elapsed = now
            .saturating_duration_since(entry.inserted)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        packet[..2].copy_from_slice(&request_id.to_be_bytes());
        if rr_ttl_positions(&packet).is_some() {
            let _ = decrement_ttls(&mut packet, elapsed);
        }
        Some(packet)
    }

    /// Return a recently expired answer only when the caller has already
    /// decided that the upstream request failed. Stale RR TTLs are set to 1.
    pub fn get_stale(&self, key: &str, request_id: u16, stale_window: Duration) -> Option<Vec<u8>> {
        if stale_window.is_zero() {
            return None;
        }
        let now = Instant::now();
        let mut state = self.lock();
        let expires = state.entries.get(key).map(|entry| entry.expires)?;
        if now < expires {
            return None;
        }
        if now.duration_since(expires) > stale_window {
            remove_entry(&mut state, key);
            return None;
        }

        let mut packet = state.entries.get(key)?.packet.clone();
        packet[..2].copy_from_slice(&request_id.to_be_bytes());
        let positions = rr_ttl_positions(&packet)?;
        for offset in positions {
            packet[offset..offset + 4].copy_from_slice(&1u32.to_be_bytes());
        }
        state.stale_hits = state.stale_hits.saturating_add(1);
        Some(packet)
    }

    pub fn clear(&self) {
        let mut state = self.lock();
        state.entries.clear();
        state.order.clear();
        state.order_head = 0;
        state.bytes = 0;
    }

    pub fn stats(&self) -> CacheStats {
        let state = self.lock();
        CacheStats {
            entries: state.entries.len(),
            bytes: state.bytes,
            hits: state.hits,
            stale_hits: state.stale_hits,
        }
    }
}

fn remove_entry(state: &mut CacheState, key: &str) {
    if let Some(entry) = state.entries.remove(key) {
        state.bytes = state.bytes.saturating_sub(entry.size);
    }
}

fn evict_oldest(state: &mut CacheState) -> bool {
    while state.order_head < state.order.len() {
        let queued_key = state.order[state.order_head].key.clone();
        let queued_generation = state.order[state.order_head].generation;
        state.order_head += 1;
        let is_current = state
            .entries
            .get(&queued_key)
            .is_some_and(|entry| entry.generation == queued_generation);
        if is_current {
            remove_entry(state, &queued_key);
            return true;
        }
    }
    false
}

fn compact_order(state: &mut CacheState, max_entries: usize) {
    if state.order.len() <= max_entries.saturating_mul(2).saturating_add(1024) {
        return;
    }
    let mut compact = Vec::with_capacity(state.entries.len());
    for queued in state.order.iter().skip(state.order_head) {
        if state
            .entries
            .get(&queued.key)
            .is_some_and(|entry| entry.generation == queued.generation)
        {
            compact.push(CacheOrderEntry {
                key: queued.key.clone(),
                generation: queued.generation,
            });
        }
    }
    state.order = compact;
    state.order_head = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(id: u16, ttl: u32) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x8180u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&[1, b'x', 0]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&[192, 0, 2, 1]);
        p
    }

    fn limits(max_entries: usize, max_bytes: usize) -> CacheLimits {
        CacheLimits {
            enabled: true,
            max_entries,
            max_bytes,
        }
    }

    #[test]
    fn stores_a_copy_and_restores_request_id() {
        let cache = DnsCache::default();
        let mut original = response(1, 120);
        assert!(cache.store_with_ttl("a", &original, Duration::from_secs(60), limits(8, 4096)));
        original.fill(0);
        let hit = cache.get("a", 0x4321, Duration::ZERO).unwrap();
        assert_eq!(&hit[..2], &0x4321u16.to_be_bytes());
        assert_eq!(u32::from_be_bytes(hit[25..29].try_into().unwrap()), 120);
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn expired_answer_is_only_available_through_stale_path() {
        let cache = DnsCache::default();
        let packet = response(1, 120);
        assert!(cache.store_with_ttl("a", &packet, Duration::from_millis(15), limits(8, 4096)));
        std::thread::sleep(Duration::from_millis(25));
        assert!(cache.get("a", 2, Duration::from_secs(1)).is_none());
        let stale = cache.get_stale("a", 2, Duration::from_secs(1)).unwrap();
        assert_eq!(&stale[..2], &2u16.to_be_bytes());
        assert_eq!(u32::from_be_bytes(stale[25..29].try_into().unwrap()), 1);
        assert_eq!(cache.stats().stale_hits, 1);
    }

    #[test]
    fn stale_window_expiry_removes_the_entry() {
        let cache = DnsCache::default();
        let packet = response(1, 120);
        assert!(cache.store_with_ttl("a", &packet, Duration::from_millis(10), limits(8, 4096)));
        std::thread::sleep(Duration::from_millis(15));
        assert!(cache.get_stale("a", 2, Duration::from_millis(10)).is_some());
        std::thread::sleep(Duration::from_millis(15));
        assert!(cache.get_stale("a", 2, Duration::from_millis(10)).is_none());
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().bytes, 0);
    }

    #[test]
    fn fifo_eviction_ignores_stale_generation_after_replacement() {
        let cache = DnsCache::default();
        let packet = response(1, 120);
        let config = limits(2, 4096);
        assert!(cache.store_with_ttl("a", &packet, Duration::from_secs(60), config));
        assert!(cache.store_with_ttl("b", &packet, Duration::from_secs(60), config));
        assert!(cache.store_with_ttl("a", &packet, Duration::from_secs(60), config));
        assert!(cache.store_with_ttl("c", &packet, Duration::from_secs(60), config));
        assert!(cache.get("a", 1, Duration::ZERO).is_some());
        assert!(cache.get("b", 1, Duration::ZERO).is_none());
        assert!(cache.get("c", 1, Duration::ZERO).is_some());
        assert_eq!(cache.stats().entries, 2);
    }

    #[test]
    fn byte_limit_evicts_oldest_entry() {
        let cache = DnsCache::default();
        let packet = response(1, 120);
        let mut large = packet.clone();
        large.resize(700, 0);
        let config = limits(8, 1024);
        assert!(cache.store_with_ttl("first", &large, Duration::from_secs(60), config));
        assert!(cache.store_with_ttl("second", &large, Duration::from_secs(60), config));
        assert_eq!(cache.stats().entries, 1);
        assert!(cache.get("first", 1, Duration::ZERO).is_none());
        assert!(cache.get("second", 1, Duration::ZERO).is_some());
        assert!(cache.stats().bytes <= 1024);
    }

    #[test]
    fn disabled_or_invalid_limits_reject_insertion() {
        let cache = DnsCache::default();
        let packet = response(1, 120);
        assert!(!cache.store_with_ttl(
            "a",
            &packet,
            Duration::from_secs(60),
            CacheLimits {
                enabled: false,
                max_entries: 8,
                max_bytes: 4096,
            }
        ));
        assert!(!cache.store_with_ttl("b", &packet, Duration::from_secs(60), limits(0, 4096)));
        assert_eq!(cache.stats().entries, 0);
    }
}
