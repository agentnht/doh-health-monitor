//! Pure ActiveDoH probe planning helpers ported from active_doh.go.
//!
//! Network execution is kept outside this module so plans can be tested and
//! later consumed by a bounded probe-worker runtime.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbePlan {
    pub stop_at_first_success: bool,
    pub skip_ipv6: bool,
}

impl ProbePlan {
    pub fn new(smart_dns_enabled: bool, ipv6_enabled: bool) -> Self {
        Self {
            stop_at_first_success: !smart_dns_enabled,
            skip_ipv6: smart_dns_enabled && !ipv6_enabled,
        }
    }

    /// Explicit QTypes always win over the implicit A+AAAA default, matching
    /// the Go implementation even when SmartDNS is configured IPv4-only.
    pub fn qtypes(self, configured: &[u16]) -> Vec<u16> {
        let qtypes = normalize_qtypes(configured);
        if !configured.is_empty() || !self.skip_ipv6 {
            return qtypes;
        }
        vec![1]
    }
}

/// Remove zero and duplicate QTypes while preserving their configured order.
/// An empty or entirely invalid list means the standard A+AAAA pair.
pub fn normalize_qtypes(configured: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(configured.len().max(2));
    for qtype in configured.iter().copied().filter(|q| *q != 0) {
        if !out.contains(&qtype) {
            out.push(qtype);
        }
    }
    if out.is_empty() { vec![1, 28] } else { out }
}

#[cfg(test)]
pub fn merge_qtypes(first: &[u16], second: &[u16]) -> Vec<u16> {
    let mut out = normalize_qtypes(first);
    for qtype in normalize_qtypes(second) {
        if !out.contains(&qtype) {
            out.push(qtype);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_plan_skips_aaaa_only_for_ipv4_smart_dns() {
        assert_eq!(ProbePlan::new(true, false).qtypes(&[]), vec![1]);
        assert_eq!(ProbePlan::new(true, true).qtypes(&[]), vec![1, 28]);
        assert_eq!(ProbePlan::new(false, false).qtypes(&[]), vec![1, 28]);
    }

    #[test]
    fn explicit_qtypes_remain_authoritative_in_ipv4_smart_dns() {
        assert_eq!(ProbePlan::new(true, false).qtypes(&[28]), vec![28]);
        assert_eq!(ProbePlan::new(true, false).qtypes(&[1, 28]), vec![1, 28]);
    }

    #[test]
    fn qtypes_remove_zero_and_duplicates_preserving_order() {
        assert_eq!(normalize_qtypes(&[28, 1, 28, 0, 15]), vec![28, 1, 15]);
        assert_eq!(normalize_qtypes(&[0, 0]), vec![1, 28]);
    }

    #[test]
    fn merged_qtypes_keep_first_order_and_append_new_types() {
        assert_eq!(
            merge_qtypes(&[28, 1], &[1, 15, 28, 16]),
            vec![28, 1, 15, 16]
        );
    }
}
