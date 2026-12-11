//! ActiveDoH recurring probe cadence and outage retry policy.
//!
//! Mirrors the Go runtime: normal probes run every five minutes; after a
//! withdrawn selection, retries use 15s, 30s, 60s... capped at the normal
//! interval. A successful cycle resets the retry streak. The runner executes
//! the first cycle immediately and can be stopped or woken through a channel.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_RETRY_BASE: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct ProbeSchedule {
    interval: Duration,
    retry_base: Duration,
    consecutive_failures: u32,
}

impl Default for ProbeSchedule {
    fn default() -> Self {
        Self::new(DEFAULT_PROBE_INTERVAL, DEFAULT_RETRY_BASE)
    }
}

impl ProbeSchedule {
    pub fn new(interval: Duration, retry_base: Duration) -> Self {
        let interval = if interval.is_zero() {
            DEFAULT_PROBE_INTERVAL
        } else {
            interval
        };
        let retry_base = if retry_base.is_zero() {
            DEFAULT_RETRY_BASE
        } else {
            retry_base
        };
        Self {
            interval,
            retry_base,
            consecutive_failures: 0,
        }
    }

    /// Record the outcome of one complete selection cycle and return the delay
    /// before the next cycle.
    pub fn record_cycle(&mut self, selection_available: bool) -> Duration {
        if selection_available {
            self.consecutive_failures = 0;
            return self.interval;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = self.consecutive_failures.saturating_sub(1).min(31);
        self.retry_base
            .checked_mul(1u32 << shift)
            .unwrap_or(self.interval)
            .min(self.interval)
    }

    #[cfg(test)]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
    /// Test-only fixed-interval adapter retained for the scheduler regression test.
    #[cfg(test)]
    pub fn run_with_reload<F, R>(
        self,
        stop_or_wake: Receiver<()>,
        reload_interval: Duration,
        reload: F,
        cycle: R,
    ) where
        F: FnMut() -> bool,
        R: FnMut() -> bool,
    {
        self.run_with_dynamic_reload(
            stop_or_wake,
            reload_interval,
            reload,
            move || reload_interval,
            cycle,
        );
    }

    /// Like run_with_reload, but re-reads the configured reload interval after
    /// every reload attempt. This lets a hot-reloaded config change its own
    /// polling cadence without restarting the scheduler.
    pub fn run_with_dynamic_reload<F, I, R>(
        self,
        stop_or_wake: Receiver<()>,
        initial_reload_interval: Duration,
        reload: F,
        current_reload_interval: I,
        cycle: R,
    ) where
        F: FnMut() -> bool,
        I: FnMut() -> Duration,
        R: FnMut() -> bool,
    {
        let probe_interval = self.interval;
        self.run_with_dynamic_intervals(
            stop_or_wake,
            initial_reload_interval,
            reload,
            current_reload_interval,
            move || probe_interval,
            cycle,
        );
    }

    /// Also re-reads the configured health interval before every probe cycle.
    /// A successful hot reload wakes the next cycle immediately, and subsequent
    /// cycles use the latest configured interval without restarting the daemon.
    pub fn run_with_dynamic_intervals<F, I, P, R>(
        mut self,
        stop_or_wake: Receiver<()>,
        initial_reload_interval: Duration,
        mut reload: F,
        mut current_reload_interval: I,
        mut current_probe_interval: P,
        mut cycle: R,
    ) where
        F: FnMut() -> bool,
        I: FnMut() -> Duration,
        P: FnMut() -> Duration,
        R: FnMut() -> bool,
    {
        let normalize_reload_interval = |interval: Duration| {
            if interval.is_zero() {
                Duration::from_secs(5)
            } else {
                interval
            }
        };
        let normalize_probe_interval = |interval: Duration| {
            if interval.is_zero() {
                DEFAULT_PROBE_INTERVAL
            } else {
                interval
            }
        };
        let mut reload_interval = normalize_reload_interval(initial_reload_interval);
        let mut next_probe = Instant::now();
        let mut next_reload = Instant::now() + reload_interval;
        loop {
            let now = Instant::now();
            if now >= next_reload {
                if reload() {
                    next_probe = Instant::now();
                }
                reload_interval = normalize_reload_interval(current_reload_interval());
                next_reload = Instant::now() + reload_interval;
            }
            let now = Instant::now();
            if now >= next_probe {
                self.interval = normalize_probe_interval(current_probe_interval());
                let delay = self.record_cycle(cycle());
                next_probe = Instant::now() + delay;
            }
            let now = Instant::now();
            let wait = next_probe
                .saturating_duration_since(now)
                .min(next_reload.saturating_duration_since(now));
            match stop_or_wake.recv_timeout(wait) {
                Ok(()) => next_probe = Instant::now(),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Run cycles immediately, then wait according to the retry policy.
    /// Sending a message wakes the runner; dropping the sender stops it.
    #[cfg(test)]
    pub fn run<F>(mut self, stop_or_wake: Receiver<()>, mut cycle: F)
    where
        F: FnMut() -> bool,
    {
        loop {
            let delay = self.record_cycle(cycle());
            match stop_or_wake.recv_timeout(delay) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    #[test]
    fn outage_retry_backoff_matches_go_cadence_and_caps_at_interval() {
        let mut schedule = ProbeSchedule::default();
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(15));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(30));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(60));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(120));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(240));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(300));
        assert_eq!(schedule.record_cycle(false), Duration::from_secs(300));
    }

    #[test]
    fn successful_cycle_resets_retry_streak() {
        let mut schedule = ProbeSchedule::default();
        schedule.record_cycle(false);
        schedule.record_cycle(false);
        assert_eq!(schedule.consecutive_failures(), 2);
        assert_eq!(schedule.record_cycle(true), DEFAULT_PROBE_INTERVAL);
        assert_eq!(schedule.consecutive_failures(), 0);
        assert_eq!(schedule.record_cycle(false), DEFAULT_RETRY_BASE);
    }

    #[test]
    fn run_executes_immediately_and_channel_message_wakes_another_cycle() {
        let (sender, receiver) = mpsc::channel();
        sender.send(()).unwrap();
        drop(sender);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        ProbeSchedule::default().run(receiver, move || {
            observed.fetch_add(1, Ordering::SeqCst);
            true
        });
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn config_reload_timer_runs_independently_of_probe_cadence() {
        let (sender, receiver) = mpsc::channel();
        let reloads = Arc::new(AtomicUsize::new(0));
        let cycles = Arc::new(AtomicUsize::new(0));
        let stop = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            drop(sender);
        });
        let observed_reloads = Arc::clone(&reloads);
        let observed_cycles = Arc::clone(&cycles);
        ProbeSchedule::new(Duration::from_secs(60), Duration::from_secs(1)).run_with_reload(
            receiver,
            Duration::from_millis(10),
            move || observed_reloads.fetch_add(1, Ordering::SeqCst) == 0,
            move || {
                observed_cycles.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
        stop.join().unwrap();
        assert!(cycles.load(Ordering::SeqCst) >= 2);
        assert!(reloads.load(Ordering::SeqCst) >= 3);
    }

    #[test]
    fn dynamic_reload_timer_uses_the_updated_interval_after_hot_reload() {
        let (sender, receiver) = mpsc::channel();
        let interval_ms = Arc::new(AtomicUsize::new(30));
        let reloads = Arc::new(AtomicUsize::new(0));
        let cycles = Arc::new(AtomicUsize::new(0));
        let stop = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(125));
            drop(sender);
        });
        let reload_interval_for_reload = Arc::clone(&interval_ms);
        let reload_counter = Arc::clone(&reloads);
        let interval_for_scheduler = Arc::clone(&interval_ms);
        let cycle_counter = Arc::clone(&cycles);
        ProbeSchedule::new(Duration::from_secs(60), Duration::from_secs(1))
            .run_with_dynamic_reload(
                receiver,
                Duration::from_millis(30),
                move || {
                    let call = reload_counter.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        reload_interval_for_reload.store(8, Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                },
                move || Duration::from_millis(interval_for_scheduler.load(Ordering::SeqCst) as u64),
                move || {
                    cycle_counter.fetch_add(1, Ordering::SeqCst);
                    true
                },
            );
        stop.join().unwrap();
        assert!(reloads.load(Ordering::SeqCst) >= 7);
        assert!(cycles.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    fn dynamic_probe_interval_uses_hot_reloaded_health_setting() {
        let (sender, receiver) = mpsc::channel();
        let interval_ms = Arc::new(AtomicUsize::new(200));
        let reloads = Arc::new(AtomicUsize::new(0));
        let cycles = Arc::new(AtomicUsize::new(0));
        let stop = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(125));
            drop(sender);
        });
        let interval_for_reload = Arc::clone(&interval_ms);
        let reload_count = Arc::clone(&reloads);
        let interval_for_scheduler = Arc::clone(&interval_ms);
        let cycle_count = Arc::clone(&cycles);

        ProbeSchedule::new(Duration::from_millis(200), DEFAULT_RETRY_BASE)
            .run_with_dynamic_intervals(
                receiver,
                Duration::from_millis(25),
                move || {
                    let call = reload_count.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        interval_for_reload.store(20, Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                },
                || Duration::from_secs(10),
                move || {
                    Duration::from_millis(interval_for_scheduler.load(Ordering::SeqCst) as u64)
                },
                move || {
                    cycle_count.fetch_add(1, Ordering::SeqCst);
                    true
                },
            );

        stop.join().unwrap();
        assert!(reloads.load(Ordering::SeqCst) >= 1);
        assert!(
            cycles.load(Ordering::SeqCst) >= 5,
            "the updated 20 ms interval should schedule repeated cycles before shutdown"
        );
    }

    #[test]
    fn zero_intervals_use_safe_defaults_and_retry_base_is_bounded() {
        let mut schedule = ProbeSchedule::new(Duration::ZERO, Duration::ZERO);
        assert_eq!(schedule.record_cycle(false), DEFAULT_RETRY_BASE);
        let mut short = ProbeSchedule::new(Duration::from_secs(10), Duration::from_secs(30));
        assert_eq!(short.record_cycle(false), Duration::from_secs(10));
    }
}
