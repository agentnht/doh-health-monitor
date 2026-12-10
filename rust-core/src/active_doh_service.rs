//! Long-lived ActiveDoH service adapter.
//!
//! Loads the Go-compatible config/source snapshot, builds per-domain probe
//! targets, and connects the recurring retry scheduler to complete selection
//! cycles. The executable entrypoint does not start this service yet.
use crate::active_doh_candidates::UpstreamEndpoint;
use crate::active_doh_cycle::{run_selection_cycle, SelectionCycle, SelectionCycleError};
use crate::active_doh_probe::ProbePlan;
use crate::active_doh_probe_runner::ProbeTarget;
use crate::active_doh_runtime::ProbeSchedule;
use crate::active_doh_selector::{Policy, Selector};
use crate::config::Config;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::time::{Duration, SystemTime};

pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(9);
pub const DEFAULT_PROBE_WORKERS: usize = 6;

pub struct ActiveDohService {
    config: Config,
    endpoints: Vec<UpstreamEndpoint>,
    bootstrap_resolvers: Vec<std::net::SocketAddr>,
    targets: Vec<ProbeTarget>,
    selector: Selector,
    config_generation: u64,
}

impl ActiveDohService {
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let (config, doh_urls) = Config::load_directory(data_dir)?;
        Self::from_snapshot(config, doh_urls)
    }

    pub fn from_snapshot(config: Config, doh_urls: BTreeMap<String, String>) -> Result<Self, String> {
        config.validate()?;
        let endpoints = config.upstreams.iter().filter_map(|upstream| {
            doh_urls.get(&upstream.id).map(|url| UpstreamEndpoint {
                server_id: upstream.id.clone(),
                url: url.clone(),
            })
        }).collect::<Vec<_>>();
        if endpoints.is_empty() {
            return Err("no configured DoH endpoints are available".into());
        }
        let group = config.groups.iter().find(|group| group.id == "google")
            .ok_or("config.json has no Google group")?;
        let targets = group.checks.iter().map(|check| ProbeTarget {
            domain: check.domain.clone(),
            qtypes: check.qtypes.clone(),
            required: check.required,
            http_url: check.http_url.clone(),
            expected_status: check.expected_status.clone(),
            verify_oidc: check.verify_oidc,
        }).collect();
        Ok(Self {
            bootstrap_resolvers: config.bootstrap_sockets(),
            config,
            endpoints,
            targets,
            selector: Selector::new(Policy::default()),
            config_generation: 1,
        })
    }

    pub fn targets(&self) -> &[ProbeTarget] { &self.targets }
    pub fn endpoints(&self) -> &[UpstreamEndpoint] { &self.endpoints }
    pub fn selector(&self) -> &Selector { &self.selector }

    pub fn run_cycle(&mut self, now: SystemTime) -> Result<SelectionCycle, SelectionCycleError> {
        run_selection_cycle(
            &mut self.selector,
            &self.endpoints,
            &self.bootstrap_resolvers,
            &self.targets,
            ProbePlan::new(self.config.smartdns_enabled, self.config.ipv6_enabled),
            &[],
            DEFAULT_LOOKUP_TIMEOUT,
            DEFAULT_PROBE_TIMEOUT,
            DEFAULT_PROBE_WORKERS,
            self.config_generation,
            now,
        )
    }

    /// Run immediately and then follow the production retry cadence. A closed
    /// channel stops the service; sending a unit value requests an early cycle.
    pub fn run(self, wake_or_stop: Receiver<()>) {
        let mut service = self;
        ProbeSchedule::default().run(wake_or_stop, || {
            service.run_cycle(SystemTime::now())
                .is_ok_and(|cycle| cycle.selection.is_some())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "doh-rust-active-service-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn loads_source_defined_targets_and_preserves_each_qtype_list() {
        let dir = temp_dir();
        Config::load_directory(&dir).unwrap();
        fs::write(
            dir.join("tst-domen.txt"),
            "# domain;qtypes;required;http_url;expected_status;verify_oidc\nalpha.example;AAAA;1;;;0\nbeta.example;A,HTTPS;0;;;0\n",
        ).unwrap();
        let service = ActiveDohService::load(&dir).unwrap();
        assert_eq!(service.endpoints().len(), 6);
        assert_eq!(service.targets().len(), 2);
        assert_eq!(service.targets()[0].qtypes, vec![28]);
        assert!(service.targets()[0].required);
        assert_eq!(service.targets()[1].qtypes, vec![1, 65]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_a_snapshot_without_any_provider_endpoint() {
        let config = Config::default_config();
        assert!(ActiveDohService::from_snapshot(config, BTreeMap::new()).is_err());
    }
}
