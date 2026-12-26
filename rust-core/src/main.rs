use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn shutdown_signal_handler(_signal: libc::c_int) {
    // A single atomic store is signal-safe on the supported Linux x86_64 target.
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_shutdown_handlers() -> Result<(), String> {
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    let handler = shutdown_signal_handler as *const () as libc::sighandler_t;
    // SAFETY: the handler has the POSIX signal ABI and only writes a lock-free atomic flag.
    unsafe {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if libc::signal(signal, handler) == libc::SIG_ERR {
                return Err(format!(
                    "install signal handler for {signal}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

struct ProcessLock {
    _file: File,
    pid_path: std::path::PathBuf,
    pid: Option<u32>,
}

impl ProcessLock {
    fn publish_pid(&mut self) -> Result<(), String> {
        if self.pid.is_some() {
            return Ok(());
        }
        let pid = std::process::id();
        crate::config_sources::atomic_write_regular_file(
            &self.pid_path,
            format!("{pid}\n").as_bytes(),
        )?;
        self.pid = Some(pid);
        Ok(())
    }
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let current = crate::config_sources::read_regular_text(&self.pid_path, 64)
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok());
            if current == Some(pid) {
                let _ = std::fs::remove_file(&self.pid_path);
            }
        }
        // Keep the advisory lock until after PID cleanup. Otherwise a new
        // owner could publish its PID between unlock and remove_file, and this
        // process would then delete the new owner's marker.
        // SAFETY: _file remains a live descriptor for the duration of Drop.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn acquire_process_lock(data_dir: &std::path::Path) -> Result<ProcessLock, String> {
    // Share Go's lock and PID paths so migration and rollback cannot start
    // two daemons against the same plugin data directory.
    let lock_path = data_dir.join("doh-health-monitor.lock");
    let pid_path = data_dir.join("doh-health-monitor.pid");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(&lock_path)
        .map_err(|error| format!("open daemon lock {}: {error}", lock_path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("secure daemon lock {}: {error}", lock_path.display()))?;
    // SAFETY: file is a live descriptor and LOCK_EX | LOCK_NB are valid flock flags.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            let pid = crate::config_sources::read_regular_text(&pid_path, 64)
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|pid| *pid > 0);
            return Err(match pid {
                Some(pid) => {
                    format!("another doh-health-monitor instance is already running (PID {pid})")
                }
                None => "another doh-health-monitor instance is already starting or running".into(),
            });
        }
        return Err(format!("lock daemon data directory: {error}"));
    }
    file.set_len(0)
        .map_err(|error| format!("truncate daemon lock: {error}"))?;
    file.sync_data()
        .map_err(|error| format!("sync daemon lock: {error}"))?;
    Ok(ProcessLock {
        _file: file,
        pid_path,
        pid: None,
    })
}

mod active_doh_candidates;
mod active_doh_cycle;
mod active_doh_probe;
mod active_doh_probe_runner;
mod active_doh_runtime;
mod active_doh_selector;
mod active_doh_service;
mod bootstrap_resolver;
mod config;
mod config_sources;
mod dns_cache;
mod dns_cache_store;
mod dns_diagnostic;
mod dns_server;
mod doh_client;
mod gemini;
mod http_server;
mod local_hosts;
mod logging;
mod lucx_events;
mod plugin_check;
mod quad_doh;
mod smart_hosts;
mod smart_hosts_builder;
mod transaction;

// Keep the existing UI inside the eventual single executable. These constants
// intentionally compile the current, unchanged UI into this binary already.
const WEB_UI_INDEX: &str = include_str!("../../webui/index.html");
const WEB_UI_APP: &str = include_str!("../../webui/app.js");

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => {
            println!("doh-health-monitor {}", env!("CARGO_PKG_VERSION"));
        }
        Some("--recover-rollback") => {
            if args.next().is_some() {
                eprintln!("--recover-rollback does not accept additional arguments");
                std::process::exit(2);
            }
            let result = plugin_data_dir()
                .and_then(|data_dir| transaction::recover_pending_rollback(&data_dir));
            match result {
                Ok(true) => println!(
                    "[OK] Pending plugin transaction rolled back by host recovery executable."
                ),
                Ok(false) => println!(
                    "[INFO] No external rollback required; normal Plugin Manager startup may proceed."
                ),
                Err(error) => {
                    crate::logging::emit(
                        "ERROR",
                        format_args!("external rollback recovery: {error}"),
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("--run") | None => {
            if let Err(error) = run_daemon() {
                crate::logging::emit("ERROR", format_args!("runtime error: {error}"));
                std::process::exit(1);
            }
        }
        Some("web") => {
            if args.next().is_some() {
                eprintln!("WEB_UI does not accept additional arguments");
                std::process::exit(2);
            }
            if let Err(error) = run_web_ui() {
                crate::logging::emit("ERROR", format_args!("Web UI error: {error}"));
                std::process::exit(1);
            }
        }
        Some("features") => {
            let rest = args.collect::<Vec<_>>();
            if let Err(error) = run_features(&rest) {
                eprintln!("features: {error}");
                std::process::exit(1);
            }
        }
        Some("dns") => {
            let rest = args.collect::<Vec<_>>();
            if let Err(error) = run_dns(&rest) {
                eprintln!("dns: {error}");
                std::process::exit(1);
            }
        }
        Some("check") => {
            let rest = args.collect::<Vec<_>>();
            if let Err(error) = run_check(&rest) {
                eprintln!("check: {error}");
                std::process::exit(1);
            }
        }
        Some("healthcheck") => {
            if args.next().is_some() {
                eprintln!("HEALTHCHECK does not accept additional arguments");
                std::process::exit(2);
            }
            if let Err(error) = run_healthcheck() {
                eprintln!("healthcheck: {error}");
                std::process::exit(1);
            }
        }
        Some("--help") | Some("-h") => {
            println!(
                "DoH Health Monitor {}\n\nUsage:\n  doh-health-monitor              Start the DNS/ActiveDoH daemon\n  doh-health-monitor --run        Start the DNS/ActiveDoH daemon\n  doh-health-monitor --recover-rollback  Recover a pending update from host libexec\n  doh-health-monitor web          Start a temporary Web UI process\n  doh-health-monitor check [--timeout 15s] [--plugin-service NAME] [--plugin-status-url URL] [--plugin-port PORT]\n  doh-health-monitor features status [--json] | smart-hosts enable|disable\n  doh-health-monitor dns explain <name>\n  doh-health-monitor healthcheck\n  doh-health-monitor --version    Print version\n  doh-health-monitor --self-check Verify embedded Web UI assets",
                env!("CARGO_PKG_VERSION"),
            );
        }
        Some("--self-check") => {
            println!(
                "rust-core={} ui=index.html:{}B,app.js:{}B",
                env!("CARGO_PKG_VERSION"),
                WEB_UI_INDEX.len(),
                WEB_UI_APP.len()
            );
        }
        Some(other) => {
            eprintln!(
                "unknown argument: {other}; supported: web, check, healthcheck, features, dns, --version, --self-check, --recover-rollback, --run"
            );
            std::process::exit(2);
        }
    }
}

fn plugin_data_dir() -> Result<std::path::PathBuf, String> {
    std::env::var_os("LUCX_PLUGIN_DATA")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "LUCX_PLUGIN_DATA is required".to_string())
}

fn load_runtime_config(data_dir: &std::path::Path) -> Result<config::Config, String> {
    let path = data_dir.join("config.json");
    let raw = config_sources::read_regular_text(&path, 2 * 1024 * 1024)?;
    config::Config::from_json(&raw)
}

fn feature_status_json(
    config: &config::Config,
    runtime: Option<&serde_json::Value>,
) -> serde_json::Value {
    let runtime_field = |path: &str| runtime.and_then(|status| status.pointer(path));
    serde_json::json!({
        "ok": true,
        "initialized": config.initialized,
        "smart_hosts_enabled": config.smart_hosts_enabled,
        "dns_subsystem": if config.initialized { "active" } else { "uninitialized" },
        "runtime_status_available": runtime.is_some(),
        "smartdns_endpoint_health": runtime_field("/smartdns/endpoint_health")
            .and_then(serde_json::Value::as_str),
        "smartdns_active": runtime_field("/smartdns/active")
            .and_then(serde_json::Value::as_bool),
        "src_updater_state": runtime_field("/src_updater/state")
            .and_then(serde_json::Value::as_str),
        "src_updater_origin": runtime_field("/src_updater/origin")
            .and_then(serde_json::Value::as_str),
        "src_generation_age_seconds": runtime_field("/src_updater/generation_age_seconds")
            .and_then(serde_json::Value::as_u64),
        "src_domain_count": runtime_field("/src_updater/domain_count")
            .and_then(serde_json::Value::as_u64),
        "src_source_count": runtime_field("/src_updater/source_count")
            .and_then(serde_json::Value::as_u64),
        "src_source_errors": runtime_field("/src_updater/source_errors")
            .and_then(serde_json::Value::as_u64),
        "smartdns_prewarmer_state": runtime_field("/smartdns_prewarmer/state")
            .and_then(serde_json::Value::as_str),
        "quad_doh_available": runtime_field("/quad_doh/available")
            .and_then(serde_json::Value::as_bool),
        "quad_doh_hostname": runtime_field("/quad_doh/hostname")
            .and_then(serde_json::Value::as_str)
    })
}

fn run_features(args: &[String]) -> Result<(), String> {
    let data_dir = plugin_data_dir()?;
    match args {
        [command] if command.eq_ignore_ascii_case("status") => {
            let config = http_server::read_managed_feature_config(&data_dir)?;
            let feature_state = |enabled: bool| {
                if enabled {
                    "ВКЛЮЧЕНО"
                } else {
                    "ОТКЛЮЧЕНО"
                }
            };
            println!("Конфигурация config.json:");
            println!(
                "  Smart Hosts: {}",
                feature_state(config.smart_hosts_enabled)
            );

            match read_status_api_token(&data_dir) {
                Ok(token) => {
                    let runtime = proxy_daemon_status(config.http_listen, &token);
                    if runtime.starts_with("{\"error\":") {
                        println!("[WARN] Runtime status недоступен: {runtime}");
                    } else {
                        println!("Фактическое состояние демона:");
                        println!("{runtime}");
                    }
                }
                Err(error) => {
                    println!("[WARN] Runtime status недоступен: {error}");
                }
            }
            Ok(())
        }
        [command, output_format]
            if command.eq_ignore_ascii_case("status") && output_format == "--json" =>
        {
            let config = http_server::read_managed_feature_config(&data_dir)?;
            let runtime = read_status_api_token(&data_dir)
                .ok()
                .map(|token| proxy_daemon_status(config.http_listen, &token))
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .filter(|status| status.is_object() && status.get("error").is_none());
            println!("{}", feature_status_json(&config, runtime.as_ref()));
            Ok(())
        }
        [feature, action] if matches!(feature.to_ascii_lowercase().as_str(), "smart-hosts") => {
            let enabled = match action.to_ascii_lowercase().as_str() {
                "enable" => true,
                "disable" => false,
                _ => return Err("action must be enable or disable".into()),
            };
            let feature = feature.to_ascii_lowercase();
            let (changed, config) =
                http_server::update_managed_feature_config(&data_dir, &feature, enabled)?;
            let label = "Smart Hosts";
            let state = if enabled {
                "включён"
            } else {
                "отключён"
            };
            if changed {
                println!(
                    "[OK] {label} {state}: config.json сохранён; резервная копия — config.json.bak."
                );
            } else {
                println!("[INFO] {label} уже {state}.");
            }
            println!(
                "[INFO] При работающем демоне настройка применится автоматически примерно через {} с; перезапуск не требуется.",
                config.reload_interval_seconds
            );
            Ok(())
        }
        _ => Err("usage: features status [--json] | features smart-hosts enable|disable".into()),
    }
}

fn run_dns(args: &[String]) -> Result<(), String> {
    match args {
        [command, name] if command.eq_ignore_ascii_case("explain") => {
            let data_dir = plugin_data_dir()?;
            let (config, doh_urls) = config::Config::load_directory(&data_dir)?;
            let service = active_doh_service::ActiveDohService::from_snapshot(config, doh_urls)?;
            let _ = service
                .smart_hosts_runtime()
                .reload(&data_dir, service.config().smart_hosts_enabled);
            println!("{}", service.explain_dns_name(name, &data_dir));
            Ok(())
        }
        _ => Err("usage: dns explain <name>".into()),
    }
}

fn run_check(args: &[String]) -> Result<(), String> {
    plugin_check::run(args)
}

fn run_healthcheck() -> Result<(), String> {
    let data_dir = plugin_data_dir()?;
    let config = http_server::read_managed_feature_config(&data_dir)?;
    let status_url = format!("http://{}/healthz", config.http_listen);
    plugin_check::check_health_endpoint(&status_url, std::time::Duration::from_secs(3))?;
    println!(
        "OK: DoH Health Monitor HTTP listener {} is healthy",
        config.http_listen
    );
    Ok(())
}

fn read_status_api_token(data_path: &std::path::Path) -> Result<String, String> {
    let token_path = data_path.join("status-api.token");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let token_file = options
        .open(&token_path)
        .map_err(|error| format!("open status API token {}: {error}", token_path.display()))?;
    let metadata = token_file
        .metadata()
        .map_err(|error| format!("inspect status API token {}: {error}", token_path.display()))?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("status API token file is not a regular file within the size limit".into());
    }
    let mut status_token = String::new();
    token_file
        .take(4096)
        .read_to_string(&mut status_token)
        .map_err(|error| format!("read status API token: {error}"))?;
    let status_token = status_token.trim().to_owned();
    if status_token.len() != 64 || !status_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("status API token file is invalid".into());
    }
    Ok(status_token)
}

fn proxy_daemon_status(address: std::net::SocketAddr, token: &str) -> String {
    use std::net::TcpStream;
    use std::time::Duration;

    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(2)) else {
        return "{\"error\":\"daemon status endpoint unavailable\"}".into();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = format!(
        "GET /status HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return "{\"error\":\"daemon status request failed\"}".into();
    }
    let mut response = Vec::new();
    if stream
        .take(2 * 1024 * 1024)
        .read_to_end(&mut response)
        .is_err()
    {
        return "{\"error\":\"daemon status response failed\"}".into();
    }
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return "{\"error\":\"invalid daemon status response\"}".into();
    };
    let headers = String::from_utf8_lossy(&response[..header_end]);
    if !headers
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.1 200 ") || line.starts_with("HTTP/1.0 200 "))
    {
        return "{\"error\":\"daemon status request unauthorized or unavailable\"}".into();
    }
    String::from_utf8_lossy(&response[header_end + 4..]).into_owned()
}

fn run_web_ui() -> Result<(), String> {
    use crate::http_server::{create_webui_bootstrap_token, serve_gracefully as serve_http};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    install_shutdown_handlers()?;

    let data_dir = std::env::var("LUCX_PLUGIN_DATA")
        .map_err(|_| "LUCX_PLUGIN_DATA is required".to_string())?;
    let data_path = std::path::Path::new(&data_dir);
    let config = load_runtime_config(data_path)?;
    let status_address = config.http_listen;

    let status_token = read_status_api_token(data_path)?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|error| format!("bind temporary Web UI listener: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("read Web UI listener address: {error}"))?
        .port();
    let bootstrap_token = create_webui_bootstrap_token()?;
    println!("WEB_UI_READY port={port} token={bootstrap_token}");
    let proxy_token = status_token.clone();
    let status_handler =
        std::sync::Arc::new(move || proxy_daemon_status(status_address, &proxy_token));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_on_eof = Arc::clone(&stop);
    // Plugin Manager closes the coprocess pipe when the operator exits the UI.
    // Stream to the sink so an unexpectedly long-lived pipe cannot grow memory.
    let _stdin_thread = thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut sink = std::io::sink();
        let _ = std::io::copy(&mut input, &mut sink);
        crate::logging::emit(
            "INFO",
            format_args!("WEB_UI supervisor control pipe closed"),
        );
        stop_on_eof.store(true, Ordering::Release);
    });

    let stop_on_signal = Arc::clone(&stop);
    let signal_thread = thread::spawn(move || {
        while !stop_on_signal.load(Ordering::Acquire) {
            if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                crate::logging::emit("INFO", format_args!("WEB_UI shutdown signal received"));
                stop_on_signal.store(true, Ordering::Release);
                break;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
    });

    let result = serve_http(
        listener,
        status_token,
        bootstrap_token,
        data_path.to_path_buf(),
        status_handler,
        Arc::clone(&stop),
    );
    stop.store(true, Ordering::Release);
    let _ = signal_thread.join();
    result.map_err(|error| format!("serve temporary Web UI: {error}"))
}

fn run_after_ready<T>(emit_ready: impl FnOnce(), start_worker: impl FnOnce() -> T) -> T {
    emit_ready();
    start_worker()
}

fn run_daemon() -> Result<(), String> {
    use crate::active_doh_service::ActiveDohService;
    use crate::dns_server::{
        DnsServerConfig, DnsServerCounters, serve_tcp_with_peer, serve_udp_with_peer,
    };
    use crate::http_server::{serve_status_only as serve_http, write_status_token};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::{Arc, mpsc};
    use std::thread;

    let data_dir = std::env::var("LUCX_PLUGIN_DATA")
        .map_err(|_| "LUCX_PLUGIN_DATA is required".to_string())?;
    let data_path = std::path::Path::new(&data_dir);
    std::fs::create_dir_all(data_path)
        .map_err(|error| format!("create data directory {}: {error}", data_path.display()))?;
    transaction::validate_data_directory(data_path)?;
    let mut process_lock = acquire_process_lock(data_path)?;
    install_shutdown_handlers()?;
    crate::config_sources::initialize_files(data_path)?;
    let update_pending = match transaction::startup_gate(data_path)? {
        transaction::StartupGate::Continue { update_pending } => update_pending,
        transaction::StartupGate::RolledBack { executable } => {
            transaction::reexec_after_rollback(&executable)?;
            return Ok(());
        }
    };
    let mut service = ActiveDohService::load(data_path)?;
    let config = service.config().clone();
    if !config.initialized {
        let status_handler = service.status_handler();
        let status_token = write_status_token(data_path)?;
        if !config.http_listen.ip().is_loopback() {
            return Err("setup-mode HTTP listener must bind to a loopback address".into());
        }
        let http = TcpListener::bind(config.http_listen).map_err(|error| {
            format!(
                "bind setup-mode health/status HTTP {}: {error}",
                config.http_listen
            )
        })?;
        process_lock.publish_pid()?;
        let stop = Arc::new(AtomicBool::new(false));
        crate::logging::emit(
            "INFO",
            format_args!(
                "SETUP_REQUIRED initialized=false DNS listeners inactive HTTP={} pid={}",
                config.http_listen,
                std::process::id()
            ),
        );
        let http_stop = Arc::clone(&stop);
        let http_data_dir = data_path.to_path_buf();
        let http_thread = thread::spawn(move || {
            serve_http(
                http,
                status_token,
                http_data_dir,
                status_handler,
                Arc::clone(&http_stop),
            )
        });
        if update_pending {
            transaction::verify_main_readiness(config.http_listen)?;
            transaction::verify_satellite_readiness(data_path)?;
            transaction::commit_after_ready(data_path)?;
        }
        while !SHUTDOWN_REQUESTED.load(Ordering::Acquire) && !http_thread.is_finished() {
            thread::sleep(std::time::Duration::from_millis(50));
        }
        stop.store(true, Ordering::Release);
        let http_result = http_thread
            .join()
            .map_err(|_| "setup-mode health HTTP listener panicked".to_string())?;
        http_result.map_err(|error| format!("setup-mode health HTTP listener: {error}"))?;
        crate::logging::emit("INFO", format_args!("STOP setup_mode clean=true"));
        return Ok(());
    }
    let dns_udp_addr = config
        .dns_listen_udp
        .ok_or("initialized plugin has no DNS/UDP listener address")?;
    let dns_tcp_addr = config
        .dns_listen_tcp
        .ok_or("initialized plugin has no DNS/TCP listener address")?;
    let src_manager = service.smart_hosts_runtime();
    crate::smart_hosts_builder::ensure_seed_src(
        data_path,
        &config.smart_hosts_source_mode,
        &src_manager,
    )?;
    crate::logging::emit(
        "INFO",
        format_args!(
            "START id={} version={} arch={} data={}",
            std::env::var("LUCX_PLUGIN_ID").unwrap_or_else(|_| "doh-health-monitor".into()),
            std::env::var("LUCX_PLUGIN_VERSION")
                .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into()),
            std::env::consts::ARCH,
            data_dir
        ),
    );
    crate::logging::emit(
        "INFO",
        format_args!(
            "CONFIG loaded upstreams={} groups={} dns_udp={} dns_tcp={} http={} smart_hosts={} gemini_api={}",
            config.upstreams.len(),
            config.groups.len(),
            dns_udp_addr,
            dns_tcp_addr,
            config.http_listen,
            config.smart_hosts_enabled,
            config.gemini_api.enabled
        ),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let handler = service.peer_dns_handler(Arc::clone(&stop));
    let counters = Arc::new(DnsServerCounters::default());
    service.attach_dns_counters(Arc::clone(&counters));
    let status_handler = service.status_handler();
    let status_token = write_status_token(std::path::Path::new(&data_dir))?;

    let udp = UdpSocket::bind(dns_udp_addr)
        .map_err(|error| format!("bind DNS/UDP {dns_udp_addr}: {error}"))?;
    let tcp = TcpListener::bind(dns_tcp_addr)
        .map_err(|error| format!("bind DNS/TCP {dns_tcp_addr}: {error}"))?;
    if !config.http_listen.ip().is_loopback() {
        return Err("status and Web UI HTTP listener must bind to a loopback address".into());
    }
    let http = TcpListener::bind(config.http_listen)
        .map_err(|error| format!("bind status/Web UI HTTP {}: {error}", config.http_listen))?;
    // Publish PID only after all required listeners are bound, matching Go.
    process_lock.publish_pid()?;
    // The Web UI is served only by the separate temporary `web` process.
    // The daemon listener exposes /healthz and bearer-protected /status only.

    if std::env::var_os("LUCX_PLUGIN_SOCKET").is_none() {
        crate::logging::emit("WARN", format_args!("EVENT_SOCKET not configured"));
    }
    // The HTTP health endpoint is started first. During an update, DNS and
    // background workers remain gated until the new package and satellites
    // have passed readiness and the transaction is durably committed.
    let http_stop = Arc::clone(&stop);
    let http_data_dir = data_path.to_path_buf();
    let http_thread = thread::spawn(move || {
        let result = serve_http(
            http,
            status_token,
            http_data_dir,
            status_handler,
            Arc::clone(&http_stop),
        );
        http_stop.store(true, Ordering::Release);
        result
    });

    if update_pending {
        transaction::verify_main_readiness(config.http_listen)?;
        transaction::verify_satellite_readiness(data_path)?;
        transaction::commit_after_ready(data_path)?;
    }

    let event_thread = std::env::var_os("LUCX_PLUGIN_SOCKET")
        .map(|raw_path| {
            let event_stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("lucx-event-socket".into())
                .spawn(move || {
                    if let Err(error) =
                        lucx_events::serve(std::path::PathBuf::from(raw_path), event_stop)
                    {
                        crate::logging::emit("ERROR", format_args!("LucX event socket: {error}"));
                    }
                })
        })
        .transpose()
        .map_err(|error| format!("start LucX event listener: {error}"))?;

    let src_data_dir = data_path.to_path_buf();
    let src_shutdown = Arc::clone(&stop);
    let src_updater_thread = thread::Builder::new()
        .name("src-updater".into())
        .spawn(move || {
            crate::smart_hosts_builder::src_updater_worker(src_data_dir, src_manager, src_shutdown);
        })
        .map_err(|error| format!("start independent SRC updater: {error}"))?;

    let dns_config = DnsServerConfig::default();
    let (_wake_tx, wake_rx) = mpsc::channel();

    let udp_stop = Arc::clone(&stop);
    let udp_counters = Arc::clone(&counters);
    let udp_handler = Arc::clone(&handler);
    let udp_thread = thread::spawn(move || {
        let result = serve_udp_with_peer(
            udp,
            udp_handler,
            Arc::clone(&udp_stop),
            dns_config,
            udp_counters,
        );
        udp_stop.store(true, Ordering::Release);
        result
    });

    let tcp_stop = Arc::clone(&stop);
    let tcp_counters = Arc::clone(&counters);
    let tcp_thread = thread::spawn(move || {
        let result = serve_tcp_with_peer(
            tcp,
            handler,
            Arc::clone(&tcp_stop),
            dns_config,
            tcp_counters,
        );
        tcp_stop.store(true, Ordering::Release);
        result
    });

    let service_shutdown = Arc::clone(&stop);
    let service_thread = run_after_ready(
        || {
            crate::logging::emit(
                "INFO",
                format_args!(
                    "READY DNS={}/{} HTTP={} pid={}",
                    dns_udp_addr,
                    dns_tcp_addr,
                    config.http_listen,
                    std::process::id()
                ),
            );
        },
        || thread::spawn(move || service.run(wake_rx, service_shutdown)),
    );
    // Wait for an explicit termination signal or a listener/scheduler failure.
    while !SHUTDOWN_REQUESTED.load(Ordering::Acquire)
        && !udp_thread.is_finished()
        && !tcp_thread.is_finished()
        && !http_thread.is_finished()
        && !service_thread.is_finished()
        && !src_updater_thread.is_finished()
        && event_thread
            .as_ref()
            .is_none_or(|handle| !handle.is_finished())
    {
        thread::sleep(std::time::Duration::from_millis(50));
    }
    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        crate::logging::emit("INFO", format_args!("STOP signal received"));
    } else {
        crate::logging::emit(
            "ERROR",
            format_args!(
                "STOP requested because a worker exited: udp={} tcp={} http={} scheduler={} src_updater={} event_socket={}",
                udp_thread.is_finished(),
                tcp_thread.is_finished(),
                http_thread.is_finished(),
                service_thread.is_finished(),
                src_updater_thread.is_finished(),
                event_thread
                    .as_ref()
                    .is_some_and(|handle| handle.is_finished())
            ),
        );
    }
    // Stop the DNS/HTTP loops and disconnect the recurring scheduler together.
    stop.store(true, Ordering::Release);
    drop(_wake_tx);
    let udp_result = udp_thread
        .join()
        .map_err(|_| "DNS/UDP listener panicked".to_string())?;
    let tcp_result = tcp_thread
        .join()
        .map_err(|_| "DNS/TCP listener panicked".to_string())?;
    let http_result = http_thread
        .join()
        .map_err(|_| "status HTTP listener panicked".to_string())?;
    service_thread
        .join()
        .map_err(|_| "ActiveDoH scheduler panicked".to_string())?;
    src_updater_thread
        .join()
        .map_err(|_| "independent SRC updater panicked".to_string())?;
    if let Some(handle) = event_thread {
        handle
            .join()
            .map_err(|_| "LucX event listener panicked".to_string())?;
    }

    udp_result.map_err(|error| format!("DNS/UDP listener: {error}"))?;
    tcp_result.map_err(|error| format!("DNS/TCP listener: {error}"))?;
    http_result.map_err(|error| format!("status HTTP listener: {error}"))?;
    crate::logging::emit("INFO", format_args!("STOP clean=true"));
    Ok(())
}

#[cfg(test)]
mod process_lifecycle_tests {
    use super::*;

    fn temporary_directory() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};

        static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        for _ in 0..128 {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rust-daemon-lock-{}-{nonce}-{sequence}",
                std::process::id(),
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create isolated daemon lock test directory: {error}"),
            }
        }
        panic!("could not allocate a unique daemon lock test directory")
    }

    #[test]
    fn feature_status_json_exposes_config_and_independent_runtime_health() {
        let mut config = config::Config::default_config();
        config.initialized = true;
        config.dns_listen_udp = Some("127.0.0.1:5533".parse().unwrap());
        config.dns_listen_tcp = Some("127.0.0.1:5533".parse().unwrap());
        config.smart_hosts_enabled = true;
        let runtime = serde_json::json!({
            "smartdns": {"active": true, "endpoint_health": "degraded"},
            "src_updater": {"state": "healthy", "source_count": 8, "source_errors": 0},
            "smartdns_prewarmer": {"state": "partial"},
            "quad_doh": {"available": true, "hostname": "dns.quad9.net"}
        });
        let status = feature_status_json(&config, Some(&runtime));
        assert_eq!(status["ok"], true);
        assert_eq!(status["initialized"], true);
        assert_eq!(status["smart_hosts_enabled"], true);
        assert_eq!(status["dns_subsystem"], "active");
        assert_eq!(status["runtime_status_available"], true);
        assert_eq!(status["smartdns_endpoint_health"], "degraded");
        assert_eq!(status["smartdns_active"], true);
        assert_eq!(status["src_updater_state"], "healthy");
        assert_eq!(status["src_source_count"], 8);
        assert_eq!(status["src_source_errors"], 0);
        assert_eq!(status["smartdns_prewarmer_state"], "partial");
        assert_eq!(status["quad_doh_available"], true);
        assert_eq!(status["quad_doh_hostname"], "dns.quad9.net");

        let unavailable = feature_status_json(&config, None);
        assert_eq!(unavailable["runtime_status_available"], false);
        assert!(unavailable["smartdns_endpoint_health"].is_null());
        assert!(unavailable["src_source_count"].is_null());
        assert!(unavailable["src_source_errors"].is_null());
        assert!(unavailable["quad_doh_available"].is_null());
    }

    #[test]
    fn ready_is_emitted_before_scheduler_worker_is_started() {
        let events = std::sync::Mutex::new(Vec::new());
        run_after_ready(
            || events.lock().unwrap().push("READY"),
            || events.lock().unwrap().push("SCHEDULER_STARTED"),
        );

        assert_eq!(*events.lock().unwrap(), ["READY", "SCHEDULER_STARTED"]);
    }

    #[test]
    fn process_lock_uses_go_compatible_paths_and_pid_lifecycle() {
        let directory = temporary_directory();
        let mut first = acquire_process_lock(&directory).unwrap();
        let lock_path = directory.join("doh-health-monitor.lock");
        let pid_path = directory.join("doh-health-monitor.pid");
        assert!(acquire_process_lock(&directory).is_err());
        assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), "");
        assert_eq!(
            std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        first.publish_pid().unwrap();
        assert_eq!(
            crate::config_sources::read_regular_text(&pid_path, 64).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert_eq!(
            std::fs::metadata(&pid_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(first);
        assert!(!pid_path.exists());
        let second = acquire_process_lock(&directory).unwrap();
        drop(second);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn shutdown_signal_handler_only_sets_the_shared_atomic_flag() {
        SHUTDOWN_REQUESTED.store(false, Ordering::Release);
        shutdown_signal_handler(libc::SIGTERM);
        assert!(SHUTDOWN_REQUESTED.load(Ordering::Acquire));
        SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    }
}
