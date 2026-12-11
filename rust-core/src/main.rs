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

fn acquire_process_lock(data_dir: &std::path::Path) -> Result<File, String> {
    let path = data_dir.join("daemon.lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(&path)
        .map_err(|error| format!("open daemon lock {}: {error}", path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("secure daemon lock {}: {error}", path.display()))?;
    // SAFETY: file is a live descriptor and LOCK_EX | LOCK_NB are valid flock flags.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Err(
                "another doh-health-monitor daemon already holds the data-directory lock".into(),
            );
        }
        return Err(format!("lock daemon data directory: {error}"));
    }
    file.set_len(0)
        .map_err(|error| format!("truncate daemon lock: {error}"))?;
    writeln!(file, "{}", std::process::id())
        .map_err(|error| format!("write daemon lock PID: {error}"))?;
    file.sync_data()
        .map_err(|error| format!("sync daemon lock: {error}"))?;
    Ok(file)
}

#[allow(dead_code)]
mod active_doh_candidates;
#[allow(dead_code)]
mod active_doh_cycle;
#[allow(dead_code)]
mod active_doh_probe;
#[allow(dead_code)]
mod active_doh_probe_runner;
#[allow(dead_code)]
mod active_doh_runtime;
#[allow(dead_code)]
mod active_doh_selector;
#[allow(dead_code)]
mod active_doh_service;
#[allow(dead_code)]
mod bootstrap_resolver;
#[allow(dead_code)]
mod config;
#[allow(dead_code)]
mod config_sources;
#[allow(dead_code)] // The module is wired into the runtime in a later migration slice.
mod dns_cache;
#[allow(dead_code)]
mod dns_cache_store;
#[allow(dead_code)]
mod dns_diagnostic;
#[allow(dead_code)]
mod dns_server;
#[allow(dead_code)]
mod doh_client;
mod gemini;
mod http_server;
#[allow(dead_code)]
mod local_hosts;
mod lucx_events;
#[allow(dead_code)]
mod smart_hosts;
#[allow(dead_code)]
mod smart_hosts_builder;

// Keep the existing UI inside the eventual single executable. These constants
// intentionally compile the current, unchanged UI into this binary already.
#[allow(dead_code)]
const WEB_UI_INDEX: &str = include_str!("../../webui/index.html");
#[allow(dead_code)]
const WEB_UI_APP: &str = include_str!("../../webui/app.js");

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => {
            println!("doh-health-monitor {}", env!("CARGO_PKG_VERSION"));
        }
        Some("--run") | None => {
            if let Err(error) = run_daemon() {
                eprintln!("runtime error: {error}");
                std::process::exit(1);
            }
        }
        Some("web") => {
            if let Err(error) = run_web_ui() {
                eprintln!("Web UI error: {error}");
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
        Some("check") => {
            let rest = args.collect::<Vec<_>>();
            if let Err(error) = run_check(&rest) {
                eprintln!("check: {error}");
                std::process::exit(1);
            }
        }
        Some("healthcheck") => {
            if let Err(error) = run_check(&[]) {
                eprintln!("healthcheck: {error}");
                std::process::exit(1);
            }
        }
        Some("--help") | Some("-h") => {
            println!(
                "DoH Health Monitor {}\n\nUsage:\n  doh-health-monitor              Start the DNS/ActiveDoH daemon\n  doh-health-monitor --run        Start the DNS/ActiveDoH daemon\n  doh-health-monitor web          Start a temporary Web UI process\n  doh-health-monitor check --plugin-service NAME\n  doh-health-monitor features status|smart-hosts|smartdns\n  doh-health-monitor healthcheck\n  doh-health-monitor --version    Print version\n  doh-health-monitor --self-check Verify embedded Web UI assets",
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
            eprintln!("unknown argument: {other}; supported: --version, --self-check, --run");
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

fn run_features(args: &[String]) -> Result<(), String> {
    let data_dir = plugin_data_dir()?;
    match args {
        [command] if command == "status" => {
            let service = active_doh_service::ActiveDohService::load(&data_dir)?;
            let status = service.status_handler();
            println!("{}", status());
            Ok(())
        }
        [feature, action] if matches!(feature.as_str(), "smart-hosts" | "smartdns")
            && matches!(action.as_str(), "enable" | "disable") => {
            let mut config = load_runtime_config(&data_dir)?;
            let enabled = action == "enable";
            match feature.as_str() {
                "smart-hosts" => config.smart_hosts_enabled = enabled,
                "smartdns" => config.smartdns_enabled = enabled,
                _ => unreachable!(),
            }
            let validated = config::Config::from_json(&config.to_json_pretty())?;
            config_sources::atomic_replace_regular_file(
                &data_dir.join("config.json"),
                validated.to_json_pretty().as_bytes(),
            )?;
            println!("{feature} {}", if enabled { "enabled" } else { "disabled" });
            Ok(())
        }
        _ => Err("usage: features status | features smart-hosts enable|disable | features smartdns enable|disable".into()),
    }
}

fn run_check(args: &[String]) -> Result<(), String> {
    let mut plugin_service = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--plugin-service" if index + 1 < args.len() && plugin_service.is_none() => {
                plugin_service = Some(args[index + 1].clone());
                index += 2;
            }
            other => return Err(format!("unsupported or incomplete argument {other:?}")),
        }
    }
    if let Some(service) = plugin_service {
        let status = std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", service.as_str()])
            .status()
            .map_err(|error| format!("run systemctl for {service}: {error}"))?;
        if !status.success() {
            return Err(format!("systemd service {service} is not active"));
        }
    }

    let data_dir = plugin_data_dir()?;
    let config = load_runtime_config(&data_dir)?;
    let mut stream = std::net::TcpStream::connect_timeout(
        &config.http_listen,
        std::time::Duration::from_secs(2),
    )
    .map_err(|error| {
        format!(
            "connect to HTTP health listener {}: {error}",
            config.http_listen
        )
    })?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|error| format!("set health read timeout: {error}"))?;
    stream
        .write_all(
            format!(
                "GET /healthz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                config.http_listen,
            )
            .as_bytes(),
        )
        .map_err(|error| format!("send HTTP health request: {error}"))?;
    // TCP is a byte stream: a single read may return only "HTTP/1.1 " even
    // when the peer is about to send the status code. Read through the complete
    // header terminator with a strict bound before interpreting the status line.
    const MAX_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;
    let mut response = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("read HTTP health response: {error}"))?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > MAX_HEALTH_RESPONSE_BYTES {
            return Err("HTTP health response headers exceed 16 KiB".into());
        }
        if response.windows(4).any(|window| window == b"\\r\\n\\r\\n") {
            break;
        }
    }
    let first_line = String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    if first_line.starts_with("HTTP/1.1 200 ") || first_line.starts_with("HTTP/1.0 200 ") {
        println!(
            "OK: DoH Health Monitor HTTP listener {} is healthy",
            config.http_listen
        );
        Ok(())
    } else {
        Err(format!(
            "HTTP health listener returned an unexpected response: {}",
            first_line
        ))
    }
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
    use crate::http_server::{create_webui_bootstrap_token, serve as serve_http};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    let data_dir = std::env::var("LUCX_PLUGIN_DATA")
        .map_err(|_| "LUCX_PLUGIN_DATA is required".to_string())?;
    let data_path = std::path::Path::new(&data_dir);
    let config = load_runtime_config(data_path)?;
    let status_address = config.http_listen;

    let token_path = data_path.join("status-api.token");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let token_file = options
        .open(&token_path)
        .map_err(|error| format!("open status API token {}: {error}", token_path.display()))?;
    let mut status_token = String::new();
    token_file
        .take(4096)
        .read_to_string(&mut status_token)
        .map_err(|error| format!("read status API token: {error}"))?;
    let status_token = status_token.trim().to_owned();
    if status_token.len() != 64 || !status_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("status API token file is invalid".into());
    }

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
    let _stdin_thread = thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut discarded = Vec::new();
        let _ = input.read_to_end(&mut discarded);
        stop_on_eof.store(true, Ordering::Release);
    });
    serve_http(
        listener,
        status_token,
        bootstrap_token,
        data_path.to_path_buf(),
        status_handler,
        stop,
    )
    .map_err(|error| format!("serve temporary Web UI: {error}"))
}

fn run_daemon() -> Result<(), String> {
    use crate::active_doh_service::ActiveDohService;
    use crate::dns_server::{
        DnsServerConfig, DnsServerCounters, serve_tcp_with_peer, serve_udp_with_peer,
    };
    use crate::http_server::{
        create_webui_bootstrap_token, serve as serve_http, write_status_token,
    };
    use std::net::{TcpListener, UdpSocket};
    use std::sync::{Arc, mpsc};
    use std::thread;

    let data_dir = std::env::var("LUCX_PLUGIN_DATA")
        .map_err(|_| "LUCX_PLUGIN_DATA is required".to_string())?;
    let data_path = std::path::Path::new(&data_dir);
    std::fs::create_dir_all(data_path)
        .map_err(|error| format!("create data directory {}: {error}", data_path.display()))?;
    let _process_lock = acquire_process_lock(data_path)?;
    install_shutdown_handlers()?;
    let service = ActiveDohService::load(data_path)?;
    let config = service.config().clone();
    let handler = service.peer_dns_handler();
    let status_handler = service.status_handler();
    let status_token = write_status_token(std::path::Path::new(&data_dir))?;

    let udp = UdpSocket::bind(config.dns_listen_udp)
        .map_err(|error| format!("bind DNS/UDP {}: {error}", config.dns_listen_udp))?;
    let tcp = TcpListener::bind(config.dns_listen_tcp)
        .map_err(|error| format!("bind DNS/TCP {}: {error}", config.dns_listen_tcp))?;
    if !config.http_listen.ip().is_loopback() {
        return Err("status and Web UI HTTP listener must bind to a loopback address".into());
    }
    let http = TcpListener::bind(config.http_listen)
        .map_err(|error| format!("bind status/Web UI HTTP {}: {error}", config.http_listen))?;
    // Keep the daemon's embedded UI endpoint unguessable and never log its token.
    let webui_bootstrap_token = create_webui_bootstrap_token()?;
    // The Web UI is a separate, temporary `web` process. The daemon keeps
    // only its loopback health/status listener and never logs an admin token.

    let stop = Arc::new(AtomicBool::new(false));
    let event_thread = std::env::var_os("LUCX_PLUGIN_SOCKET")
        .map(|raw_path| {
            let event_stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("lucx-event-socket".into())
                .spawn(move || {
                    if let Err(error) =
                        lucx_events::serve(std::path::PathBuf::from(raw_path), event_stop)
                    {
                        eprintln!("[ERROR] LucX event socket: {error}");
                    }
                })
        })
        .transpose()
        .map_err(|error| format!("start LucX event listener: {error}"))?;
    let counters = Arc::new(DnsServerCounters::default());
    let dns_config = DnsServerConfig::default();
    let (_wake_tx, wake_rx) = mpsc::channel();

    let service_thread = thread::spawn(move || service.run(wake_rx));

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

    let http_stop = Arc::clone(&stop);
    let http_data_dir = data_path.to_path_buf();
    let http_thread = thread::spawn(move || {
        let result = serve_http(
            http,
            status_token,
            webui_bootstrap_token,
            http_data_dir,
            status_handler,
            Arc::clone(&http_stop),
        );
        http_stop.store(true, Ordering::Release);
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

    // Wait for an explicit termination signal or a listener/scheduler failure.
    while !SHUTDOWN_REQUESTED.load(Ordering::Acquire)
        && !udp_thread.is_finished()
        && !tcp_thread.is_finished()
        && !http_thread.is_finished()
        && !service_thread.is_finished()
        && event_thread
            .as_ref()
            .is_none_or(|handle| !handle.is_finished())
    {
        thread::sleep(std::time::Duration::from_millis(50));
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
    if let Some(handle) = event_thread {
        handle
            .join()
            .map_err(|_| "LucX event listener panicked".to_string())?;
    }

    udp_result.map_err(|error| format!("DNS/UDP listener: {error}"))?;
    tcp_result.map_err(|error| format!("DNS/TCP listener: {error}"))?;
    http_result.map_err(|error| format!("status HTTP listener: {error}"))?;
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
    fn process_lock_is_exclusive_and_released_when_file_closes() {
        let directory = temporary_directory();
        let first = acquire_process_lock(&directory).unwrap();
        assert!(acquire_process_lock(&directory).is_err());
        assert_eq!(
            std::fs::read_to_string(directory.join("daemon.lock")).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert_eq!(
            std::fs::metadata(directory.join("daemon.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(first);
        let mut second = None;
        for _ in 0..50 {
            match acquire_process_lock(&directory) {
                Ok(file) => {
                    second = Some(file);
                    break;
                }
                Err(error) if error.contains("already holds the data-directory lock") => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(error) => panic!("reacquire released daemon lock: {error}"),
            }
        }
        drop(second.expect("daemon lock must be released when the file descriptor closes"));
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
