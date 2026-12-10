#![forbid(unsafe_code)]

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
mod active_doh_service;
#[allow(dead_code)]
mod active_doh_selector;
#[allow(dead_code)]
mod bootstrap_resolver;
#[allow(dead_code)] // The module is wired into the runtime in a later migration slice.
mod dns_cache;
#[allow(dead_code)]
mod dns_cache_store;
#[allow(dead_code)]
mod local_hosts;
mod http_server;
#[allow(dead_code)]
mod dns_server;
#[allow(dead_code)]
mod doh_client;
#[allow(dead_code)]
mod config_sources;
#[allow(dead_code)]
mod config;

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
        Some("--run") => {
            if let Err(error) = run_daemon() {
                eprintln!("runtime error: {error}");
                std::process::exit(1);
            }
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
        None => {
            eprintln!(
                "Rust core migration is experimental; the Go runtime remains production. Use --self-check to verify the embedded UI or --run to start the Rust DNS/ActiveDoH runtime."
            );
            std::process::exit(2);
        }
    }
}


fn run_daemon() -> Result<(), String> {
    use crate::active_doh_service::ActiveDohService;
    use crate::dns_server::{serve_tcp, serve_udp, DnsServerConfig, DnsServerCounters};
    use crate::http_server::{serve as serve_http, write_status_token};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;

    let data_dir = std::env::var("LUCX_PLUGIN_DATA")
        .map_err(|_| "LUCX_PLUGIN_DATA is required".to_string())?;
    let service = ActiveDohService::load(std::path::Path::new(&data_dir))?;
    let config = service.config().clone();
    let handler = service.dns_handler();
    let status_handler = service.status_handler();
    let status_token = write_status_token(std::path::Path::new(&data_dir))?;

    let udp = UdpSocket::bind(config.dns_listen_udp)
        .map_err(|error| format!("bind DNS/UDP {}: {error}", config.dns_listen_udp))?;
    let tcp = TcpListener::bind(config.dns_listen_tcp)
        .map_err(|error| format!("bind DNS/TCP {}: {error}", config.dns_listen_tcp))?;
    let http = TcpListener::bind(config.http_listen)
        .map_err(|error| format!("bind status HTTP {}: {error}", config.http_listen))?;

    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(DnsServerCounters::default());
    let dns_config = DnsServerConfig::default();
    let (_wake_tx, wake_rx) = mpsc::channel();

    let service_thread = thread::spawn(move || service.run(wake_rx));

    let udp_stop = Arc::clone(&stop);
    let udp_counters = Arc::clone(&counters);
    let udp_handler = Arc::clone(&handler);
    let udp_thread = thread::spawn(move || {
        let result = serve_udp(udp, udp_handler, Arc::clone(&udp_stop), dns_config, udp_counters);
        udp_stop.store(true, Ordering::Release);
        result
    });

    let http_stop = Arc::clone(&stop);
    let http_thread = thread::spawn(move || {
        let result = serve_http(http, status_token, status_handler, Arc::clone(&http_stop));
        http_stop.store(true, Ordering::Release);
        result
    });

    let tcp_stop = Arc::clone(&stop);
    let tcp_counters = Arc::clone(&counters);
    let tcp_thread = thread::spawn(move || {
        let result = serve_tcp(tcp, handler, Arc::clone(&tcp_stop), dns_config, tcp_counters);
        tcp_stop.store(true, Ordering::Release);
        result
    });

    let udp_result = udp_thread.join().map_err(|_| "DNS/UDP listener panicked".to_string())?;
    stop.store(true, Ordering::Release);
    let tcp_result = tcp_thread.join().map_err(|_| "DNS/TCP listener panicked".to_string())?;
    let http_result = http_thread.join().map_err(|_| "status HTTP listener panicked".to_string())?;
    drop(_wake_tx);
    service_thread.join().map_err(|_| "ActiveDoH scheduler panicked".to_string())?;

    udp_result.map_err(|error| format!("DNS/UDP listener: {error}"))?;
    tcp_result.map_err(|error| format!("DNS/TCP listener: {error}"))?;
    http_result.map_err(|error| format!("status HTTP listener: {error}"))?;
    Ok(())
}
