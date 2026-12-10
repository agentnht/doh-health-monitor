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
        Some("--self-check") => {
            println!(
                "rust-core={} ui=index.html:{}B,app.js:{}B",
                env!("CARGO_PKG_VERSION"),
                WEB_UI_INDEX.len(),
                WEB_UI_APP.len()
            );
        }
        Some(other) => {
            eprintln!("unknown argument: {other}");
            std::process::exit(2);
        }
        None => {
            eprintln!(
                "Rust core migration is experimental; the Go runtime remains production. Use --self-check to verify the embedded UI."
            );
            std::process::exit(2);
        }
    }
}
