//! Read-only CLI preflight matching the Go Plugin Manager check contract.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_SERVICE: &str = "lucx-plugin-doh-health-monitor";
const DEFAULT_STATUS_URL: &str = "http://127.0.0.1:18765/healthz";
const DEFAULT_PLUGIN_PORT: u16 = 0;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEALTH_BODY_BYTES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckOptions {
    timeout: Duration,
    service: String,
    status_url: String,
    plugin_port: u16,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            service: DEFAULT_SERVICE.to_string(),
            status_url: DEFAULT_STATUS_URL.to_string(),
            plugin_port: DEFAULT_PLUGIN_PORT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HealthEndpoint {
    address: SocketAddr,
    host_header: String,
}

#[derive(Clone, Debug)]
struct ToolPaths {
    systemctl: PathBuf,
    ss: PathBuf,
}

/// Run check with the same defaults and options as Go's Plugin Manager CLI.
pub fn run(args: &[String]) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("Run check as root on the LucX-UI VPS".into());
    }
    let mut options = parse_check_args(args)?;
    match configured_plugin_port()? {
        None => {
            println!(
                "INFO: plugin is not initialized; runtime service/listener checks are skipped"
            );
            return Ok(());
        }
        Some(port) => {
            if !args.iter().any(|arg| {
                arg == "--plugin-port" || arg.starts_with("--plugin-port=") || arg == "-plugin-port"
            }) {
                options.plugin_port = port;
            }
        }
    }

    let tools = ToolPaths {
        systemctl: find_executable("systemctl", &["/usr/bin/systemctl", "/bin/systemctl"])?,
        ss: find_executable(
            "ss",
            &["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"],
        )?,
    };
    run_preflight(&options, &tools)
}

fn configured_plugin_port() -> Result<Option<u16>, String> {
    let Some(data_dir) = std::env::var_os("LUCX_PLUGIN_DATA") else {
        return Ok(None);
    };
    let path = PathBuf::from(data_dir).join("config.json");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("read plugin config {}: {error}", path.display())),
    };
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| format!("parse plugin config {}: {error}", path.display()))?;
    match value
        .get("initialized")
        .and_then(serde_json::Value::as_bool)
    {
        Some(false) => {
            if value
                .get("dns_listen_udp")
                .is_some_and(|field| !field.is_null())
                || value
                    .get("dns_listen_tcp")
                    .is_some_and(|field| !field.is_null())
            {
                return Err("legacy DNS listener config is unsupported; reinstall or reset to the current DHM initialization schema".into());
            }
            return Ok(None);
        }
        Some(true) => {}
        None => {
            return Err(
                "config.json does not declare initialized; the legacy configuration schema is unsupported".into(),
            );
        }
    }
    let parse_port = |field: &str| -> Result<u16, String> {
        let address = value
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("initialized plugin config is missing {field}"))?;
        let socket: SocketAddr = address
            .parse()
            .map_err(|_| format!("invalid {field} socket address"))?;
        if !socket.ip().is_loopback() || socket.port() == 0 {
            return Err(format!("{field} must use loopback and port 1..65535"));
        }
        Ok(socket.port())
    };
    let udp = parse_port("dns_listen_udp")?;
    let tcp = parse_port("dns_listen_tcp")?;
    if udp != tcp {
        return Err("DNS UDP and TCP listeners must use the same port".into());
    }
    Ok(Some(udp))
}

fn parse_check_args(args: &[String]) -> Result<CheckOptions, String> {
    let mut options = CheckOptions::default();
    let mut index = 0;
    while index < args.len() {
        let raw = args[index].as_str();
        let (flag, inline_value) = raw
            .split_once('=')
            .map_or((raw, None), |(flag, value)| (flag, Some(value)));

        let flag = flag
            .strip_prefix("--")
            .or_else(|| flag.strip_prefix('-'))
            .unwrap_or(flag);
        if flag.is_empty() {
            return Err("Invalid check flag".into());
        }

        let value = if let Some(value) = inline_value {
            value.to_string()
        } else {
            index += 1;
            args.get(index)
                .cloned()
                .ok_or_else(|| format!("Missing value for --{flag}"))?
        };

        match flag {
            "timeout" => {
                options.timeout = parse_go_duration(&value)?;
                if options.timeout.is_zero() {
                    return Err("--timeout must be greater than zero".into());
                }
            }
            "plugin-service" => {
                if !valid_service_name(&value) {
                    return Err("Invalid DoH Health Monitor systemd service name".into());
                }
                options.service = value;
            }
            "plugin-status-url" => {
                parse_health_endpoint(&value)?;
                options.status_url = value;
            }
            "plugin-port" => {
                let port = value
                    .parse::<u16>()
                    .map_err(|_| "--plugin-port must be between 1 and 65535".to_string())?;
                if port == 0 {
                    return Err("--plugin-port must be between 1 and 65535".into());
                }
                options.plugin_port = port;
            }
            _ => return Err(format!("Unsupported check option --{flag}")),
        }
        index += 1;
    }

    parse_health_endpoint(&options.status_url)?;
    Ok(options)
}

fn valid_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'@' | b'-'))
}

fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    if raw == "0" {
        return Ok(Duration::ZERO);
    }
    if raw.is_empty() || raw.starts_with('-') || raw.starts_with('+') {
        return Err("invalid --timeout duration".into());
    }

    let mut offset = 0usize;
    let mut total_nanos = 0.0f64;
    let mut components = 0usize;
    while offset < raw.len() {
        let remaining = &raw[offset..];
        let number_len = remaining
            .bytes()
            .take_while(|byte| byte.is_ascii_digit() || *byte == b'.')
            .count();
        if number_len == 0 {
            return Err("invalid --timeout duration".into());
        }
        let number = remaining[..number_len]
            .parse::<f64>()
            .map_err(|_| "invalid --timeout duration".to_string())?;
        if !number.is_finite() || number < 0.0 {
            return Err("invalid --timeout duration".into());
        }
        let unit_text = &remaining[number_len..];
        let (unit_len, unit_nanos) = if unit_text.starts_with("ns") {
            (2, 1.0)
        } else if unit_text.starts_with("us") {
            (2, 1_000.0)
        } else if unit_text.starts_with("µs") || unit_text.starts_with("μs") {
            (unit_text.chars().next().unwrap().len_utf8() + 1, 1_000.0)
        } else if unit_text.starts_with("ms") {
            (2, 1_000_000.0)
        } else if unit_text.starts_with('s') {
            (1, 1_000_000_000.0)
        } else if unit_text.starts_with('m') {
            (1, 60_000_000_000.0)
        } else if unit_text.starts_with('h') {
            (1, 3_600_000_000_000.0)
        } else {
            return Err("invalid --timeout duration".into());
        };
        total_nanos += number * unit_nanos;
        if !total_nanos.is_finite() || total_nanos > u64::MAX as f64 {
            return Err("--timeout duration is too large".into());
        }
        offset += number_len + unit_len;
        components += 1;
    }
    if components == 0 {
        return Err("invalid --timeout duration".into());
    }
    Ok(Duration::from_nanos(total_nanos.round() as u64))
}

fn parse_health_endpoint(raw: &str) -> Result<HealthEndpoint, String> {
    let remainder = raw
        .strip_prefix("http://")
        .ok_or_else(|| "DoH Health Monitor health URL must use localhost/loopback".to_string())?;
    let (authority, path) = remainder
        .split_once('/')
        .ok_or_else(|| "DoH Health Monitor health URL path must be /healthz".to_string())?;
    if path != "healthz"
        || authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || authority.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("DoH Health Monitor health URL must use localhost/loopback".into());
    }

    let (host, port) = parse_authority(authority)?;
    let ip = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse::<IpAddr>()
            .map_err(|_| "DoH Health Monitor health URL must use localhost/loopback".to_string())?
    };
    if !ip.is_loopback() {
        return Err("DoH Health Monitor health URL must use localhost/loopback".into());
    }

    Ok(HealthEndpoint {
        address: SocketAddr::new(ip, port),
        host_header: authority.to_string(),
    })
}

fn parse_authority(authority: &str) -> Result<(String, u16), String> {
    if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "invalid loopback health URL authority".to_string())?;
        let host = &authority[1..end];
        let suffix = &authority[end + 1..];
        let port = if suffix.is_empty() {
            80
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| "invalid loopback health URL port".to_string())?
                .parse::<u16>()
                .map_err(|_| "invalid loopback health URL port".to_string())?
        };
        if port == 0 {
            return Err("invalid loopback health URL port".into());
        }
        return Ok((host.to_string(), port));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((host, raw_port)) if !host.contains(':') => {
            let port = raw_port
                .parse::<u16>()
                .map_err(|_| "invalid loopback health URL port".to_string())?;
            (host, port)
        }
        Some(_) => return Err("IPv6 health URL addresses must be bracketed".into()),
        None => (authority, 80),
    };
    if host.is_empty() || port == 0 {
        return Err("invalid loopback health URL authority".into());
    }
    Ok((host.to_string(), port))
}

fn find_executable(name: &str, candidates: &[&str]) -> Result<PathBuf, String> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| {
            fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
        .ok_or_else(|| format!("Required absolute-path preflight tool {name} was not found"))
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| "Plugin Manager preflight timed out".to_string())
}

fn run_preflight(options: &CheckOptions, tools: &ToolPaths) -> Result<(), String> {
    let deadline = Instant::now()
        .checked_add(options.timeout)
        .ok_or_else(|| "Plugin Manager preflight timeout is too large".to_string())?;
    let service = options.service.as_str();
    let command_timeout = || remaining_timeout(deadline).map(|left| left.min(COMMAND_TIMEOUT));

    let load_state = run_checked(
        &tools.systemctl,
        &["show", "--property=LoadState", "--value", service],
        command_timeout()?,
    )?;
    if String::from_utf8_lossy(&load_state).trim() != "loaded" {
        return Err(format!(
            "DoH Health Monitor service {service:?} is not installed/loaded; no panel API operation was attempted"
        ));
    }
    run_checked(
        &tools.systemctl,
        &["is-active", "--quiet", service],
        command_timeout()?,
    )
    .map_err(|_| {
        format!(
            "DoH Health Monitor service {service:?} is not active; no panel API operation was attempted"
        )
    })?;

    let pid_output = run_checked(
        &tools.systemctl,
        &["show", "--property=MainPID", "--value", service],
        command_timeout()?,
    )?;
    let main_pid = String::from_utf8_lossy(&pid_output)
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or_else(|| {
            format!(
                "DoH Health Monitor service {service:?} has no valid MainPID; no panel API operation was attempted"
            )
        })?;

    for (protocol, flag) in [("TCP", "-ltnp"), ("UDP", "-lunp")] {
        let output = run_checked(
            &tools.ss,
            &["-H", flag],
            command_timeout()?,
        )
        .map_err(|_| {
            format!(
                "Could not inspect DoH Health Monitor {protocol} listener; no panel API operation was attempted"
            )
        })?;
        if !listener_owned_by_pid(
            &String::from_utf8_lossy(&output),
            options.plugin_port,
            main_pid,
        ) {
            return Err(format!(
                "DoH Health Monitor loopback {protocol} listener {} is not owned by service MainPID {main_pid}; no panel API operation was attempted",
                options.plugin_port
            ));
        }
    }

    check_health_endpoint(
        &options.status_url,
        remaining_timeout(deadline)?.min(HEALTH_TIMEOUT),
    )?;
    println!(
        "OK: DoH Health Monitor service {service} is active; TCP/UDP listener {} and /healthz are healthy",
        options.plugin_port
    );
    Ok(())
}

fn run_checked(executable: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    const MAX_TOOL_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("run {}: {error}", executable.display()))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("capture stdout from {}", executable.display()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("capture stderr from {}", executable.display()))?;

    let stdout_reader = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_TOOL_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read command stdout: {error}"))?;
        if bytes.len() > MAX_TOOL_OUTPUT_BYTES {
            return Err("command stdout exceeds 4 MiB".into());
        }
        Ok(bytes)
    });
    let stderr_reader = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        stderr
            .take((MAX_TOOL_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read command stderr: {error}"))?;
        if bytes.len() > MAX_TOOL_OUTPUT_BYTES {
            return Err("command stderr exceeds 4 MiB".into());
        }
        Ok(bytes)
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("{} timed out", executable.display()));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("wait for {}: {error}", executable.display()));
            }
        }
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| "command stdout reader panicked".to_string())??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "command stderr reader panicked".to_string())??;
    if !status.success() {
        return Err(format!(
            "{} {} failed: {}",
            executable.display(),
            args.join(" "),
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(stdout)
}

fn listener_owned_by_pid(output: &str, port: u16, pid: u32) -> bool {
    if port == 0 || pid <= 1 {
        return false;
    }
    for line in output.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 {
            continue;
        }
        let Some((host, raw_port)) = fields[3].rsplit_once(':') else {
            continue;
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let Ok(address) = host.parse::<IpAddr>() else {
            continue;
        };
        if !address.is_loopback() || raw_port.parse::<u16>().ok() != Some(port) {
            continue;
        }
        let owners = fields[5..].join(" ");
        let mut rest = owners.as_str();
        while let Some(index) = rest.find("pid=") {
            rest = &rest[index + 4..];
            let digits = rest
                .bytes()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if digits > 0 && rest[..digits].parse::<u32>().ok() == Some(pid) {
                return true;
            }
            rest = &rest[digits..];
        }
    }
    false
}

pub(crate) fn check_health_endpoint(raw_url: &str, timeout: Duration) -> Result<(), String> {
    let endpoint = parse_health_endpoint(raw_url)?;
    let mut stream = TcpStream::connect_timeout(&endpoint.address, timeout)
        .map_err(|error| format!("daemon health endpoint unavailable: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| format!("set health read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("set health write timeout: {error}"))?;

    let request = format!(
        "GET /healthz HTTP/1.1\r\nHost: {}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
        endpoint.host_header
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("send HTTP health request: {error}"))?;

    let max_read = MAX_HTTP_HEADER_BYTES + MAX_HEALTH_BODY_BYTES + 1;
    let mut response = Vec::with_capacity(512);
    stream
        .take(max_read as u64)
        .read_to_end(&mut response)
        .map_err(|error| format!("read HTTP health response: {error}"))?;
    validate_health_response(&response)
}

fn validate_health_response(response: &[u8]) -> Result<(), String> {
    if response.len() > MAX_HTTP_HEADER_BYTES + MAX_HEALTH_BODY_BYTES {
        return Err("DoH Health Monitor health response exceeds the size limit".into());
    }
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "invalid DoH Health Monitor health response".to_string())?;
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err("DoH Health Monitor health response headers exceed 16 KiB".into());
    }
    let headers = String::from_utf8_lossy(&response[..header_end]);
    let status_line = headers.lines().next().unwrap_or_default();
    if !(status_line.starts_with("HTTP/1.1 200 ") || status_line.starts_with("HTTP/1.0 200 ")) {
        return Err(format!(
            "DoH Health Monitor health endpoint returned an unexpected response: {status_line}"
        ));
    }
    let body = &response[header_end + 4..];
    if body.len() > MAX_HEALTH_BODY_BYTES || String::from_utf8_lossy(body).trim() != "ok" {
        return Err(
            "DoH Health Monitor health endpoint is unavailable; expected HTTP 200 with body ok"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_options_match_go_defaults_and_flags() {
        let defaults = parse_check_args(&[]).unwrap();
        assert_eq!(defaults.timeout, Duration::from_secs(15));
        assert_eq!(defaults.service, DEFAULT_SERVICE);
        assert_eq!(defaults.status_url, DEFAULT_STATUS_URL);
        assert_eq!(defaults.plugin_port, 0);

        let configured = parse_check_args(&[
            "--timeout=1m30s".into(),
            "--plugin-service".into(),
            "custom@service.service".into(),
            "--plugin-status-url=http://localhost:18766/healthz".into(),
            "--plugin-port".into(),
            "5356".into(),
        ])
        .unwrap();
        assert_eq!(configured.timeout, Duration::from_secs(90));
        assert_eq!(configured.service, "custom@service.service");
        assert_eq!(configured.plugin_port, 5356);
    }

    #[test]
    fn check_options_reject_unknown_invalid_and_zero_values() {
        for args in [
            vec!["--other".into(), "value".into()],
            vec!["--timeout".into(), "not-a-duration".into()],
            vec!["--timeout=0".into()],
            vec!["--plugin-service=bad/name".into()],
            vec!["--plugin-port=0".into()],
            vec!["--plugin-port=65536".into()],
            vec!["--plugin-service".into()],
        ] {
            assert!(parse_check_args(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn go_duration_parser_accepts_compound_and_fractional_values() {
        assert_eq!(parse_go_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(
            parse_go_duration("1m30.5s").unwrap(),
            Duration::from_millis(90_500)
        );
        assert_eq!(
            parse_go_duration("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_go_duration("250us").unwrap(),
            Duration::from_micros(250)
        );
        assert!(parse_go_duration("-1s").is_err());
        assert!(parse_go_duration("1x").is_err());
    }

    #[test]
    fn health_url_accepts_only_local_loopback_health_endpoint() {
        let ipv4 = parse_health_endpoint("http://127.0.0.1:18765/healthz").unwrap();
        assert_eq!(ipv4.address, "127.0.0.1:18765".parse().unwrap());
        let localhost = parse_health_endpoint("http://localhost/healthz").unwrap();
        assert_eq!(localhost.address, "127.0.0.1:80".parse().unwrap());
        let ipv6 = parse_health_endpoint("http://[::1]:18765/healthz").unwrap();
        assert_eq!(ipv6.address, "[::1]:18765".parse().unwrap());

        for invalid in [
            "https://127.0.0.1:18765/healthz",
            "http://example.com/healthz",
            "http://127.0.0.1:18765/status",
            "http://127.0.0.1:18765/healthz?debug=1",
            "http://user@127.0.0.1:18765/healthz",
            "http://0.0.0.0:18765/healthz",
        ] {
            assert!(parse_health_endpoint(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn listener_owner_requires_exact_loopback_port_and_pid() {
        let good = "LISTEN 0 4096 127.0.0.1:5355 0.0.0.0:* users:((\"doh-health-monitor\",pid=4321,fd=10))";
        assert!(listener_owned_by_pid(good, 5355, 4321));
        assert!(!listener_owned_by_pid(good, 5355, 432));
        assert!(!listener_owned_by_pid(good, 5356, 4321));
        assert!(!listener_owned_by_pid(
            "LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:* users:((\"doh\",pid=4321,fd=10))",
            5355,
            4321
        ));
        assert!(!listener_owned_by_pid(
            "LISTEN 0 4096 192.168.1.10:5355 0.0.0.0:* users:((\"doh\",pid=4321,fd=10))",
            5355,
            4321
        ));
    }

    #[test]
    fn full_preflight_checks_systemd_pid_owned_sockets_and_live_loopback_health() {
        use std::net::TcpListener;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "doh-plugin-preflight-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let create_executable = |name: &str, contents: &str| {
            let path = root.join(name);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            path
        };
        let systemctl = create_executable(
            "systemctl",
            "#!/bin/sh\ncase \"$*\" in\n  *LoadState*) printf 'loaded\\n' ;;\n  *MainPID*) printf '4242\\n' ;;\n  *) exit 0 ;;\nesac\n",
        );
        let ss = create_executable(
            "ss",
            "#!/bin/sh\nprintf '%s\\n' 'LISTEN 0 128 127.0.0.1:5355 0.0.0.0:* users:((\"doh-health-monitor\",pid=4242,fd=3))'\n",
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let health_address = listener.local_addr().unwrap();
        let health_server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0u8; 1024];
                        let _ = stream.read(&mut request).unwrap();
                        stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                            )
                            .unwrap();
                        break;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept health request: {error}"),
                }
            }
        });

        let options = CheckOptions {
            timeout: Duration::from_secs(5),
            service: "lucx-plugin-doh-health-monitor.service".into(),
            status_url: format!("http://{health_address}/healthz"),
            plugin_port: 5355,
        };
        let tools = ToolPaths { systemctl, ss };
        let result = run_preflight(&options, &tools);
        health_server.join().unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        result.unwrap();
    }

    #[test]
    fn health_response_requires_http_200_and_exact_ok_body() {
        assert!(
            validate_health_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_ok()
        );
        assert!(
            validate_health_response(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n").is_ok()
        );
        assert!(validate_health_response(b"HTTP/1.1 503 Unavailable\r\n\r\nok").is_err());
        assert!(validate_health_response(b"HTTP/1.1 200 OK\r\n\r\nno").is_err());
        assert!(validate_health_response(b"HTTP/1.1 200 OK\r\n\r\nok ").is_ok());
        assert!(validate_health_response(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
    }
}
