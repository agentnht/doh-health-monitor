use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_REQUEST_BYTES: usize = 4096;
const MAX_COMMAND_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Status,
    Start,
    Stop,
    Restart,
    SettingsStatus,
    SmartHostsEnable,
    SmartHostsDisable,
}

impl Operation {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "plugin.status" => Some(Self::Status),
            "plugin.start" => Some(Self::Start),
            "plugin.stop" => Some(Self::Stop),
            "plugin.restart" => Some(Self::Restart),
            "settings.status" => Some(Self::SettingsStatus),
            "settings.smart_hosts.enable" => Some(Self::SmartHostsEnable),
            "settings.smart_hosts.disable" => Some(Self::SmartHostsDisable),
            _ => None,
        }
    }

    fn script_argument(self) -> Option<&'static str> {
        match self {
            Self::Status => Some("--plugin-api-status"),
            Self::Start => Some("--plugin-api-start"),
            Self::Stop => Some("--plugin-api-stop"),
            Self::Restart => Some("--plugin-api-restart"),
            _ => None,
        }
    }

    fn feature_arguments(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::SettingsStatus => Some(("status", "--json")),
            Self::SmartHostsEnable => Some(("smart-hosts", "enable")),
            Self::SmartHostsDisable => Some(("smart-hosts", "disable")),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Request {
    request_id: String,
    operation: Operation,
}

struct BrokerConfig {
    script_path: PathBuf,
    plugin_binary: PathBuf,
    plugin_data_dir: PathBuf,
    plugin_uid: u32,
    plugin_gid: u32,
}

#[derive(Default)]
struct ConnectionGate {
    active: AtomicUsize,
}

struct ConnectionPermit {
    gate: Arc<ConnectionGate>,
}

impl ConnectionGate {
    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionPermit> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= MAX_CONNECTIONS {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionPermit {
                        gate: Arc::clone(self),
                    });
                }
                Err(current) => active = current,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.gate.active.fetch_sub(1, Ordering::Release);
    }
}

fn read_request_line(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut line = Vec::with_capacity(256);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("broker request deadline exceeded".into());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| format!("set socket read deadline: {error}"))?;
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return Err("client closed before completing the request".into()),
            Ok(_) if byte[0] == b'\n' => {
                if line.len() + 1 > MAX_REQUEST_BYTES {
                    return Err("request is too large".into());
                }
                return Ok(line);
            }
            Ok(_) => {
                if line.len() + 2 > MAX_REQUEST_BYTES {
                    return Err("request is too large".into());
                }
                line.push(byte[0]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("broker request deadline exceeded".into());
            }
            Err(error) => return Err(format!("read broker request: {error}")),
        }
    }
}

fn write_response_until(
    stream: &mut UnixStream,
    value: &serde_json::Value,
    deadline: Instant,
) -> Result<(), String> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|_| "could not encode broker response".to_string())?;
    bytes.push(b'\n');
    let mut written = 0usize;
    while written < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("broker response deadline exceeded".into());
        }
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|error| format!("set socket write deadline: {error}"))?;
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err("client closed while receiving broker response".into()),
            Ok(count) => written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("broker response deadline exceeded".into());
            }
            Err(error) => return Err(format!("write broker response: {error}")),
        }
    }
    Ok(())
}

fn kill_process_group(child: &mut Child) {
    let process_group = child.id() as libc::pid_t;
    // SAFETY: the command is placed in a new process group before exec; a
    // negative pid targets only that child process group.
    let result = unsafe { libc::kill(-process_group, libc::SIGKILL) };
    if result != 0 {
        let _ = child.kill();
    }
}

fn run_command_with_deadline(
    mut command: Command,
    deadline: Instant,
    max_stdout_bytes: usize,
) -> Result<(ExitStatus, Vec<u8>), String> {
    if Instant::now() >= deadline {
        return Err("plugin operation timed out".into());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|_| "could not execute the fixed plugin operation".to_string())?;
    let Some(mut stdout) = child.stdout.take() else {
        kill_process_group(&mut child);
        let _ = child.wait();
        return Err("plugin operation did not provide a stdout pipe".into());
    };
    let (sender, receiver) = mpsc::sync_channel(1);
    let reader = match thread::Builder::new()
        .name("management-broker-output".into())
        .spawn(move || {
            let mut output = Vec::new();
            let result = stdout
                .by_ref()
                .take(max_stdout_bytes.saturating_add(1) as u64)
                .read_to_end(&mut output);
            let _ = sender.send(result.map(|_| output));
        }) {
        Ok(reader) => reader,
        Err(_) => {
            kill_process_group(&mut child);
            let _ = child.wait();
            return Err("could not start bounded plugin output reader".into());
        }
    };

    let mut output = None;
    let mut status = None;
    loop {
        if output.is_none() {
            match receiver.try_recv() {
                Ok(Ok(bytes)) if bytes.len() <= max_stdout_bytes => output = Some(bytes),
                Ok(Ok(_)) => {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err("plugin operation exceeded the output limit".into());
                }
                Ok(Err(_)) => {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err("could not read bounded plugin output".into());
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err("plugin output reader terminated unexpectedly".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(exit_status)) => status = Some(exit_status),
                Ok(None) => {}
                Err(_) => {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err("could not collect plugin operation status".into());
                }
            }
        }
        if status.is_some() && output.is_some() {
            let exit_status = status.take().expect("checked child exit status");
            let bytes = output.take().expect("checked bounded child output");
            let _ = reader.join();
            return Ok((exit_status, bytes));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            kill_process_group(&mut child);
            let _ = child.wait();
            let _ = reader.join();
            return Err("plugin operation timed out".into());
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn parse_request(line: &str) -> Result<Request, String> {
    let value: serde_json::Value =
        serde_json::from_str(line).map_err(|_| "invalid JSON request".to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "request must be a JSON object".to_string())?;

    if object.len() != 3
        || !object.contains_key("version")
        || !object.contains_key("request_id")
        || !object.contains_key("command")
    {
        return Err("request must contain exactly version, request_id and command".into());
    }
    if object.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err("unsupported protocol version".into());
    }
    let request_id = object
        .get("request_id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
        .ok_or_else(|| "invalid request_id".to_string())?
        .to_string();
    let command = object
        .get("command")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "command must be a string".to_string())?;
    let operation =
        Operation::parse(command).ok_or_else(|| "command is not allowlisted".to_string())?;

    Ok(Request {
        request_id,
        operation,
    })
}

fn peer_uid(stream: &UnixStream) -> Result<u32, String> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: stream owns a valid Unix socket; credentials and length are writable
    // buffers of the exact sizes required by SO_PEERCRED.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(format!(
            "read Unix peer credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err("kernel returned invalid Unix peer credentials".into());
    }
    // SAFETY: getsockopt succeeded and returned a complete ucred structure.
    let credentials = unsafe { credentials.assume_init() };
    if credentials.uid == u32::MAX {
        return Err("kernel returned invalid peer UID".into());
    }
    Ok(credentials.uid)
}

fn write_response(stream: &mut UnixStream, value: &serde_json::Value) -> Result<(), String> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|_| "could not encode broker response".to_string())?;
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .map_err(|error| format!("write broker response: {error}"))
}

fn reject_overloaded_connection(mut stream: UnixStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    let _ = write_response(
        &mut stream,
        &serde_json::json!({"ok": false, "error": "management broker is at connection capacity"}),
    );
}

fn parse_feature_status(stdout: &str) -> Result<serde_json::Value, String> {
    let status: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|_| "plugin returned invalid feature status JSON".to_string())?;
    if status.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err("plugin did not confirm feature status".into());
    }
    let smart_hosts_enabled = status
        .get("smart_hosts_enabled")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "plugin returned invalid Smart Hosts status".to_string())?;
    let dns_subsystem = status
        .get("dns_subsystem")
        .and_then(serde_json::Value::as_str)
        .filter(|value| *value == "active")
        .ok_or_else(|| "plugin returned invalid DNS subsystem status".to_string())?;
    let runtime_status_available = match status.get("runtime_status_available") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "plugin returned invalid runtime status availability".to_string())?,
        None => false,
    };
    let (
        smartdns_endpoint_health,
        smartdns_active,
        src_updater_state,
        smartdns_prewarmer_state,
        quad_doh_available,
        quad_doh_hostname,
    ) = if runtime_status_available {
        let health = status
            .get("smartdns_endpoint_health")
            .and_then(serde_json::Value::as_str)
            .filter(|value| matches!(*value, "healthy" | "degraded" | "unavailable"))
            .ok_or_else(|| "plugin returned invalid SmartDNS endpoint health".to_string())?;
        let active = status
            .get("smartdns_active")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| "plugin returned invalid SmartDNS active flag".to_string())?;
        let src = status
            .get("src_updater_state")
            .and_then(serde_json::Value::as_str)
            .filter(|value| matches!(*value, "pending" | "healthy" | "degraded"))
            .ok_or_else(|| "plugin returned invalid SRC updater state".to_string())?;
        let prewarmer = status
            .get("smartdns_prewarmer_state")
            .and_then(serde_json::Value::as_str)
            .filter(|value| {
                matches!(
                    *value,
                    "disabled" | "pending" | "ready" | "partial" | "degraded"
                )
            })
            .ok_or_else(|| "plugin returned invalid SmartDNS Prewarmer state".to_string())?;
        let quad = status
            .get("quad_doh_available")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| "plugin returned invalid Quad DoH availability".to_string())?;
        let hostname = status
            .get("quad_doh_hostname")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 255)
            .ok_or_else(|| "plugin returned invalid Quad DoH hostname".to_string())?;
        (
            Some(health),
            Some(active),
            Some(src),
            Some(prewarmer),
            Some(quad),
            Some(hostname),
        )
    } else {
        (None, None, None, None, None, None)
    };
    Ok(serde_json::json!({
        "smart_hosts_enabled": smart_hosts_enabled,
        "dns_subsystem": dns_subsystem,
        "runtime_status_available": runtime_status_available,
        "smartdns_endpoint_health": smartdns_endpoint_health,
        "smartdns_active": smartdns_active,
        "src_updater_state": src_updater_state,
        "src_updater_origin": status.get("src_updater_origin").and_then(serde_json::Value::as_str),
        "src_generation_age_seconds": status.get("src_generation_age_seconds").and_then(serde_json::Value::as_u64),
        "src_domain_count": status.get("src_domain_count").and_then(serde_json::Value::as_u64),
        "smartdns_prewarmer_state": smartdns_prewarmer_state,
        "quad_doh_available": quad_doh_available,
        "quad_doh_hostname": quad_doh_hostname
    }))
}

fn run_feature_operation(
    operation: Operation,
    config: &BrokerConfig,
    deadline: Instant,
) -> Result<serde_json::Value, String> {
    let (feature, action) = operation
        .feature_arguments()
        .ok_or_else(|| "invalid feature operation".to_string())?;
    let mut command = Command::new(&config.plugin_binary);
    command
        .env_clear()
        .env("LUCX_PLUGIN_DATA", &config.plugin_data_dir)
        .arg("features")
        .arg(feature);
    let plugin_uid = config.plugin_uid;
    let plugin_gid = config.plugin_gid;
    // SAFETY: this pre-exec hook creates a private process group and performs
    // only the credential drop required before executing the fixed plugin CLI.
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(plugin_gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(plugin_uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if !action.is_empty() {
        command.arg(action);
    }
    let command_deadline = deadline
        .checked_sub(Duration::from_millis(100))
        .unwrap_or(deadline);
    let (status, stdout) =
        run_command_with_deadline(command, command_deadline, MAX_COMMAND_OUTPUT_BYTES)?;
    if !status.success() {
        return Err("plugin settings operation failed validation or could not be saved".into());
    }
    if operation == Operation::SettingsStatus {
        let stdout = std::str::from_utf8(&stdout)
            .map_err(|_| "plugin settings status was not UTF-8".to_string())?;
        parse_feature_status(stdout)
    } else {
        Ok(serde_json::json!({
            "feature": feature,
            "enabled": action == "enable"
        }))
    }
}

fn process_connection(
    mut stream: UnixStream,
    allowed_uid: u32,
    config: &BrokerConfig,
    deadline: Instant,
) -> Result<(), String> {
    let uid = peer_uid(&stream)?;
    if uid != allowed_uid {
        let _ = write_response_until(
            &mut stream,
            &serde_json::json!({"ok": false, "error": "peer is not authorized"}),
            deadline,
        );
        return Err("rejected Unix socket peer".into());
    }

    let mut line = match read_request_line(&mut stream, deadline) {
        Ok(line) => line,
        Err(error) => {
            if Instant::now() < deadline {
                let _ = write_response_until(
                    &mut stream,
                    &serde_json::json!({"ok": false, "error": error}),
                    deadline,
                );
            }
            return Err(error);
        }
    };
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let line = match std::str::from_utf8(&line) {
        Ok(line) => line,
        Err(_) => {
            let _ = write_response_until(
                &mut stream,
                &serde_json::json!({"ok": false, "error": "request is not UTF-8"}),
                deadline,
            );
            return Err("request is not UTF-8".into());
        }
    };
    let request = match parse_request(line) {
        Ok(request) => request,
        Err(error) => {
            write_response_until(
                &mut stream,
                &serde_json::json!({"ok": false, "error": error}),
                deadline,
            )?;
            return Err("rejected malformed broker request".into());
        }
    };

    let result = if let Some(argument) = request.operation.script_argument() {
        let mut command = Command::new(&config.script_path);
        command.arg(argument);
        // SAFETY: the child is isolated in its own process group so a timeout
        // can terminate the command and every process it spawned.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let command_deadline = deadline
            .checked_sub(Duration::from_millis(100))
            .unwrap_or(deadline);
        let (status, stdout) = match run_command_with_deadline(
            command,
            command_deadline,
            MAX_COMMAND_OUTPUT_BYTES,
        ) {
            Ok(output) => output,
            Err(error) => {
                write_response_until(
                    &mut stream,
                    &serde_json::json!({
                        "ok": false,
                        "request_id": request.request_id,
                        "error": "plugin management operation timed out or exceeded its output limit"
                    }),
                    deadline,
                )?;
                return Err(error);
            }
        };
        if !status.success() {
            write_response_until(
                &mut stream,
                &serde_json::json!({
                    "ok": false,
                    "request_id": request.request_id,
                    "error": "plugin management operation failed"
                }),
                deadline,
            )?;
            return Err(format!("plugin management command exited with {status}"));
        }
        let result: serde_json::Value = match serde_json::from_slice(&stdout) {
            Ok(result) => result,
            Err(_) => {
                write_response_until(
                    &mut stream,
                    &serde_json::json!({
                        "ok": false,
                        "request_id": request.request_id,
                        "error": "plugin management returned invalid JSON"
                    }),
                    deadline,
                )?;
                return Err("plugin management returned invalid JSON".into());
            }
        };
        if result.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            write_response_until(
                &mut stream,
                &serde_json::json!({
                    "ok": false,
                    "request_id": request.request_id,
                    "error": "plugin management did not confirm success"
                }),
                deadline,
            )?;
            return Err("plugin management did not confirm success".into());
        }
        result
    } else {
        match run_feature_operation(request.operation, config, deadline) {
            Ok(result) => result,
            Err(error) => {
                write_response_until(
                    &mut stream,
                    &serde_json::json!({
                        "ok": false,
                        "request_id": request.request_id,
                        "error": error
                    }),
                    deadline,
                )?;
                return Err("plugin settings operation failed".into());
            }
        }
    };

    write_response_until(
        &mut stream,
        &serde_json::json!({
            "ok": true,
            "request_id": request.request_id,
            "result": result
        }),
        deadline,
    )
}

struct BrokerArgs {
    socket_path: PathBuf,
    script_path: PathBuf,
    plugin_binary: PathBuf,
    plugin_data_dir: PathBuf,
    plugin_uid: u32,
    plugin_gid: u32,
    allowed_uid: u32,
    socket_gid: u32,
}

fn parse_args() -> Result<BrokerArgs, String> {
    let mut socket = None;
    let mut script = None;
    let mut plugin_binary = None;
    let mut plugin_data_dir = None;
    let mut plugin_uid = None;
    let mut plugin_gid = None;
    let mut allowed_uid = None;
    let mut socket_gid = None;
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {argument}"))?;
        match argument.as_str() {
            "--socket" if socket.is_none() => socket = Some(PathBuf::from(value)),
            "--plugin-management" if script.is_none() => script = Some(PathBuf::from(value)),
            "--plugin-binary" if plugin_binary.is_none() => {
                plugin_binary = Some(PathBuf::from(value))
            }
            "--plugin-data" if plugin_data_dir.is_none() => {
                plugin_data_dir = Some(PathBuf::from(value))
            }
            "--plugin-uid" if plugin_uid.is_none() => {
                plugin_uid = Some(value.parse::<u32>().map_err(|_| "invalid --plugin-uid")?)
            }
            "--plugin-gid" if plugin_gid.is_none() => {
                plugin_gid = Some(value.parse::<u32>().map_err(|_| "invalid --plugin-gid")?)
            }
            "--allowed-uid" if allowed_uid.is_none() => {
                allowed_uid = Some(value.parse::<u32>().map_err(|_| "invalid --allowed-uid")?)
            }
            "--socket-gid" if socket_gid.is_none() => {
                socket_gid = Some(value.parse::<u32>().map_err(|_| "invalid --socket-gid")?)
            }
            _ => return Err(format!("unknown or duplicate argument: {argument}")),
        }
    }
    Ok(BrokerArgs {
        socket_path: socket.ok_or("required: --socket")?,
        script_path: script.ok_or("required: --plugin-management")?,
        plugin_binary: plugin_binary.ok_or("required: --plugin-binary")?,
        plugin_data_dir: plugin_data_dir.ok_or("required: --plugin-data")?,
        plugin_uid: plugin_uid.ok_or("required: --plugin-uid")?,
        plugin_gid: plugin_gid.ok_or("required: --plugin-gid")?,
        allowed_uid: allowed_uid.ok_or("required: --allowed-uid")?,
        socket_gid: socket_gid.ok_or("required: --socket-gid")?,
    })
}

fn is_root_plugin_runtime_identity(uid: u32, gid: u32) -> bool {
    uid == 0 && gid == 0
}

fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("management broker must run as root".into());
    }
    let BrokerArgs {
        socket_path,
        script_path,
        plugin_binary,
        plugin_data_dir,
        plugin_uid,
        plugin_gid,
        allowed_uid,
        socket_gid,
    } = parse_args()?;
    if !script_path.is_absolute()
        || !socket_path.is_absolute()
        || !plugin_binary.is_absolute()
        || !plugin_data_dir.is_absolute()
    {
        return Err("all broker paths must be absolute".into());
    }
    let script_metadata = fs::symlink_metadata(&script_path)
        .map_err(|error| format!("inspect plugin-management script: {error}"))?;
    if !script_metadata.is_file()
        || script_metadata.uid() != 0
        || script_metadata.permissions().mode() & 0o022 != 0
    {
        return Err("plugin-management script must be a root-owned regular file not writable by group or others".into());
    }
    let script_parent = script_path
        .parent()
        .ok_or("plugin-management script must have a parent directory")?;
    let parent_metadata = fs::symlink_metadata(script_parent)
        .map_err(|error| format!("inspect plugin-management directory: {error}"))?;
    if !parent_metadata.is_dir()
        || parent_metadata.uid() != 0
        || parent_metadata.permissions().mode() & 0o022 != 0
    {
        return Err(
            "plugin-management directory must be root-owned and not writable by group or others"
                .into(),
        );
    }

    if !is_root_plugin_runtime_identity(plugin_uid, plugin_gid) {
        return Err(
            "plugin settings commands must use the root:root plugin runtime identity".into(),
        );
    }
    let binary_metadata = fs::symlink_metadata(&plugin_binary)
        .map_err(|error| format!("inspect plugin binary: {error}"))?;
    if !binary_metadata.is_file()
        || binary_metadata.uid() != plugin_uid
        || binary_metadata.gid() != plugin_gid
        || binary_metadata.permissions().mode() & 0o022 != 0
    {
        return Err("plugin binary must be a root:root-owned regular file and not writable by group or others".into());
    }
    let data_metadata = fs::symlink_metadata(&plugin_data_dir)
        .map_err(|error| format!("inspect plugin data directory: {error}"))?;
    if !data_metadata.is_dir()
        || data_metadata.uid() != plugin_uid
        || data_metadata.gid() != plugin_gid
        || data_metadata.permissions().mode() & 0o022 != 0
    {
        return Err(
            "plugin data directory must be root:root-owned and not writable by group or others"
                .into(),
        );
    }
    let config = BrokerConfig {
        script_path,
        plugin_binary,
        plugin_data_dir,
        plugin_uid,
        plugin_gid,
    };

    // Bind here so the listener remains owned by this process for its lifetime.
    if let Some(parent) = socket_path.parent() {
        let metadata =
            fs::metadata(parent).map_err(|error| format!("inspect socket directory: {error}"))?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            return Err(
                "socket directory must be root-owned and not writable by group or others".into(),
            );
        }
    }
    match fs::symlink_metadata(&socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() || metadata.uid() != 0 {
                return Err("refusing to replace a non-socket or non-root-owned path".into());
            }
            fs::remove_file(&socket_path)
                .map_err(|error| format!("remove stale broker socket: {error}"))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect broker socket: {error}")),
    }
    let listener =
        UnixListener::bind(&socket_path).map_err(|error| format!("bind broker socket: {error}"))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
        .map_err(|error| format!("secure broker socket: {error}"))?;
    // SAFETY: socket path is NUL-free OS path bytes and the broker is root.
    let path_c = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())
        .map_err(|_| "socket path contains NUL".to_string())?;
    // SAFETY: path_c is a valid C string and chown changes only the newly bound socket.
    if unsafe { libc::chown(path_c.as_ptr(), 0, socket_gid) } != 0 {
        return Err(format!(
            "set broker socket group: {}",
            std::io::Error::last_os_error()
        ));
    }

    let config = Arc::new(config);
    let connection_gate = Arc::new(ConnectionGate::default());
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let Some(permit) = connection_gate.try_acquire() else {
                    reject_overloaded_connection(stream);
                    continue;
                };
                let config = Arc::clone(&config);
                let deadline = Instant::now() + REQUEST_TIMEOUT;
                if let Err(error) = thread::Builder::new()
                    .name("management-broker-client".into())
                    .spawn(move || {
                        let _permit = permit;
                        if let Err(error) =
                            process_connection(stream, allowed_uid, &config, deadline)
                        {
                            eprintln!("management-broker: {error}");
                        }
                    })
                {
                    eprintln!("management-broker: spawn client worker: {error}");
                }
            }
            Err(error) => eprintln!("management-broker: accept client: {error}"),
        }
    }
    Ok(())
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [argument] if argument == "--version" => {
            println!(
                "doh-health-monitor-management-broker {}",
                env!("CARGO_PKG_VERSION")
            );
            return;
        }
        [argument] if argument == "--help" => {
            println!(
                "Usage: doh-health-monitor-management-broker --socket ABSOLUTE_PATH --plugin-management ABSOLUTE_PATH --plugin-binary ABSOLUTE_PATH --plugin-data ABSOLUTE_PATH --plugin-uid UID --plugin-gid GID --allowed-uid UID --socket-gid GID"
            );
            return;
        }
        _ => {}
    }
    if let Err(error) = run() {
        eprintln!("management-broker: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn only_fixed_plugin_lifecycle_operations_are_accepted() {
        for (command, expected) in [
            ("plugin.status", Some("--plugin-api-status")),
            ("plugin.start", Some("--plugin-api-start")),
            ("plugin.stop", Some("--plugin-api-stop")),
            ("plugin.restart", Some("--plugin-api-restart")),
            ("settings.status", None),
            ("settings.smart_hosts.enable", None),
            ("settings.smart_hosts.disable", None),
        ] {
            let request = parse_request(&format!(
                r#"{{"version":1,"request_id":"test-1","command":"{command}"}}"#
            ))
            .unwrap();
            assert_eq!(request.operation.script_argument(), expected);
            assert_eq!(request.request_id, "test-1");
        }
        assert!(
            parse_request(r#"{"version":1,"request_id":"x","command":"shell.exec","args":["id"]}"#)
                .is_err()
        );
    }

    #[test]
    fn settings_status_parser_accepts_structured_runtime_health() {
        let status = r#"{"ok":true,"smart_hosts_enabled":true,"dns_subsystem":"active","runtime_status_available":true,"smartdns_endpoint_health":"degraded","smartdns_active":true,"src_updater_state":"healthy","smartdns_prewarmer_state":"partial","quad_doh_available":true,"quad_doh_hostname":"dns.quad9.net"}"#;
        let parsed = parse_feature_status(status).unwrap();
        assert_eq!(parsed["smart_hosts_enabled"], true);
        assert_eq!(parsed["dns_subsystem"], "active");
        assert_eq!(parsed["runtime_status_available"], true);
        assert_eq!(parsed["smartdns_endpoint_health"], "degraded");
        assert_eq!(parsed["src_updater_state"], "healthy");
        assert_eq!(parsed["smartdns_prewarmer_state"], "partial");
        assert_eq!(parsed["quad_doh_available"], true);
        assert_eq!(parsed["quad_doh_hostname"], "dns.quad9.net");
    }

    #[test]
    fn settings_status_parser_allows_runtime_unavailable_without_faking_health() {
        let status = r#"{"ok":true,"smart_hosts_enabled":false,"dns_subsystem":"active","runtime_status_available":false}"#;
        let parsed = parse_feature_status(status).unwrap();
        assert_eq!(parsed["runtime_status_available"], false);
        assert!(parsed["smartdns_endpoint_health"].is_null());
        assert!(parsed["quad_doh_available"].is_null());
    }

    #[test]
    fn settings_status_parser_treats_legacy_cli_without_runtime_fields_as_unavailable() {
        let status = r#"{"ok":true,"smart_hosts_enabled":true,"dns_subsystem":"active"}"#;
        let parsed = parse_feature_status(status).unwrap();
        assert_eq!(parsed["runtime_status_available"], false);
        assert!(parsed["smartdns_endpoint_health"].is_null());
        assert!(parsed["quad_doh_available"].is_null());
    }

    #[test]
    fn settings_status_parser_rejects_invalid_or_incomplete_json() {
        for status in [
            "no status",
            r#"{"ok":false,"smart_hosts_enabled":true,"dns_subsystem":"active"}"#,
            r#"{"ok":true,"smart_hosts_enabled":"ВКЛЮЧЕНО","dns_subsystem":"active"}"#,
            r#"{"ok":true,"smart_hosts_enabled":true,"dns_subsystem":"disabled"}"#,
            r#"{"ok":true,"smart_hosts_enabled":true,"dns_subsystem":"active","runtime_status_available":"yes"}"#,
            r#"{"ok":true,"smart_hosts_enabled":true,"dns_subsystem":"active","runtime_status_available":true,"smartdns_endpoint_health":"unknown","smartdns_active":true,"src_updater_state":"healthy","smartdns_prewarmer_state":"ready","quad_doh_available":true,"quad_doh_hostname":"dns.quad9.net"}"#,
        ] {
            assert!(parse_feature_status(status).is_err(), "accepted: {status}");
        }
    }

    #[test]
    fn plugin_runtime_identity_requires_root_uid_and_gid() {
        assert!(is_root_plugin_runtime_identity(0, 0));
        assert!(!is_root_plugin_runtime_identity(0, 1000));
        assert!(!is_root_plugin_runtime_identity(1000, 0));
        assert!(!is_root_plugin_runtime_identity(1000, 1000));
    }

    #[test]
    fn protocol_rejects_extra_fields_bad_ids_and_unsupported_versions() {
        assert!(
            parse_request(
                r#"{"version":1,"request_id":"x","command":"plugin.status","extra":true}"#
            )
            .is_err()
        );
        assert!(
            parse_request(r#"{"version":2,"request_id":"x","command":"plugin.status"}"#).is_err()
        );
        assert!(
            parse_request(r#"{"version":1,"request_id":"bad id","command":"plugin.status"}"#)
                .is_err()
        );
    }

    #[test]
    fn unix_peer_credentials_report_the_current_process_uid() {
        let (client, server) = UnixStream::pair().unwrap();
        let _client = client;
        assert_eq!(peer_uid(&server).unwrap(), unsafe { libc::geteuid() });
    }

    #[test]
    fn socket_request_round_trip_invokes_only_the_fixed_script_argument() {
        use std::net::Shutdown;
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let script = std::env::temp_dir().join(format!(
            "management-broker-test-{}-{nonce}.sh",
            std::process::id()
        ));
        fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' '{\"ok\":true,\"state\":\"running\"}'\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let (mut client, server) = UnixStream::pair().unwrap();
        let allowed_uid = unsafe { libc::geteuid() };
        let script_for_thread = script.clone();
        let worker = std::thread::spawn(move || {
            process_connection(
                server,
                allowed_uid,
                &BrokerConfig {
                    script_path: script_for_thread,
                    plugin_binary: PathBuf::from("/nonexistent/plugin"),
                    plugin_data_dir: PathBuf::from("/nonexistent/data"),
                    plugin_uid: allowed_uid,
                    plugin_gid: unsafe { libc::getegid() },
                },
                Instant::now() + Duration::from_secs(2),
            )
        });
        client
            .write_all(br#"{"version":1,"request_id":"r1","command":"plugin.status"}"#)
            .unwrap();
        client.write_all(b"\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert!(response["ok"].as_bool().unwrap());
        assert_eq!(response["request_id"], "r1");
        assert_eq!(response["result"]["state"], "running");
        worker.join().unwrap().unwrap();
        fs::remove_file(script).unwrap();
    }

    #[test]
    fn connection_gate_enforces_a_hard_worker_limit_and_releases_slots() {
        let gate = Arc::new(ConnectionGate::default());
        let mut permits = (0..MAX_CONNECTIONS)
            .map(|_| gate.try_acquire().expect("connection slot is available"))
            .collect::<Vec<_>>();
        assert!(gate.try_acquire().is_none());
        drop(permits.pop());
        assert!(gate.try_acquire().is_some());
        drop(permits);
    }

    #[test]
    fn request_read_uses_one_absolute_deadline_under_slow_drip() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + Duration::from_millis(180);
        let reader = thread::spawn(move || read_request_line(&mut server, deadline));
        let writer = thread::spawn(move || {
            let request = br#"{"version":1,"request_id":"slow","command":"plugin.status"}"#;
            for byte in request.iter().chain(std::iter::once(&b'\n')) {
                if client.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(45));
            }
        });
        let started = Instant::now();
        let result = reader.join().unwrap();
        assert!(
            result.unwrap_err().contains("deadline"),
            "slow-drip request must expire at the original deadline"
        );
        assert!(started.elapsed() < Duration::from_millis(600));
        writer.join().unwrap();
    }

    fn process_is_running(pid: libc::pid_t) -> bool {
        let path = format!("/proc/{pid}/stat");
        let Ok(stat) = fs::read_to_string(path) else {
            return false;
        };
        let Some((_, fields)) = stat.rsplit_once(')') else {
            return true;
        };
        !fields.trim_start().starts_with('Z')
    }

    #[test]
    fn timed_out_child_process_group_is_killed() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid_file = std::env::temp_dir().join(format!(
            "management-broker-child-{}-{nonce}.pid",
            std::process::id()
        ));
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(format!(
            "sleep 30 & echo $! > '{}' ; wait",
            pid_file.display()
        ));
        // SAFETY: isolate the test child and its descendants in a dedicated group.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let deadline = Instant::now() + Duration::from_millis(250);
        let error = run_command_with_deadline(command, deadline, 1024).unwrap_err();
        assert!(error.contains("timed out"), "{error}");

        let child_pid = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse::<libc::pid_t>()
            .unwrap();
        let mut child_running = true;
        for _ in 0..50 {
            if !process_is_running(child_pid) {
                child_running = false;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = fs::remove_file(pid_file);
        assert!(
            !child_running,
            "descendant is still executing after broker process-group kill"
        );
    }

    #[test]
    fn child_output_is_bounded_before_it_is_collected() {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("printf '%0100000d' 0");
        // SAFETY: isolate the test child in a dedicated process group.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let error = run_command_with_deadline(command, Instant::now() + Duration::from_secs(2), 64)
            .unwrap_err();
        assert!(error.contains("output limit"), "{error}");
    }

    #[test]
    fn socket_peer_with_unapproved_uid_is_rejected_before_command_execution() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let denied_uid = unsafe { libc::geteuid() }.wrapping_add(1);
        // Queue the request before the server checks SO_PEERCRED and closes
        // unauthorized peers; otherwise the test races into a BrokenPipe.
        client
            .write_all(br#"{"version":1,"request_id":"r2","command":"plugin.status"}"#)
            .unwrap();
        client.write_all(b"\n").unwrap();
        let worker = std::thread::spawn(move || {
            process_connection(
                server,
                denied_uid,
                &BrokerConfig {
                    script_path: PathBuf::from("/nonexistent/script"),
                    plugin_binary: PathBuf::from("/nonexistent/plugin"),
                    plugin_data_dir: PathBuf::from("/nonexistent/data"),
                    plugin_uid: denied_uid,
                    plugin_gid: unsafe { libc::getegid() },
                },
                Instant::now() + Duration::from_secs(2),
            )
        });
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert!(!response["ok"].as_bool().unwrap());
        assert_eq!(response["error"], "peer is not authorized");
        assert!(worker.join().unwrap().is_err());
    }
}
