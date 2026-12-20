use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const TELEGRAM_LONG_POLL_SECONDS: u64 = 25;
const DEFAULT_STATE_FILE: &str = "/var/lib/doh-health-monitor-telegram-bot/update-offset";
const MAX_MESSAGE_AGE_SECONDS: i64 = 24 * 60 * 60;
const MAX_STATE_CHANGE_MESSAGE_AGE_SECONDS: i64 = 5 * 60;
const CONFIRMATION_TTL_SECONDS: u64 = 60;
const TELEGRAM_TIMEOUT: Duration = Duration::from_secs(35);
const BROKER_TIMEOUT: Duration = Duration::from_secs(8);
const TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BotCommand {
    Help,
    PluginStatus,
    PluginStart,
    PluginStop,
    PluginRestart,
    ConfirmPluginStop,
    ConfirmPluginRestart,
    ConfirmSmartHostsDisable,
    Settings,
    SmartHostsEnable,
    SmartHostsDisable,
}

impl BotCommand {
    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split_whitespace();
        let command = words.next()?;
        if words.next().is_some() {
            return None;
        }
        let command = command.split('@').next().unwrap_or(command);
        match command {
            "/start" | "/help" => Some(Self::Help),
            "/status" | "/plugin_status" => Some(Self::PluginStatus),
            "/plugin_start" => Some(Self::PluginStart),
            "/plugin_stop" => Some(Self::PluginStop),
            "/plugin_restart" => Some(Self::PluginRestart),
            "/confirm_plugin_stop" => Some(Self::ConfirmPluginStop),
            "/confirm_plugin_restart" => Some(Self::ConfirmPluginRestart),
            "/confirm_smart_hosts_off" => Some(Self::ConfirmSmartHostsDisable),
            "/settings" => Some(Self::Settings),
            "/smart_hosts_on" => Some(Self::SmartHostsEnable),
            "/smart_hosts_off" => Some(Self::SmartHostsDisable),
            _ => None,
        }
    }

    fn is_state_changing(self) -> bool {
        matches!(
            self,
            Self::PluginStart
                | Self::PluginStop
                | Self::PluginRestart
                | Self::ConfirmPluginStop
                | Self::ConfirmPluginRestart
                | Self::ConfirmSmartHostsDisable
                | Self::SmartHostsEnable
                | Self::SmartHostsDisable
        )
    }

    fn broker_command(self) -> Option<&'static str> {
        match self {
            Self::Help => None,
            Self::PluginStatus => Some("plugin.status"),
            Self::PluginStart => Some("plugin.start"),
            Self::PluginStop => None,
            Self::PluginRestart => None,
            Self::ConfirmPluginStop => Some("plugin.stop"),
            Self::ConfirmPluginRestart => Some("plugin.restart"),
            Self::ConfirmSmartHostsDisable => Some("settings.smart_hosts.disable"),
            Self::Settings => Some("settings.status"),
            Self::SmartHostsEnable => Some("settings.smart_hosts.enable"),
            Self::SmartHostsDisable => None,
        }
    }
}

fn parse_allowed_user_ids(raw_ids: &str) -> Result<HashSet<u64>, String> {
    let allowed_user_ids = raw_ids
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            let user_id = value.parse::<u64>().map_err(|_| {
                "allowed Telegram user IDs must be comma-separated integers".to_string()
            })?;
            if user_id == 0 {
                return Err("allowed Telegram user IDs must be positive integers".into());
            }
            Ok(user_id)
        })
        .collect::<Result<HashSet<_>, String>>()?;

    if allowed_user_ids.is_empty() {
        return Err("at least one allowed Telegram user ID is required".into());
    }
    Ok(allowed_user_ids)
}

fn authorized_private_chat_id(message: &Value, allowed_user_ids: &HashSet<u64>) -> Option<i64> {
    if message.pointer("/chat/type").and_then(Value::as_str) != Some("private") {
        return None;
    }
    let user_id = message.pointer("/from/id").and_then(Value::as_u64)?;
    if !allowed_user_ids.contains(&user_id) {
        return None;
    }
    message.pointer("/chat/id").and_then(Value::as_i64)
}

const MAX_CONFIG_BYTES: u64 = 16 * 1024;

fn parse_bot_config(contents: &str) -> Result<(String, String), String> {
    let mut token: Option<String> = None;
    let mut raw_ids: Option<String> = None;

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| "Telegram bot config contains an invalid line".to_string())?;
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err("Telegram bot config contains an empty or invalid value".into());
        }
        match key {
            "DOH_TELEGRAM_BOT_TOKEN" => {
                if token.is_some() || value.chars().any(char::is_whitespace) {
                    return Err("Telegram bot config contains a duplicate or invalid token".into());
                }
                token = Some(value.to_string());
            }
            "DOH_TELEGRAM_ALLOWED_USER_IDS" => {
                if raw_ids.replace(value.to_string()).is_some() {
                    return Err("Telegram bot config contains a duplicate allowlist".into());
                }
            }
            _ => return Err("Telegram bot config contains an unknown setting".into()),
        }
    }

    let token = token.ok_or_else(|| "Telegram bot token is missing from config".to_string())?;
    let raw_ids =
        raw_ids.ok_or_else(|| "Telegram bot allowlist is missing from config".to_string())?;
    Ok((token, raw_ids))
}

fn load_bot_config(path: &Path) -> Result<(String, HashSet<u64>), String> {
    if !path.is_absolute() {
        return Err("DOH_TELEGRAM_BOT_CONFIG must be an absolute path".into());
    }
    // O_NOFOLLOW closes the symlink-swap race between path validation and open.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "Could not safely open Telegram bot config file".to_string())?;
    let metadata = file
        .metadata()
        .map_err(|_| "Could not inspect Telegram bot config file".to_string())?;
    if !metadata.file_type().is_file() {
        return Err("Telegram bot config must be a regular file".into());
    }
    let mode = metadata.permissions().mode() & 0o777;
    // Allow owner read/write and group read (e.g. root:bot-group 0640).
    // Group write/execute and every permission for other users are forbidden.
    if mode & 0o037 != 0 || mode & 0o440 == 0 {
        return Err("Telegram bot config permissions are too permissive or unreadable".into());
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err("Telegram bot config exceeds the size limit".into());
    }
    let mut contents = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|_| "Could not read Telegram bot config file".to_string())?;
    if contents.len() as u64 > MAX_CONFIG_BYTES {
        return Err("Telegram bot config exceeds the size limit".into());
    }
    let (token, raw_ids) = parse_bot_config(&contents)?;
    let allowed_user_ids = parse_allowed_user_ids(&raw_ids)?;
    Ok((token, allowed_user_ids))
}

#[cfg(feature = "integration-test")]
fn validate_test_api_base_url(value: &str) -> Result<(), String> {
    let port = value
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| "test Telegram API must use the 127.0.0.1 HTTP loopback".to_string())?;
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("test Telegram API URL must contain only a loopback port".into());
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| "test Telegram API port is invalid".to_string())?;
    if port == 0 {
        return Err("test Telegram API port must be non-zero".into());
    }
    Ok(())
}

struct Config {
    token: String,
    allowed_user_ids: HashSet<u64>,
    broker_socket: String,
    api_base_url: String,
    state_file: String,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let config_path = env::var("DOH_TELEGRAM_BOT_CONFIG")
            .map_err(|_| "DOH_TELEGRAM_BOT_CONFIG is required".to_string())?;
        let (token, allowed_user_ids) = load_bot_config(Path::new(&config_path))?;

        let broker_socket = env::var("DOH_MANAGEMENT_SOCKET")
            .unwrap_or_else(|_| "/run/doh-health-monitor/management.sock".to_string());
        let state_file = env::var("DOH_TELEGRAM_BOT_STATE_FILE")
            .unwrap_or_else(|_| DEFAULT_STATE_FILE.to_string());
        if !Path::new(&state_file).is_absolute() {
            return Err("DOH_TELEGRAM_BOT_STATE_FILE must be an absolute path".into());
        }
        if !broker_socket.starts_with('/') {
            return Err("DOH_MANAGEMENT_SOCKET must be an absolute path".into());
        }

        #[cfg(feature = "integration-test")]
        let api_base_url = match env::var("DOH_TELEGRAM_TEST_API_BASE_URL") {
            Ok(candidate) => {
                validate_test_api_base_url(&candidate)?;
                candidate
            }
            Err(_) => TELEGRAM_API_BASE_URL.to_string(),
        };
        #[cfg(not(feature = "integration-test"))]
        let api_base_url = TELEGRAM_API_BASE_URL.to_string();

        Ok(Self {
            token,
            allowed_user_ids,
            broker_socket,
            api_base_url,
            state_file,
        })
    }
}

fn telegram_call(
    client: &Client,
    api_base_url: &str,
    token: &str,
    method: &str,
    body: &Value,
) -> Result<Value, String> {
    let url = format!("{api_base_url}/bot{token}/{method}");
    let response = client
        .post(url)
        .json(body)
        .send()
        .map_err(|_| "Telegram API request failed".to_string())?;
    if !response.status().is_success() {
        return Err("Telegram API returned an unsuccessful HTTP status".into());
    }
    let payload: Value = response
        .json()
        .map_err(|_| "Telegram API returned invalid JSON".to_string())?;
    if payload.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("Telegram API rejected the request".into());
    }
    Ok(payload)
}

fn broker_call(socket_path: &str, command: &str, request_id: &str) -> Result<Value, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|_| "Management broker is unavailable".to_string())?;
    stream
        .set_read_timeout(Some(BROKER_TIMEOUT))
        .map_err(|_| "Could not configure broker socket timeout".to_string())?;
    stream
        .set_write_timeout(Some(BROKER_TIMEOUT))
        .map_err(|_| "Could not configure broker socket timeout".to_string())?;

    let request = json!({
        "version": 1,
        "request_id": request_id,
        "command": command
    });
    serde_json::to_writer(&mut stream, &request)
        .map_err(|_| "Could not encode broker request".to_string())?;
    stream
        .write_all(b"\n")
        .map_err(|_| "Could not send broker request".to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|_| "Could not read broker response".to_string())?;
    if line.is_empty() || line.len() > 8192 {
        return Err("Management broker returned an invalid response".into());
    }
    let response: Value = serde_json::from_str(line.trim())
        .map_err(|_| "Management broker returned invalid JSON".to_string())?;
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Management broker rejected the command")
            .to_string());
    }
    Ok(response)
}

fn format_broker_result(command: BotCommand, response: &Value) -> String {
    let result = response.get("result").unwrap_or(&Value::Null);
    let state = result
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match command {
        BotCommand::PluginStatus => format!("Состояние плагина: {state}"),
        BotCommand::PluginStart => "Команда запуска плагина выполнена.".into(),
        BotCommand::PluginStop | BotCommand::ConfirmPluginStop => {
            "Команда остановки плагина выполнена.".into()
        }
        BotCommand::PluginRestart | BotCommand::ConfirmPluginRestart => {
            "Команда перезапуска плагина выполнена.".into()
        }
        BotCommand::Settings => {
            let Some(smart_hosts) = result.get("smart_hosts_enabled").and_then(Value::as_bool)
            else {
                return "Broker вернул неполный статус настроек.".into();
            };
            let runtime_available = result
                .get("runtime_status_available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !runtime_available {
                return format!(
                    "Основная DNS-подсистема SmartDNS/ActiveDoH: активна\nRuntime status: недоступен\nSmart Hosts: {}",
                    if smart_hosts {
                        "включён"
                    } else {
                        "выключен"
                    }
                );
            }
            let health = result
                .get("smartdns_endpoint_health")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let smartdns_active = result
                .get("smartdns_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let src = result
                .get("src_updater_state")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let src_origin = result
                .get("src_updater_origin")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let src_age = result
                .get("src_generation_age_seconds")
                .and_then(Value::as_u64)
                .map(|seconds| format!("{seconds}s"))
                .unwrap_or_else(|| "unknown".to_owned());
            let src_domains = result
                .get("src_domain_count")
                .and_then(Value::as_u64)
                .map(|count| count.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            let src_sources = result
                .get("src_source_count")
                .and_then(Value::as_u64)
                .map(|count| count.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            let src_source_errors = result
                .get("src_source_errors")
                .and_then(Value::as_u64)
                .map(|count| count.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            let prewarmer = result
                .get("smartdns_prewarmer_state")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let quad_available = result
                .get("quad_doh_available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let quad_host = result
                .get("quad_doh_hostname")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            format!(
                "Основная DNS-подсистема SmartDNS/ActiveDoH: активна\nSmartDNS endpoint: {} ({})\nSRC updater: {} (origin: {}, age: {}, domains: {}, sources: {}, source errors: {})\nSmartDNS Prewarmer: {}\nQuad DoH: {} ({})\nSmart Hosts: {}",
                health,
                if smartdns_active {
                    "адрес опубликован"
                } else {
                    "адрес не опубликован"
                },
                src,
                src_origin,
                src_age,
                src_domains,
                src_sources,
                src_source_errors,
                prewarmer,
                if quad_available {
                    "доступен"
                } else {
                    "последний запрос неуспешен или ещё не выполнялся"
                },
                quad_host,
                if smart_hosts {
                    "включён"
                } else {
                    "выключен"
                }
            )
        }
        BotCommand::SmartHostsEnable => "Smart Hosts включён.".into(),
        BotCommand::SmartHostsDisable | BotCommand::ConfirmSmartHostsDisable => {
            "Smart Hosts выключен.".into()
        }
        BotCommand::Help => help_text().into(),
    }
}

fn help_text() -> &'static str {
    "DoH Health Monitor\n/status — состояние плагина\n/plugin_start — запустить плагин\n/plugin_stop — запросить остановку плагина\n/confirm_plugin_stop — подтвердить остановку\n/plugin_restart — запросить перезапуск плагина\n/confirm_plugin_restart — подтвердить перезапуск\n/settings — состояние SmartDNS/ActiveDoH, SRC, Prewarmer, Quad DoH и Smart Hosts\n/smart_hosts_on — включить Smart Hosts\n/smart_hosts_off — запросить отключение Smart Hosts\n/confirm_smart_hosts_off — подтвердить отключение Smart Hosts\n/help — справка"
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingConfirmation {
    command: BotCommand,
    user_id: u64,
    expires_at: u64,
}

fn confirmation_target(command: BotCommand) -> Option<BotCommand> {
    match command {
        BotCommand::ConfirmPluginStop => Some(BotCommand::PluginStop),
        BotCommand::ConfirmPluginRestart => Some(BotCommand::PluginRestart),
        BotCommand::ConfirmSmartHostsDisable => Some(BotCommand::SmartHostsDisable),
        _ => None,
    }
}

fn consume_confirmation(
    pending: &mut HashMap<(i64, BotCommand), PendingConfirmation>,
    chat_id: i64,
    user_id: u64,
    command: BotCommand,
    now_unix: u64,
) -> bool {
    let Some(expected) = confirmation_target(command) else {
        return false;
    };
    let key = (chat_id, expected);
    match pending.get(&key).copied() {
        Some(value) if value.user_id == user_id && now_unix <= value.expires_at => {
            pending.remove(&key);
            true
        }
        Some(value) if now_unix > value.expires_at => {
            pending.remove(&key);
            false
        }
        _ => false,
    }
}

fn message_is_stale(message: &Value, now_unix: i64) -> bool {
    let Some(message_date) = message.get("date").and_then(Value::as_i64) else {
        return false;
    };
    now_unix.saturating_sub(message_date) > MAX_MESSAGE_AGE_SECONDS
}

fn message_is_stale_for_state_change(message: &Value, now_unix: i64) -> bool {
    let Some(message_date) = message.get("date").and_then(Value::as_i64) else {
        return true;
    };
    now_unix.saturating_sub(message_date) > MAX_STATE_CHANGE_MESSAGE_AGE_SECONDS
}

fn handle_message(
    client: &Client,
    config: &Config,
    update_id: u64,
    message: &Value,
    pending_confirmations: &mut HashMap<(i64, BotCommand), PendingConfirmation>,
) -> Result<(), String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if message_is_stale(message, now_unix) {
        eprintln!("telegram-bot: ignoring stale message update_id={update_id}");
        return Ok(());
    }
    let Some(chat_id) = authorized_private_chat_id(message, &config.allowed_user_ids) else {
        return Ok(());
    };
    let Some(text) = message.get("text").and_then(Value::as_str) else {
        return Ok(());
    };
    let Some(command) = BotCommand::parse(text) else {
        return Ok(());
    };
    if command.is_state_changing() && message_is_stale_for_state_change(message, now_unix) {
        eprintln!(
            "telegram-bot: ignoring stale or undated state-changing message update_id={update_id}"
        );
        return Ok(());
    }
    let user_id = message
        .pointer("/from/id")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let reply = match command {
        Some(BotCommand::Help) => help_text().to_string(),
        Some(
            command @ (BotCommand::PluginStop
            | BotCommand::PluginRestart
            | BotCommand::SmartHostsDisable),
        ) => {
            pending_confirmations.insert(
                (chat_id, command),
                PendingConfirmation {
                    command,
                    user_id,
                    expires_at: (now_unix.max(0) as u64).saturating_add(CONFIRMATION_TTL_SECONDS),
                },
            );
            match command {
                BotCommand::PluginStop => "Подтверждение остановки действительно 60 секунд. Отправьте /confirm_plugin_stop.".into(),
                BotCommand::PluginRestart => "Подтверждение перезапуска действительно 60 секунд. Отправьте /confirm_plugin_restart.".into(),
                BotCommand::SmartHostsDisable => "Подтверждение отключения Smart Hosts действительно 60 секунд. Отправьте /confirm_smart_hosts_off.".into(),
                _ => unreachable!(),
            }
        }
        Some(
            command @ (BotCommand::ConfirmPluginStop
            | BotCommand::ConfirmPluginRestart
            | BotCommand::ConfirmSmartHostsDisable),
        ) => {
            if !consume_confirmation(
                pending_confirmations,
                chat_id,
                user_id,
                command,
                now_unix.max(0) as u64,
            ) {
                "Подтверждение отсутствует, истекло или не соответствует команде. Повторите исходную команду.".into()
            } else {
                let Some(broker_command) = command.broker_command() else {
                    return Err("Confirmed Telegram command has no broker mapping".into());
                };
                match broker_call(
                    &config.broker_socket,
                    broker_command,
                    &format!("tg-{update_id}"),
                ) {
                    Ok(response) => format_broker_result(command, &response),
                    Err(error) => format!("Ошибка: {error}"),
                }
            }
        }
        Some(command) => {
            let Some(broker_command) = command.broker_command() else {
                return Err("Telegram command has no broker mapping".into());
            };
            match broker_call(
                &config.broker_socket,
                broker_command,
                &format!("tg-{update_id}"),
            ) {
                Ok(response) => format_broker_result(command, &response),
                Err(error) => format!("Ошибка: {error}"),
            }
        }
        None => "Неизвестная команда. Отправьте /help.".into(),
    };
    if telegram_call(
        client,
        &config.api_base_url,
        &config.token,
        "sendMessage",
        &json!({"chat_id": chat_id, "text": reply}),
    )
    .is_err()
    {
        // The command may already have changed plugin state. Do not replay it
        // merely because Telegram could not deliver the acknowledgement.
        eprintln!("telegram-bot: reply delivery failed");
    }
    Ok(())
}

fn load_persisted_offset(path: &Path) -> Result<Option<u64>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Could not safely open Telegram update state".into()),
    };
    let metadata = file
        .metadata()
        .map_err(|_| "Could not inspect Telegram update state".to_string())?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("Telegram update state must be a private regular file".into());
    }
    let mut contents = String::new();
    file.take(32)
        .read_to_string(&mut contents)
        .map_err(|_| "Could not read Telegram update state".to_string())?;
    let value = contents
        .trim()
        .parse::<u64>()
        .map_err(|_| "Telegram update state is malformed".to_string())?;
    Ok(Some(value))
}

fn persist_offset(path: &Path, offset: u64) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "Telegram update state path has no parent".to_string())?;
    let temporary = parent.join(format!(
        ".telegram-update-offset-{}.tmp",
        std::process::id()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .map_err(|_| "Could not create temporary Telegram update state".to_string())?;
        writeln!(file, "{offset}")
            .map_err(|_| "Could not write Telegram update state".to_string())?;
        file.sync_all()
            .map_err(|_| "Could not sync Telegram update state".to_string())?;
        drop(file);
        std::fs::rename(&temporary, path)
            .map_err(|_| "Could not atomically publish Telegram update state".to_string())?;
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "Could not sync Telegram update state directory".to_string())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn process_updates_with_persist<F, P>(
    updates: &[Value],
    offset: &mut Option<u64>,
    mut handle: F,
    mut persist: P,
) -> Result<(), String>
where
    F: FnMut(u64, &Value) -> Result<(), String>,
    P: FnMut(u64) -> Result<(), String>,
{
    for update in updates {
        let Some(update_id) = update.get("update_id").and_then(Value::as_u64) else {
            eprintln!("telegram-bot: ignoring update without a valid update_id");
            continue;
        };
        if offset.is_some_and(|next| update_id < next) {
            continue;
        }

        // Persist the acknowledgement before invoking side effects. Telegram's
        // getUpdates API cannot transact a broker command and offset commit; this
        // chooses at-most-once execution over replaying destructive commands.
        let next_offset = update_id.saturating_add(1);
        persist(next_offset)?;
        offset.replace(next_offset);
        if let Some(message) = update.get("message") {
            handle(update_id, message)?;
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    let client = Client::builder()
        .timeout(TELEGRAM_TIMEOUT)
        // Telegram bot traffic must not inherit ambient HTTP(S)_PROXY settings.
        .no_proxy()
        .build()
        .map_err(|_| "Could not initialize HTTP client".to_string())?;
    eprintln!(
        "telegram-bot: starting; authorized user count={}",
        config.allowed_user_ids.len()
    );

    let state_path = Path::new(&config.state_file);
    let mut offset = load_persisted_offset(state_path)?;
    let mut pending_confirmations = HashMap::new();
    loop {
        let mut request = json!({
            "timeout": TELEGRAM_LONG_POLL_SECONDS,
            "allowed_updates": ["message"]
        });
        if let Some(value) = offset {
            request["offset"] = json!(value);
        }
        let payload = match telegram_call(
            &client,
            &config.api_base_url,
            &config.token,
            "getUpdates",
            &request,
        ) {
            Ok(value) => value,
            Err(_) => {
                eprintln!("telegram-bot: polling failed; retrying");
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
        };
        let Some(updates) = payload.get("result").and_then(Value::as_array) else {
            eprintln!("telegram-bot: Telegram returned an invalid updates payload");
            std::thread::sleep(Duration::from_secs(3));
            continue;
        };
        if process_updates_with_persist(
            updates,
            &mut offset,
            |update_id, message| {
                handle_message(
                    &client,
                    &config,
                    update_id,
                    message,
                    &mut pending_confirmations,
                )
            },
            |next_offset| persist_offset(state_path, next_offset),
        )
        .is_err()
        {
            eprintln!(
                "telegram-bot: update handler failed after durable acknowledgement; refusing replay to avoid duplicate side effects"
            );
            std::thread::sleep(Duration::from_secs(3));
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("telegram-bot: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "integration-test")]
    #[test]
    fn test_api_url_is_restricted_to_loopback_http() {
        assert!(validate_test_api_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_test_api_base_url("https://api.telegram.org").is_err());
        assert!(validate_test_api_base_url("http://example.com:8080").is_err());
        assert!(validate_test_api_base_url("http://127.0.0.1:8080/path").is_err());
        assert!(validate_test_api_base_url("http://127.0.0.1:0").is_err());
    }

    #[test]
    fn bot_config_parser_accepts_only_expected_settings() {
        let (token, ids) = parse_bot_config(
            "# plugin-local secret config\nDOH_TELEGRAM_BOT_TOKEN=123456:secret\nDOH_TELEGRAM_ALLOWED_USER_IDS=123,456\n",
        )
        .unwrap();
        assert_eq!(token, "123456:secret");
        assert_eq!(parse_allowed_user_ids(&ids).unwrap().len(), 2);
    }

    #[test]
    fn bot_config_parser_rejects_duplicate_unknown_and_malformed_settings() {
        assert!(
            parse_bot_config(
                "DOH_TELEGRAM_BOT_TOKEN=one\nDOH_TELEGRAM_BOT_TOKEN=two\nDOH_TELEGRAM_ALLOWED_USER_IDS=1\n"
            )
            .is_err()
        );
        assert!(
            parse_bot_config(
                "DOH_TELEGRAM_BOT_TOKEN=one\nDOH_TELEGRAM_ALLOWED_USER_IDS=1\nUNEXPECTED=value\n"
            )
            .is_err()
        );
        assert!(
            parse_bot_config(
                "DOH_TELEGRAM_BOT_TOKEN=one\nDOH_TELEGRAM_ALLOWED_USER_IDS=1\nBROKEN_LINE\n"
            )
            .is_err()
        );
        assert!(
            parse_bot_config("DOH_TELEGRAM_BOT_TOKEN=one two\nDOH_TELEGRAM_ALLOWED_USER_IDS=1\n")
                .is_err()
        );
    }

    #[test]
    fn config_file_loader_accepts_private_owner_and_group_read_permissions() {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "doh-bot-config-valid-{}-{}",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(
            b"DOH_TELEGRAM_BOT_TOKEN=123456:secret\nDOH_TELEGRAM_ALLOWED_USER_IDS=123,456\n",
        )
        .unwrap();
        drop(file);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        let (token, ids) = load_bot_config(&path).unwrap();
        assert_eq!(token, "123456:secret");
        assert_eq!(ids, HashSet::from([123_u64, 456_u64]));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn config_file_loader_rejects_world_accessible_permissions() {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "doh-bot-config-{}-{}",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(b"DOH_TELEGRAM_BOT_TOKEN=123:secret\nDOH_TELEGRAM_ALLOWED_USER_IDS=123\n")
            .unwrap();
        drop(file);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(load_bot_config(&path).unwrap_err().contains("permissions"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn config_file_loader_rejects_symlinks() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_LINK: AtomicU64 = AtomicU64::new(0);
        let target = std::env::temp_dir().join(format!(
            "doh-bot-config-target-{}-{}",
            std::process::id(),
            NEXT_LINK.fetch_add(1, Ordering::Relaxed)
        ));
        let link = target.with_extension("link");
        fs::write(
            &target,
            b"DOH_TELEGRAM_BOT_TOKEN=123:secret\nDOH_TELEGRAM_ALLOWED_USER_IDS=123\n",
        )
        .unwrap();
        symlink(&target, &link).unwrap();

        assert!(load_bot_config(&link).unwrap_err().contains("safely open"));
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();
    }

    #[test]
    fn settings_status_message_reports_all_independent_dns_components() {
        let response = json!({
            "ok": true,
            "result": {
                "smart_hosts_enabled": true,
                "dns_subsystem": "active",
                "runtime_status_available": true,
                "smartdns_endpoint_health": "degraded",
                "smartdns_active": true,
                "src_updater_state": "healthy",
                "src_source_count": 8,
                "src_source_errors": 0,
                "smartdns_prewarmer_state": "partial",
                "quad_doh_available": true,
                "quad_doh_hostname": "dns.quad9.net"
            }
        });
        let message = format_broker_result(BotCommand::Settings, &response);
        assert!(message.contains("SmartDNS/ActiveDoH: активна"));
        assert!(message.contains("SmartDNS endpoint: degraded (адрес опубликован)"));
        assert!(message.contains(
            "SRC updater: healthy (origin: unknown, age: unknown, domains: unknown, sources: 8, source errors: 0)"
        ));
        assert!(message.contains("SmartDNS Prewarmer: partial"));
        assert!(message.contains("Quad DoH: доступен (dns.quad9.net)"));
        assert!(message.contains("Smart Hosts: включён"));

        let unavailable = json!({
            "ok": true,
            "result": {
                "smart_hosts_enabled": false,
                "runtime_status_available": false
            }
        });
        let fallback = format_broker_result(BotCommand::Settings, &unavailable);
        assert!(fallback.contains("Runtime status: недоступен"));
        assert!(fallback.contains("Smart Hosts: выключен"));

        let quad_unavailable = json!({
            "ok": true,
            "result": {
                "smart_hosts_enabled": true,
                "runtime_status_available": true,
                "smartdns_endpoint_health": "healthy",
                "smartdns_active": true,
                "src_updater_state": "healthy",
                "smartdns_prewarmer_state": "ready",
                "quad_doh_available": false,
                "quad_doh_hostname": "dns.quad9.net"
            }
        });
        let quad_message = format_broker_result(BotCommand::Settings, &quad_unavailable);
        assert!(quad_message.contains(
            "Quad DoH: последний запрос неуспешен или ещё не выполнялся (dns.quad9.net)"
        ));

        let legacy = json!({
            "ok": true,
            "result": {
                "smart_hosts_enabled": true,
                "dns_subsystem": "active"
            }
        });
        let legacy_fallback = format_broker_result(BotCommand::Settings, &legacy);
        assert!(legacy_fallback.contains("Runtime status: недоступен"));
        assert!(legacy_fallback.contains("Smart Hosts: включён"));
    }

    #[test]
    fn only_explicit_commands_without_arguments_are_accepted() {
        assert_eq!(BotCommand::parse("/start"), Some(BotCommand::Help));
        assert_eq!(BotCommand::parse("/help"), Some(BotCommand::Help));
        assert_eq!(BotCommand::parse("/status"), Some(BotCommand::PluginStatus));
        assert_eq!(
            BotCommand::parse("/status@my_bot"),
            Some(BotCommand::PluginStatus)
        );
        assert_eq!(
            BotCommand::parse("/plugin_start"),
            Some(BotCommand::PluginStart)
        );
        assert_eq!(
            BotCommand::parse("/plugin_stop"),
            Some(BotCommand::PluginStop)
        );
        assert_eq!(
            BotCommand::parse("/plugin_restart"),
            Some(BotCommand::PluginRestart)
        );
        assert_eq!(
            BotCommand::parse("/confirm_plugin_stop"),
            Some(BotCommand::ConfirmPluginStop)
        );
        assert_eq!(
            BotCommand::parse("/confirm_plugin_restart"),
            Some(BotCommand::ConfirmPluginRestart)
        );
        assert_eq!(
            BotCommand::parse("/confirm_smart_hosts_off"),
            Some(BotCommand::ConfirmSmartHostsDisable)
        );
        assert_eq!(BotCommand::parse("/settings"), Some(BotCommand::Settings));
        assert_eq!(
            BotCommand::parse("/smart_hosts_on"),
            Some(BotCommand::SmartHostsEnable)
        );
        assert_eq!(
            BotCommand::parse("/smart_hosts_off"),
            Some(BotCommand::SmartHostsDisable)
        );
        assert_eq!(BotCommand::parse("/smartdns_on"), None);
        assert_eq!(BotCommand::parse("/smartdns_off"), None);
        assert_eq!(BotCommand::parse("/plugin_start extra"), None);
        assert_eq!(BotCommand::parse("plugin_start"), None);
    }

    #[test]
    fn broker_commands_are_a_fixed_allowlist() {
        assert_eq!(
            BotCommand::PluginStatus.broker_command(),
            Some("plugin.status")
        );
        assert_eq!(
            BotCommand::PluginStart.broker_command(),
            Some("plugin.start")
        );
        assert_eq!(BotCommand::PluginStop.broker_command(), None);
        assert_eq!(BotCommand::PluginRestart.broker_command(), None);
        assert_eq!(
            BotCommand::ConfirmPluginStop.broker_command(),
            Some("plugin.stop")
        );
        assert_eq!(
            BotCommand::ConfirmPluginRestart.broker_command(),
            Some("plugin.restart")
        );
        assert_eq!(
            BotCommand::ConfirmSmartHostsDisable.broker_command(),
            Some("settings.smart_hosts.disable")
        );
        assert_eq!(
            BotCommand::Settings.broker_command(),
            Some("settings.status")
        );
        assert_eq!(
            BotCommand::SmartHostsEnable.broker_command(),
            Some("settings.smart_hosts.enable")
        );
        assert_eq!(BotCommand::SmartHostsDisable.broker_command(), None);
        assert_eq!(BotCommand::Help.broker_command(), None);
    }

    #[test]
    fn update_is_durably_acknowledged_before_handler_to_prevent_replay() {
        let updates = vec![
            json!({"update_id": 41, "message": {"text": "/status"}}),
            json!({"update_id": 42, "message": {"text": "/plugin_restart"}}),
        ];
        let mut offset = Some(41);
        let mut handled = Vec::new();
        let mut persisted = Vec::new();

        let result = process_updates_with_persist(
            &updates,
            &mut offset,
            |update_id, _| {
                handled.push(update_id);
                if update_id == 42 {
                    return Err("temporary processing failure".into());
                }
                Ok(())
            },
            |next| {
                persisted.push(next);
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(handled, vec![41, 42]);
        assert_eq!(persisted, vec![42, 43]);
        assert_eq!(offset, Some(43));
    }

    #[test]
    fn successfully_handled_updates_advance_offset_in_order() {
        let updates = vec![
            json!({"update_id": 7, "message": {"text": "/help"}}),
            json!({"update_id": 8, "edited_message": {"text": "/status"}}),
        ];
        let mut offset = None;
        let mut handled = Vec::new();

        process_updates_with_persist(
            &updates,
            &mut offset,
            |update_id, _| {
                handled.push(update_id);
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap();

        assert_eq!(handled, vec![7]);
        assert_eq!(offset, Some(9));
    }

    #[test]
    fn persisted_offset_survives_restart_and_replayed_updates_are_skipped() {
        use std::fs;

        let path = std::env::temp_dir().join(format!(
            "doh-telegram-offset-{}-{}.state",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        persist_offset(&path, 10).unwrap();
        let mut offset = load_persisted_offset(&path).unwrap();
        assert_eq!(offset, Some(10));

        let updates = vec![
            json!({"update_id": 9, "message": {"text": "/plugin_restart"}}),
            json!({"update_id": 10, "message": {"text": "/status"}}),
        ];
        let mut handled = Vec::new();
        process_updates_with_persist(
            &updates,
            &mut offset,
            |update_id, _| {
                handled.push(update_id);
                Ok(())
            },
            |next| persist_offset(&path, next),
        )
        .unwrap();

        assert_eq!(handled, vec![10]);
        assert_eq!(offset, Some(11));
        assert_eq!(load_persisted_offset(&path).unwrap(), Some(11));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn confirmations_are_bound_to_user_chat_command_and_expiry() {
        let mut pending = HashMap::from([
            (
                (100_i64, BotCommand::PluginStop),
                PendingConfirmation {
                    command: BotCommand::PluginStop,
                    user_id: 7,
                    expires_at: 160,
                },
            ),
            (
                (100_i64, BotCommand::PluginRestart),
                PendingConfirmation {
                    command: BotCommand::PluginRestart,
                    user_id: 7,
                    expires_at: 160,
                },
            ),
            (
                (101_i64, BotCommand::SmartHostsDisable),
                PendingConfirmation {
                    command: BotCommand::SmartHostsDisable,
                    user_id: 8,
                    expires_at: 160,
                },
            ),
        ]);

        // A wrong user or chat cannot consume another confirmation.
        assert!(!consume_confirmation(
            &mut pending,
            100,
            8,
            BotCommand::ConfirmPluginStop,
            120
        ));
        assert!(!consume_confirmation(
            &mut pending,
            999,
            7,
            BotCommand::ConfirmPluginStop,
            120
        ));
        assert_eq!(pending.len(), 3);

        // A confirmation for one command cannot authorize a different command.
        assert!(!consume_confirmation(
            &mut pending,
            100,
            7,
            BotCommand::ConfirmSmartHostsDisable,
            120
        ));
        assert!(consume_confirmation(
            &mut pending,
            100,
            7,
            BotCommand::ConfirmPluginStop,
            160
        ));
        assert!(consume_confirmation(
            &mut pending,
            100,
            7,
            BotCommand::ConfirmPluginRestart,
            160
        ));
        assert!(!consume_confirmation(
            &mut pending,
            100,
            7,
            BotCommand::ConfirmPluginStop,
            160
        ));
        assert!(!consume_confirmation(
            &mut pending,
            101,
            8,
            BotCommand::ConfirmSmartHostsDisable,
            161
        ));
        assert!(pending.is_empty());
    }

    #[test]
    fn pending_confirmations_do_not_survive_a_bot_restart() {
        let pending_before_restart = HashMap::from([(
            (100_i64, BotCommand::PluginStop),
            PendingConfirmation {
                command: BotCommand::PluginStop,
                user_id: 7,
                expires_at: 160,
            },
        )]);
        assert_eq!(pending_before_restart.len(), 1);

        // Pending confirmations are intentionally in-memory only.
        let mut pending_after_restart = HashMap::new();
        assert!(!consume_confirmation(
            &mut pending_after_restart,
            100,
            7,
            BotCommand::ConfirmPluginStop,
            120
        ));
        assert_eq!(pending_before_restart.len(), 1);
    }

    #[test]
    fn stale_messages_are_rejected_and_state_changes_require_fresh_dates() {
        let now = 2_000_000_000_i64;
        assert!(message_is_stale(
            &json!({"date": now - MAX_MESSAGE_AGE_SECONDS - 1}),
            now
        ));
        assert!(!message_is_stale(
            &json!({"date": now - MAX_MESSAGE_AGE_SECONDS}),
            now
        ));
        assert!(!message_is_stale(&json!({"text": "/status"}), now));
        assert!(message_is_stale_for_state_change(
            &json!({"date": now - MAX_STATE_CHANGE_MESSAGE_AGE_SECONDS - 1}),
            now
        ));
        assert!(!message_is_stale_for_state_change(
            &json!({"date": now - MAX_STATE_CHANGE_MESSAGE_AGE_SECONDS}),
            now
        ));
        assert!(message_is_stale_for_state_change(
            &json!({"text": "/plugin_restart"}),
            now
        ));
    }

    #[test]
    fn allowlist_parses_positive_numeric_user_ids_and_deduplicates() {
        let ids = parse_allowed_user_ids("123, 456,123").unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&123));
        assert!(ids.contains(&456));
        assert!(!ids.contains(&789));
    }

    #[test]
    fn allowlist_rejects_empty_zero_and_non_numeric_values() {
        assert!(parse_allowed_user_ids("").is_err());
        assert!(parse_allowed_user_ids(" , ").is_err());
        assert!(parse_allowed_user_ids("0").is_err());
        assert!(parse_allowed_user_ids("123,not-a-number").is_err());
    }

    #[test]
    fn only_allowlisted_private_chats_are_authorized() {
        let allowlist = HashSet::from([123_u64]);
        let private = json!({"chat":{"type":"private","id":123},"from":{"id":123}});
        let group = json!({"chat":{"type":"group","id":-10},"from":{"id":123}});
        let unknown_user = json!({"chat":{"type":"private","id":456},"from":{"id":456}});

        assert_eq!(authorized_private_chat_id(&private, &allowlist), Some(123));
        assert_eq!(authorized_private_chat_id(&group, &allowlist), None);
        assert_eq!(authorized_private_chat_id(&unknown_user, &allowlist), None);
    }
}
