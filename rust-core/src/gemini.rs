//! Pinned Gemini API health check for a configured ActiveDoH upstream.
//!
//! The API hostname is resolved through the same candidate DoH endpoint being
//! checked; HTTPS then connects to that resolved address while retaining TLS SNI
//! and certificate validation for generativelanguage.googleapis.com.

use crate::active_doh_selector::Candidate;
use crate::config::{GeminiApi, Json, json_quote, parse_json_value};
use crate::doh_client::{self, MAX_HTTPS_RESPONSE};
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

const API_HOST: &str = "generativelanguage.googleapis.com";
const MAX_KEY_BYTES: usize = 8 * 1024;
const MAX_GEMINI_DOH_ENDPOINTS: usize = 4;
const MAX_GEMINI_API_ADDRESSES: usize = 4;
static NEXT_QUERY_ID: AtomicU32 = AtomicU32::new(0x4a21);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeminiProbeError {
    pub message: String,
    pub auth_or_quota: bool,
}

impl GeminiProbeError {
    fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            auth_or_quota: false,
        }
    }

    fn credential(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            auth_or_quota: true,
        }
    }
}

impl std::fmt::Display for GeminiProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn safe_data_root(data_dir: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(data_dir)
        .map_err(|error| format!("resolve plugin data directory: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("plugin data directory must be a real directory".into());
    }
    std::fs::canonicalize(data_dir)
        .map_err(|error| format!("resolve plugin data directory: {error}"))
}

fn read_api_key(data_dir: &Path, relative_path: &str) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let root = safe_data_root(data_dir)?;
    let path = Path::new(relative_path);
    if relative_path.trim().is_empty() || path.is_absolute() {
        return Err("key file path must be relative to plugin data directory".into());
    }

    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => relative.push(value),
            Component::CurDir => {}
            _ => return Err("key file path escapes plugin data directory".into()),
        }
    }
    if relative.as_os_str().is_empty() {
        return Err("key file path must name a file inside plugin data directory".into());
    }

    let parent_relative = relative.parent().unwrap_or_else(|| Path::new(""));
    let mut parent = root.clone();
    for component in parent_relative.components() {
        if let Component::Normal(value) = component {
            parent.push(value);
            let metadata = std::fs::symlink_metadata(&parent)
                .map_err(|error| format!("resolve key file directory: {error}"))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("key file parent must contain only real directories".into());
            }
        }
    }

    let target = root.join(&relative);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options
        .open(&target)
        .map_err(|error| format!("open key file: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat key file: {error}"))?;
    if !metadata.is_file() {
        return Err("key file must be a regular file".into());
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(
            "key file permissions must not grant group/other access (use 0600 or 0400)".into(),
        );
    }
    // SAFETY: getuid returns the current process real UID.
    let uid = unsafe { libc::getuid() };
    if metadata.uid() != uid && metadata.uid() != 0 {
        return Err("key file must be owned by the plugin user or root".into());
    }
    if metadata.len() > MAX_KEY_BYTES as u64 {
        return Err("key file exceeds 8 KiB".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_KEY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read key file: {error}"))?;
    if bytes.len() > MAX_KEY_BYTES {
        return Err("key file exceeds 8 KiB".into());
    }
    Ok(bytes)
}

fn build_dns_a_query(domain: &str) -> Result<Vec<u8>, String> {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return Err("invalid Gemini API hostname".into());
    }
    let id = NEXT_QUERY_ID.fetch_add(1, Ordering::Relaxed) as u16;
    let mut packet = Vec::with_capacity(domain.len() + 18);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0; 6]);
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err("invalid Gemini API hostname label".into());
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}

fn usable_gemini_ipv4(addresses: impl IntoIterator<Item = IpAddr>) -> Vec<Ipv4Addr> {
    addresses
        .into_iter()
        .filter_map(|address| match address {
            IpAddr::V4(value)
                if crate::active_doh_candidates::is_public_ip(IpAddr::V4(value)) =>
            {
                Some(value)
            }
            _ => None,
        })
        .take(MAX_GEMINI_API_ADDRESSES)
        .collect()
}

fn resolve_api_ipv4(
    candidate: &Candidate,
    deadline: std::time::Instant,
    shutdown: &AtomicBool,
) -> Result<Vec<Ipv4Addr>, GeminiProbeError> {
    let query = build_dns_a_query(API_HOST).map_err(GeminiProbeError::transient)?;
    let mut last_error = None;
    for endpoint in candidate
        .endpoint_probes
        .iter()
        .filter(|probe| probe.success)
        .take(MAX_GEMINI_DOH_ENDPOINTS)
    {
        if shutdown.load(Ordering::Acquire) {
            return Err(GeminiProbeError::transient(
                "Gemini probe cancelled by shutdown",
            ));
        }
        let Ok(ip) = endpoint.ip.parse::<IpAddr>() else {
            continue;
        };
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            last_error = Some("Gemini API DNS resolution timed out".into());
            break;
        }
        let response = match doh_client::send_dns_query_cancellable(
            &candidate.url,
            ip,
            &query,
            remaining,
            shutdown,
        ) {
            Ok(response) => response,
            Err(error) => {
                last_error = Some(format!(
                    "DoH resolution failed via {}: {error:?}",
                    endpoint.ip
                ));
                continue;
            }
        };
        match crate::bootstrap_resolver::parse_response(&query, &response, 1) {
            Ok(addresses) => {
                let values = usable_gemini_ipv4(addresses);
                if !values.is_empty() {
                    return Ok(values);
                }
                last_error = Some("Gemini API hostname returned no usable A records".into());
            }
            Err(error) => {
                last_error = Some(format!("Gemini API DNS answer was invalid: {error:?}"))
            }
        }
    }
    Err(GeminiProbeError::transient(last_error.unwrap_or_else(
        || "no healthy pinned DoH endpoint is available for Gemini API resolution".into(),
    )))
}

fn escaped_path_segment(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn request_body(config: &GeminiApi) -> String {
    format!(
        "{{\"contents\":[{{\"parts\":[{{\"text\":{}}}]}}],\"generationConfig\":{{\"maxOutputTokens\":{},\"temperature\":0}}}}",
        json_quote(&config.prompt),
        config.max_output_tokens,
    )
}

fn is_auth_or_quota_status(status: u16) -> bool {
    matches!(status, 401 | 403 | 429)
}

fn text_candidate(body: &[u8]) -> Result<String, String> {
    let text =
        std::str::from_utf8(body).map_err(|_| "Gemini API response is not UTF-8".to_string())?;
    let root =
        parse_json_value(text).map_err(|_| "Gemini API response is not valid JSON".to_string())?;
    let Json::Object(root) = root else {
        return Err("Gemini API response must be a JSON object".into());
    };
    let Some(Json::Array(candidates)) = root.get("candidates") else {
        return Err("Gemini API returned no text candidate".into());
    };
    let Some(Json::Object(candidate)) = candidates.first() else {
        return Err("Gemini API returned no text candidate".into());
    };
    let Some(Json::Object(content)) = candidate.get("content") else {
        return Err("Gemini API returned no text candidate".into());
    };
    let Some(Json::Array(parts)) = content.get("parts") else {
        return Err("Gemini API returned no text candidate".into());
    };
    let Some(Json::Object(part)) = parts.first() else {
        return Err("Gemini API returned no text candidate".into());
    };
    match part.get("text") {
        Some(Json::String(value)) if !value.trim().is_empty() => Ok(value.trim().to_owned()),
        _ => Err("Gemini API returned no text candidate".into()),
    }
}

pub fn probe_until(
    data_dir: &Path,
    config: &GeminiApi,
    candidate: &Candidate,
    timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<String, GeminiProbeError> {
    if shutdown.load(Ordering::Acquire) {
        return Err(GeminiProbeError::transient(
            "Gemini probe cancelled by shutdown",
        ));
    }
    if timeout.is_zero() {
        return Err(GeminiProbeError::transient("Gemini API timeout is zero"));
    }
    let key_bytes = read_api_key(data_dir, &config.key_file).map_err(|error| {
        GeminiProbeError::credential(format!("read Gemini API key file: {error}"))
    })?;
    let key = String::from_utf8(key_bytes)
        .map_err(|_| GeminiProbeError::credential("Gemini API key file is not UTF-8"))?;
    let key = key.trim();
    if key.is_empty() {
        return Err(GeminiProbeError::credential("Gemini API key is empty"));
    }
    if key.len() > MAX_KEY_BYTES || key.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(GeminiProbeError::credential(
            "Gemini API key contains invalid characters",
        ));
    }

    let deadline = std::time::Instant::now() + timeout;
    let addresses = resolve_api_ipv4(candidate, deadline, shutdown)?;
    let endpoint = format!(
        "https://{API_HOST}/v1beta/models/{}:generateContent",
        escaped_path_segment(&config.model),
    );
    let body = request_body(config);
    let mut last_error = None;
    for address in addresses {
        if shutdown.load(Ordering::Acquire) {
            return Err(GeminiProbeError::transient(
                "Gemini probe cancelled by shutdown",
            ));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            last_error = Some(GeminiProbeError::transient("Gemini API probe timed out"));
            break;
        }
        let response = match doh_client::send_pinned_https_post_cancellable(
            &endpoint,
            API_HOST,
            IpAddr::V4(address),
            remaining,
            &[("x-goog-api-key", key)],
            body.as_bytes(),
            MAX_HTTPS_RESPONSE,
            shutdown,
        ) {
            Ok(response) => response,
            Err(error) => {
                last_error = Some(GeminiProbeError::transient(format!(
                    "Gemini API HTTPS request failed: {error:?}"
                )));
                continue;
            }
        };
        if response.status != 200 {
            let exempt = is_auth_or_quota_status(response.status);
            return Err(if exempt {
                GeminiProbeError::credential(format!("Gemini API HTTP {}", response.status))
            } else {
                GeminiProbeError::transient(format!("Gemini API HTTP {}", response.status))
            });
        }
        return text_candidate(&response.body).map_err(GeminiProbeError::transient);
    }
    Err(last_error
        .unwrap_or_else(|| GeminiProbeError::transient("Gemini API returned no usable address")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeminiApi;
    use crate::doh_client::DohError;

    fn config() -> GeminiApi {
        GeminiApi {
            enabled: true,
            required_for_group: true,
            group_id: "google".into(),
            model: "gemini-3.8-flash".into(),
            interval_seconds: 1800,
            key_file: "gemini_api_key".into(),
            prompt: "Reply with exactly OK.".into(),
            max_output_tokens: 8,
        }
    }

    #[test]
    fn builds_dns_a_query_for_the_generative_language_api() {
        let query = build_dns_a_query(API_HOST).unwrap();
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert_eq!(
            u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]),
            1
        );
        assert_eq!(
            u16::from_be_bytes([query[query.len() - 2], query[query.len() - 1]]),
            1
        );
    }

    #[test]
    fn escapes_model_path_segment_and_builds_a_bounded_generation_request() {
        let mut config = config();
        config.model = "models/gemini-flash".into();
        assert_eq!(escaped_path_segment(&config.model), "models%2Fgemini-flash");
        let body = request_body(&config);
        assert!(body.contains("\"maxOutputTokens\":8"));
        assert!(body.contains("\"temperature\":0"));
        assert!(body.contains("\"text\":\"Reply with exactly OK.\""));
    }

    #[test]
    fn parses_first_candidate_text_and_rejects_empty_or_malformed_responses() {
        let response = br#"{"candidates":[{"content":{"parts":[{"text":"  OK  "}]}}]}"#;
        assert_eq!(text_candidate(response).unwrap(), "OK");
        assert!(text_candidate(br#"{"candidates":[]}"#).is_err());
        assert!(
            text_candidate(br#"{"candidates":[{"content":{"parts":[{"text":"  "}]}}]}"#).is_err()
        );
        assert!(text_candidate(b"{").is_err());
    }

    #[test]
    fn gemini_api_resolution_filters_and_caps_public_ipv4_addresses() {
        let addresses = [
            "10.0.0.1",
            "142.250.72.138",
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "208.67.222.222",
            "192.0.2.1",
        ]
        .into_iter()
        .map(|raw| raw.parse::<IpAddr>().unwrap());
        let usable = usable_gemini_ipv4(addresses);
        assert_eq!(usable.len(), MAX_GEMINI_API_ADDRESSES);
        assert!(usable.contains(&"142.250.72.138".parse().unwrap()));
        assert!(!usable.contains(&"10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn gemini_api_resolution_rejects_non_public_ipv4_addresses() {
        for raw in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert!(
                !crate::active_doh_candidates::is_public_ip(ip),
                "unexpected public Gemini API address: {raw}"
            );
        }
        assert!(crate::active_doh_candidates::is_public_ip(
            "142.250.72.138".parse().unwrap()
        ));
    }

    #[test]
    fn only_auth_and_quota_http_statuses_are_exempt_from_health_failures() {
        assert!(!is_auth_or_quota_status(400));
        assert!(is_auth_or_quota_status(401));
        assert!(is_auth_or_quota_status(403));
        assert!(is_auth_or_quota_status(429));
        assert!(!is_auth_or_quota_status(500));
        assert!(GeminiProbeError::credential("read Gemini API key file: denied").auth_or_quota);
        assert!(!GeminiProbeError::transient("Gemini API HTTPS request failed").auth_or_quota);
    }

    #[test]
    fn rejects_missing_key_file_and_symlinked_key_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("gemini-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("gemini_api_key");
        std::fs::write(&key, "secret").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_api_key(&dir, "gemini_api_key").unwrap(), b"secret");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            read_api_key(&dir, "gemini_api_key")
                .unwrap_err()
                .contains("permissions")
        );
        std::fs::remove_file(&key).unwrap();
        let outside = dir.with_extension("outside");
        std::fs::write(&outside, "secret").unwrap();
        symlink(&outside, &key).unwrap();
        assert!(read_api_key(&dir, "gemini_api_key").is_err());
        std::fs::remove_file(&key).unwrap();
        std::fs::remove_file(outside).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_key_paths_that_escape_data_directory() {
        let dir = std::env::temp_dir().join(format!("gemini-key-path-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        assert!(read_api_key(&dir, "../outside").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_invalid_gemini_endpoint_host_before_network_io() {
        let error = doh_client::send_pinned_https_post(
            "https://example.com/v1beta/models/test:generateContent",
            API_HOST,
            "1.1.1.1".parse().unwrap(),
            Duration::from_secs(1),
            &[("x-goog-api-key", "test")],
            b"{}",
            MAX_HTTPS_RESPONSE,
        )
        .unwrap_err();
        assert_eq!(error, DohError::InvalidEndpoint);
    }
}
