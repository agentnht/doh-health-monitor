//! Strict, dependency-free JSON configuration decoding and validation.
//! The schema intentionally mirrors the production Go Config contract.
use crate::config_sources::{
    DoHProvider, HealthCheck, LocalHost, parse_health_checks, parse_local_hosts,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHE_BYTES: usize = 256 * 1024 * 1024;
const MAX_BOOTSTRAP_RESOLVERS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthConfig {
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub failure_threshold: u64,
    pub success_threshold: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    pub enabled: bool,
    pub min_ttl_seconds: u64,
    pub max_ttl_seconds: u64,
    pub negative_ttl_seconds: u64,
    pub stale_ttl_seconds: u64,
    pub max_entries: usize,
    pub max_bytes: usize,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub bootstrap_ips: Vec<IpAddr>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub id: String,
    pub upstreams: Vec<String>,
    pub checks: Vec<HealthCheck>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeminiApi {
    pub enabled: bool,
    pub required_for_group: bool,
    pub group_id: String,
    pub model: String,
    pub interval_seconds: u64,
    pub key_file: String,
    pub prompt: String,
    pub max_output_tokens: u64,
}
pub(crate) fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn json_string_array(values: &[String]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| json_quote(value))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
fn json_number_array(values: &[u16]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub config_generation: String,
    pub local_hosts: BTreeMap<String, LocalHost>,
    pub smart_hosts_enabled: bool,
    pub smart_hosts_source_url: String,
    pub smart_hosts_source_mode: String,
    pub smart_hosts_source_poll_interval_minutes: u64,
    pub ipv6_enabled: bool,
    pub initialized: bool,
    pub dns_listen_udp: Option<SocketAddr>,
    pub dns_listen_tcp: Option<SocketAddr>,
    pub http_listen: SocketAddr,
    pub reload_interval_seconds: u64,
    pub dns_query_timeout_seconds: u64,
    pub doh_timeout_seconds: u64,
    pub dns_max_concurrent: usize,
    pub health: HealthConfig,
    pub cache: CacheConfig,
    pub upstreams: Vec<Upstream>,
    pub bootstrap_resolvers: Vec<IpAddr>,
    pub quad_doh_url: String,
    pub quad_doh_timeout_seconds: u64,
    pub quad_doh_bootstrap_resolvers: Vec<IpAddr>,
    pub groups: Vec<Group>,
    pub gemini_api: GeminiApi,
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}
struct JsonParser<'a> {
    b: &'a [u8],
    p: usize,
}
pub(crate) fn parse_json_value(text: &str) -> Result<Json, String> {
    JsonParser::new(text).parse()
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            p: 0,
        }
    }
    fn ws(&mut self) {
        while self.p < self.b.len() && self.b[self.p].is_ascii_whitespace() {
            self.p += 1;
        }
    }
    fn parse(mut self) -> Result<Json, String> {
        let v = self.value()?;
        self.ws();
        if self.p != self.b.len() {
            return Err("trailing data after JSON value".into());
        }
        Ok(v)
    }
    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.b.get(self.p).copied() {
            Some(b'n') => {
                self.word(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.word(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.word(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(format!("invalid JSON value at byte {}", self.p)),
        }
    }
    fn word(&mut self, w: &[u8]) -> Result<(), String> {
        if self.b.get(self.p..self.p + w.len()) == Some(w) {
            self.p += w.len();
            Ok(())
        } else {
            Err(format!("invalid token at byte {}", self.p))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.p += 1;
        let mut out = String::new();
        while self.p < self.b.len() {
            let c = self.b[self.p];
            self.p += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or("unfinished JSON escape")?;
                    self.p += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let scalar = if (0xd800..=0xdbff).contains(&u) {
                                if self.b.get(self.p..self.p + 2) != Some(b"\\u") {
                                    return Err("unpaired high surrogate".into());
                                }
                                self.p += 2;
                                let lo = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&lo) {
                                    return Err("invalid low surrogate".into());
                                }
                                0x10000 + (((u - 0xd800) as u32) << 10) + (lo - 0xdc00) as u32
                            } else if (0xdc00..=0xdfff).contains(&u) {
                                return Err("unpaired low surrogate".into());
                            } else {
                                u as u32
                            };
                            out.push(char::from_u32(scalar).ok_or("invalid Unicode scalar")?);
                        }
                        _ => return Err("invalid JSON escape".into()),
                    }
                }
                0..=0x1f => return Err("control byte in JSON string".into()),
                _ => {
                    let start = self.p - 1;
                    let tail = std::str::from_utf8(&self.b[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    let ch = tail.chars().next().ok_or("invalid UTF-8")?;
                    out.push(ch);
                    self.p = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".into())
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let s = self
            .b
            .get(self.p..self.p + 4)
            .ok_or("short Unicode escape")?;
        let mut n = 0u16;
        for c in s {
            n = n.checked_mul(16).ok_or("bad Unicode escape")?
                + match c {
                    b'0'..=b'9' => (c - b'0') as u16,
                    b'a'..=b'f' => (c - b'a' + 10) as u16,
                    b'A'..=b'F' => (c - b'A' + 10) as u16,
                    _ => return Err("bad Unicode escape".into()),
                };
        }
        self.p += 4;
        Ok(n)
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.p;
        if self.b[self.p] == b'-' {
            self.p += 1;
        }
        if self.b.get(self.p) == Some(&b'0') {
            self.p += 1;
        } else {
            let before = self.p;
            while self.b.get(self.p).is_some_and(u8::is_ascii_digit) {
                self.p += 1;
            }
            if before == self.p {
                return Err("invalid JSON number".into());
            }
        }
        if matches!(self.b.get(self.p), Some(b'.' | b'e' | b'E')) {
            return Err("configuration numbers must be integers".into());
        }
        let n = std::str::from_utf8(&self.b[start..self.p])
            .unwrap()
            .parse::<i64>()
            .map_err(|_| "integer out of range")?;
        Ok(Json::Number(n))
    }
    fn array(&mut self) -> Result<Json, String> {
        self.p += 1;
        let mut a = Vec::new();
        self.ws();
        if self.b.get(self.p) == Some(&b']') {
            self.p += 1;
            return Ok(Json::Array(a));
        }
        loop {
            a.push(self.value()?);
            self.ws();
            match self.b.get(self.p) {
                Some(b',') => self.p += 1,
                Some(b']') => {
                    self.p += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.p)),
            }
        }
        Ok(Json::Array(a))
    }
    fn object(&mut self) -> Result<Json, String> {
        self.p += 1;
        let mut o = BTreeMap::new();
        self.ws();
        if self.b.get(self.p) == Some(&b'}') {
            self.p += 1;
            return Ok(Json::Object(o));
        }
        loop {
            self.ws();
            if self.b.get(self.p) != Some(&b'"') {
                return Err("object key must be a string".into());
            }
            let k = self.string()?;
            self.ws();
            if self.b.get(self.p) != Some(&b':') {
                return Err("expected ':' after object key".into());
            }
            self.p += 1;
            let v = self.value()?;
            if o.insert(k.clone(), v).is_some() {
                return Err(format!("duplicate JSON key {k:?}"));
            }
            self.ws();
            match self.b.get(self.p) {
                Some(b',') => self.p += 1,
                Some(b'}') => {
                    self.p += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.p)),
            }
        }
        Ok(Json::Object(o))
    }
}
pub fn json_string_field(data: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let Json::Object(object) = JsonParser::new(text).parse().ok()? else {
        return None;
    };
    match object.get(key) {
        Some(Json::String(value)) => Some(value.clone()),
        _ => None,
    }
}
fn obj(v: Json) -> Result<BTreeMap<String, Json>, String> {
    if let Json::Object(x) = v {
        Ok(x)
    } else {
        Err("expected JSON object".into())
    }
}
fn take(o: &mut BTreeMap<String, Json>, k: &str) -> Option<Json> {
    o.remove(k)
}
fn string(v: Option<Json>, d: &str) -> Result<String, String> {
    match v {
        None | Some(Json::Null) => Ok(d.into()),
        Some(Json::String(s)) => Ok(s),
        _ => Err("expected string".into()),
    }
}
fn boolean(v: Option<Json>, d: bool) -> Result<bool, String> {
    match v {
        None | Some(Json::Null) => Ok(d),
        Some(Json::Bool(b)) => Ok(b),
        _ => Err("expected boolean".into()),
    }
}
fn integer(v: Option<Json>, d: i64) -> Result<i64, String> {
    let n = match v {
        None | Some(Json::Null) => d,
        Some(Json::Number(n)) => n,
        _ => return Err("expected integer".into()),
    };
    if n < 0 {
        Err("integer must not be negative".into())
    } else {
        Ok(n)
    }
}
fn strings(v: Option<Json>) -> Result<Vec<String>, String> {
    match v {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Array(a)) => a
            .into_iter()
            .map(|x| {
                if let Json::String(s) = x {
                    Ok(s)
                } else {
                    Err("expected string array".into())
                }
            })
            .collect(),
        _ => Err("expected array".into()),
    }
}
fn ensure_empty(o: BTreeMap<String, Json>, context: &str) -> Result<(), String> {
    if let Some(k) = o.keys().next() {
        Err(format!("unknown field {k:?} in {context}"))
    } else {
        Ok(())
    }
}
fn ip_list(v: Option<Json>, default: &[&str]) -> Result<Vec<IpAddr>, String> {
    let raw = match v {
        None => default.iter().map(|s| s.to_string()).collect(),
        Some(v) => strings(Some(v))?,
    };
    raw.into_iter()
        .map(|s| s.parse().map_err(|_| format!("invalid IP address {s:?}")))
        .collect()
}
fn parse_health(raw: &str) -> Result<Vec<HealthCheck>, String> {
    parse_health_checks(raw).map_err(|e| e.to_string())
}
impl Config {
    pub fn load_directory(data_dir: &Path) -> Result<(Self, BTreeMap<String, String>), String> {
        let (config, urls) = Self::load_directory_unpersisted(data_dir)?;
        Self::persist_snapshot(data_dir, &config)?;
        Ok((config, urls))
    }
    pub fn load_directory_unpersisted(
        data_dir: &Path,
    ) -> Result<(Self, BTreeMap<String, String>), String> {
        crate::config_sources::initialize_files(data_dir)?;
        let config_path = data_dir.join("config.json");
        let raw = crate::config_sources::read_regular_text(&config_path, MAX_CONFIG_BYTES)?;
        let base = Self::from_json(&raw)?;
        let sources = crate::config_sources::read_sources(data_dir)?;
        base.apply_sources(&sources.providers, sources.checks, sources.local_hosts)
    }
    pub fn persist_snapshot(data_dir: &Path, config: &Self) -> Result<(), String> {
        crate::config_sources::atomic_replace_regular_file(
            &data_dir.join("config.json"),
            config.to_json_pretty().as_bytes(),
        )
    }
    pub fn from_json(data: &str) -> Result<Self, String> {
        if data.len() > MAX_CONFIG_BYTES {
            return Err("config.json exceeds 2 MiB".into());
        }
        let mut root = obj(JsonParser::new(data).parse()?)?;
        let config_generation = string(take(&mut root, "config_generation"), "1")?;
        let local_hosts = match take(&mut root, "local_hosts") {
            None | Some(Json::Null) => BTreeMap::new(),
            Some(v) => {
                let o = obj(v)?;
                let mut raw = String::new();
                for (h, v) in o {
                    if h.contains(';') || h.contains('\n') || h.contains('\r') {
                        return Err(format!("invalid local_hosts hostname {h:?}"));
                    }
                    let mut x = obj(v)?;
                    let v4 = strings(take(&mut x, "ipv4"))?;
                    let v6 = strings(take(&mut x, "ipv6"))?;
                    ensure_empty(x, "local_hosts entry")?;
                    let entry = LocalHost { ipv4: v4, ipv6: v6 };
                    raw.push_str(&format!(
                        "{h};{};{}\n",
                        entry.ipv4.join(","),
                        entry.ipv6.join(",")
                    ));
                }
                parse_local_hosts(&raw).map_err(|e| e.to_string())?
            }
        };
        // SmartDNS and ActiveDoH are now one mandatory subsystem. A legacy
        // false value cannot be honoured; reject it instead of silently enabling
        // DNS routing and deleting the user's previous setting on the next save.
        let legacy_smartdns_enabled = boolean(take(&mut root, "smartdns_enabled"), true)?;
        if !legacy_smartdns_enabled {
            return Err(
                "smartdns_enabled=false is no longer supported: SmartDNS is mandatory; remove the legacy key only after reviewing the new DNS routing behaviour"
                    .into(),
            );
        }
        let smart_hosts_enabled = boolean(take(&mut root, "smart_hosts_enabled"), false)?;
        let smart_hosts_source_url_value = take(&mut root, "smart_hosts_source_url");
        let smart_hosts_source_url_was_provided = smart_hosts_source_url_value.is_some();
        let mut smart_hosts_source_url = string(smart_hosts_source_url_value, "")?;
        smart_hosts_source_url = smart_hosts_source_url.trim().to_owned();
        if !smart_hosts_source_url_was_provided {
            smart_hosts_source_url = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts".into();
        }
        let mut smart_hosts_source_mode = string(take(&mut root, "smart_hosts_source_mode"), "")?;
        smart_hosts_source_mode = smart_hosts_source_mode.trim().to_ascii_lowercase();
        if smart_hosts_source_mode.is_empty() {
            smart_hosts_source_mode = "multi-source".into();
        }
        let mut smart_hosts_source_poll_interval_minutes = integer(
            take(&mut root, "smart_hosts_source_poll_interval_minutes"),
            0,
        )? as u64;
        if smart_hosts_source_poll_interval_minutes == 0 {
            smart_hosts_source_poll_interval_minutes = 60;
        }
        let ipv6_enabled = boolean(take(&mut root, "ipv6_enabled"), false)?;
        let initialized_explicit = take(&mut root, "initialized")
            .map(|value| boolean(Some(value), false))
            .transpose()?;
        let listen = |v: Option<Json>, field: &str| -> Result<Option<SocketAddr>, String> {
            match v {
                None | Some(Json::Null) => Ok(None),
                Some(Json::String(s)) if s.trim().is_empty() => Ok(None),
                Some(Json::String(s)) => {
                    let a: SocketAddr = s
                        .parse()
                        .map_err(|_| format!("{field} must be an IP:port socket address: {s}"))?;
                    if !a.ip().is_loopback() || a.port() == 0 {
                        return Err(format!("{field} must use a loopback IP and port 1..65535"));
                    }
                    Ok(Some(a))
                }
                _ => Err(format!("{field} must be a string or null")),
            }
        };
        let dns_listen_udp = listen(take(&mut root, "dns_listen_udp"), "dns_listen_udp")?;
        let dns_listen_tcp = listen(take(&mut root, "dns_listen_tcp"), "dns_listen_tcp")?;
        let initialized = initialized_explicit.unwrap_or_else(|| {
            config_generation == "1" && dns_listen_udp.is_some() && dns_listen_tcp.is_some()
        });
        let http_listen = listen(take(&mut root, "http_listen"), "http_listen")?
            .ok_or("http_listen is required")?;
        match (initialized, dns_listen_udp, dns_listen_tcp) {
            (false, None, None) => {}
            (true, Some(udp), Some(tcp)) if udp == tcp => {}
            (false, _, _) => {
                return Err("DNS listeners must remain unset until DHM initialization".into());
            }
            (true, Some(_), Some(_)) => {
                return Err(
                    "DNS UDP and TCP listeners must use the same loopback address and port".into(),
                );
            }
            (true, _, _) => {
                return Err(
                    "initialized plugin requires both dns_listen_udp and dns_listen_tcp".into(),
                );
            }
        }
        if dns_listen_tcp == Some(http_listen) {
            return Err("DNS TCP and HTTP listeners must use different socket addresses".into());
        }
        let reload_interval_seconds =
            integer(take(&mut root, "reload_interval_seconds"), 0)? as u64;
        let dns_query_timeout_seconds =
            integer(take(&mut root, "dns_query_timeout_seconds"), 0)? as u64;
        let doh_timeout_seconds = integer(take(&mut root, "doh_timeout_seconds"), 0)? as u64;
        let dns_max_concurrent = integer(take(&mut root, "dns_max_concurrent"), 0)? as usize;
        let health = match take(&mut root, "health") {
            None => HealthConfig {
                interval_seconds: 0,
                timeout_seconds: 0,
                failure_threshold: 0,
                success_threshold: 0,
            },
            Some(v) => {
                let mut o = obj(v)?;
                let c = HealthConfig {
                    interval_seconds: integer(take(&mut o, "interval_seconds"), 0)? as u64,
                    timeout_seconds: integer(take(&mut o, "timeout_seconds"), 0)? as u64,
                    failure_threshold: integer(take(&mut o, "failure_threshold"), 0)? as u64,
                    success_threshold: integer(take(&mut o, "success_threshold"), 0)? as u64,
                };
                ensure_empty(o, "health")?;
                c
            }
        };
        let cache = match take(&mut root, "cache") {
            None => CacheConfig {
                enabled: false,
                min_ttl_seconds: 0,
                max_ttl_seconds: 0,
                negative_ttl_seconds: 0,
                stale_ttl_seconds: 0,
                max_entries: 0,
                max_bytes: 0,
            },
            Some(v) => {
                let mut o = obj(v)?;
                let c = CacheConfig {
                    enabled: boolean(take(&mut o, "enabled"), false)?,
                    min_ttl_seconds: integer(take(&mut o, "min_ttl_seconds"), 0)? as u64,
                    max_ttl_seconds: integer(take(&mut o, "max_ttl_seconds"), 0)? as u64,
                    negative_ttl_seconds: integer(take(&mut o, "negative_ttl_seconds"), 0)? as u64,
                    stale_ttl_seconds: integer(take(&mut o, "stale_ttl_seconds"), 0)? as u64,
                    max_entries: integer(take(&mut o, "max_entries"), 0)? as usize,
                    max_bytes: integer(take(&mut o, "max_bytes"), 0)? as usize,
                };
                ensure_empty(o, "cache")?;
                c
            }
        };
        let bootstrap_resolvers = ip_list(take(&mut root, "bootstrap_resolvers"), &[])?;
        let quad_doh_url = string(
            take(&mut root, "quad_doh_url"),
            "https://dns.quad9.net/dns-query",
        )?
        .trim()
        .to_owned();
        let quad_doh_timeout_seconds =
            integer(take(&mut root, "quad_doh_timeout_seconds"), 10)? as u64;
        let quad_doh_bootstrap_resolvers = ip_list(
            take(&mut root, "quad_doh_bootstrap_resolvers"),
            &["9.9.9.9", "149.112.112.112"],
        )?;
        let upstreams = match take(&mut root, "upstreams") {
            None | Some(Json::Null) => Vec::new(),
            Some(v) => {
                let Json::Array(a) = v else {
                    return Err("upstreams must be an array".into());
                };
                let mut out = Vec::new();
                for v in a {
                    let mut o = obj(v)?;
                    let id = string(take(&mut o, "id"), "")?;
                    let name = string(take(&mut o, "name"), "")?;
                    let kind = string(take(&mut o, "type"), "")?;
                    let bootstrap_ips = ip_list(take(&mut o, "bootstrap_ips"), &[])?;
                    ensure_empty(o, "upstream")?;
                    out.push(Upstream {
                        id,
                        name,
                        kind,
                        bootstrap_ips,
                    });
                }
                out
            }
        };
        let groups = match take(&mut root, "groups") {
            None | Some(Json::Null) => Vec::new(),
            Some(v) => {
                let Json::Array(a) = v else {
                    return Err("groups must be an array".into());
                };
                let mut out = Vec::new();
                for v in a {
                    let mut o = obj(v)?;
                    let id = string(take(&mut o, "id"), "")?;
                    let upstreams = strings(take(&mut o, "upstreams"))?;
                    let checks = match take(&mut o, "checks") {
                        None | Some(Json::Null) => Vec::new(),
                        Some(Json::Array(items)) => {
                            let mut c = Vec::new();
                            for item in items {
                                let mut q = obj(item)?;
                                let domain = string(take(&mut q, "domain"), "")?;
                                let qtypes = match take(&mut q, "qtypes") {
                                    None | Some(Json::Null) => Vec::new(),
                                    Some(Json::Array(v)) => v
                                        .into_iter()
                                        .map(|x| {
                                            if let Json::Number(n) = x {
                                                u16::try_from(n)
                                                    .map_err(|_| "qtype out of range".to_string())
                                            } else {
                                                Err("qtype must be integer".into())
                                            }
                                        })
                                        .collect::<Result<Vec<_>, _>>()?,
                                    _ => return Err("qtypes must be array".into()),
                                };
                                let required = boolean(take(&mut q, "required"), false)?;
                                let http_url = string(take(&mut q, "http_url"), "")?;
                                let expected_status = match take(&mut q, "expected_status") {
                                    None | Some(Json::Null) => Vec::new(),
                                    Some(Json::Array(v)) => v
                                        .into_iter()
                                        .map(|x| {
                                            if let Json::Number(n) = x {
                                                u16::try_from(n).map_err(|_| {
                                                    "HTTP status out of range".to_string()
                                                })
                                            } else {
                                                Err("HTTP status must be integer".into())
                                            }
                                        })
                                        .collect::<Result<Vec<_>, _>>()?,
                                    _ => return Err("expected_status must be array".into()),
                                };
                                let verify_oidc = boolean(take(&mut q, "verify_oidc"), false)?;
                                ensure_empty(q, "health check")?;
                                c.push(HealthCheck {
                                    domain,
                                    qtypes,
                                    required,
                                    http_url: (!http_url.is_empty()).then_some(http_url),
                                    expected_status,
                                    verify_oidc,
                                });
                            }
                            c
                        }
                        _ => return Err("checks must be array".into()),
                    };
                    ensure_empty(o, "group")?;
                    out.push(Group {
                        id,
                        upstreams,
                        checks,
                    });
                }
                out
            }
        };
        let gemini_api = match take(&mut root, "gemini_api") {
            None => GeminiApi {
                enabled: false,
                required_for_group: false,
                group_id: "".into(),
                model: "".into(),
                interval_seconds: 0,
                key_file: "".into(),
                prompt: "".into(),
                max_output_tokens: 0,
            },
            Some(v) => {
                let mut o = obj(v)?;
                let c = GeminiApi {
                    enabled: boolean(take(&mut o, "enabled"), false)?,
                    required_for_group: boolean(take(&mut o, "required_for_group"), false)?,
                    group_id: string(take(&mut o, "group_id"), "")?,
                    model: string(take(&mut o, "model"), "")?,
                    interval_seconds: integer(take(&mut o, "interval_seconds"), 0)? as u64,
                    key_file: string(take(&mut o, "key_file"), "")?,
                    prompt: string(take(&mut o, "prompt"), "")?,
                    max_output_tokens: integer(take(&mut o, "max_output_tokens"), 0)? as u64,
                };
                ensure_empty(o, "gemini_api")?;
                c
            }
        };
        ensure_empty(root, "config")?;
        let c = Self {
            config_generation,
            local_hosts,
            smart_hosts_enabled,
            smart_hosts_source_url,
            smart_hosts_source_mode,
            smart_hosts_source_poll_interval_minutes,
            ipv6_enabled,
            initialized,
            dns_listen_udp,
            dns_listen_tcp,
            http_listen,
            reload_interval_seconds,
            dns_query_timeout_seconds,
            doh_timeout_seconds,
            dns_max_concurrent,
            health,
            cache,
            upstreams,
            bootstrap_resolvers,
            quad_doh_url,
            quad_doh_timeout_seconds,
            quad_doh_bootstrap_resolvers,
            groups,
            gemini_api,
        };
        c.validate()?;
        Ok(c)
    }
    pub fn default_config() -> Self {
        let upstreams = ["geohide-eu", "dagami", "bezmezhau", "zapret", "pereval"]
            .into_iter()
            .map(|id| Upstream {
                id: id.into(),
                name: match id {
                    "geohide-eu" => "GeoHide EU",
                    "dagami" => "Dagami",
                    "bezmezhau" => "Bezmezhau",
                    "zapret" => "Zapret",
                    "pereval" => "Pereval",
                    _ => id,
                }
                .into(),
                kind: String::new(),
                bootstrap_ips: Vec::new(),
            })
            .collect::<Vec<_>>();
        let checks = parse_health(include_str!("../../defaults/tst-domen.txt"))
            .expect("embedded health checks are valid");
        Self{config_generation:"1.1".into(),local_hosts:BTreeMap::new(),smart_hosts_enabled:false,smart_hosts_source_url:"https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts".into(),smart_hosts_source_mode:"multi-source".into(),smart_hosts_source_poll_interval_minutes:60,ipv6_enabled:false,initialized:false,dns_listen_udp:None,dns_listen_tcp:None,http_listen:"127.0.0.1:18765".parse().unwrap(),reload_interval_seconds:5,dns_query_timeout_seconds:15,doh_timeout_seconds:10,dns_max_concurrent:256,health:HealthConfig{interval_seconds:1500,timeout_seconds:5,failure_threshold:1,success_threshold:1},cache:CacheConfig{enabled:true,min_ttl_seconds:5,max_ttl_seconds:300,negative_ttl_seconds:15,stale_ttl_seconds:1800,max_entries:8192,max_bytes:8<<20},upstreams:upstreams.clone(),bootstrap_resolvers:vec!["1.1.1.1".parse().unwrap(),"8.8.8.8".parse().unwrap()],quad_doh_url:"https://dns.quad9.net/dns-query".into(),quad_doh_timeout_seconds:10,quad_doh_bootstrap_resolvers:vec!["9.9.9.9".parse().unwrap(),"149.112.112.112".parse().unwrap()],groups:vec![Group{id:"google".into(),upstreams:upstreams.iter().map(|u|u.id.clone()).collect(),checks}],gemini_api:GeminiApi{enabled:false,required_for_group:false,group_id:"google".into(),model:"gemini-3.8-flash".into(),interval_seconds:1800,key_file:"gemini_api_key".into(),prompt:"Reply with exactly OK.".into(),max_output_tokens:8}}
    }
    pub fn to_json_pretty(&self) -> String {
        let local_hosts = self
            .local_hosts
            .iter()
            .map(|(host, entry)| {
                format!(
                    "{}: {{\"ipv4\":{},\"ipv6\":{}}}",
                    json_quote(host),
                    json_string_array(&entry.ipv4),
                    json_string_array(&entry.ipv6)
                )
            })
            .collect::<Vec<_>>()
            .join(",\n");
        let upstreams = self
            .upstreams
            .iter()
            .map(|u| {
                format!(
                    "{{\"id\":{},\"name\":{},\"type\":{},\"bootstrap_ips\":{}}}",
                    json_quote(&u.id),
                    json_quote(&u.name),
                    json_quote(&u.kind),
                    json_string_array(
                        &u.bootstrap_ips
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                    )
                )
            })
            .collect::<Vec<_>>()
            .join(",\n");
        let groups=self.groups.iter().map(|g|{
   let checks=g.checks.iter().map(|c|format!(
    "{{\"domain\":{},\"qtypes\":{},\"required\":{},\"http_url\":{},\"expected_status\":{},\"verify_oidc\":{}}}",
    json_quote(&c.domain),json_number_array(&c.qtypes),c.required,
    c.http_url.as_ref().map(|v|json_quote(v)).unwrap_or_else(||"null".into()),
    json_number_array(&c.expected_status),c.verify_oidc
   )).collect::<Vec<_>>().join(",\n");
   format!("{{\"id\":{},\"upstreams\":{},\"checks\":[{}]}}",json_quote(&g.id),json_string_array(&g.upstreams),checks)
  }).collect::<Vec<_>>().join(",\n");
        let health = format!(
            "{{\"interval_seconds\":{},\"timeout_seconds\":{},\"failure_threshold\":{},\"success_threshold\":{}}}",
            self.health.interval_seconds,
            self.health.timeout_seconds,
            self.health.failure_threshold,
            self.health.success_threshold
        );
        let cache = format!(
            "{{\"enabled\":{},\"min_ttl_seconds\":{},\"max_ttl_seconds\":{},\"negative_ttl_seconds\":{},\"stale_ttl_seconds\":{},\"max_entries\":{},\"max_bytes\":{}}}",
            self.cache.enabled,
            self.cache.min_ttl_seconds,
            self.cache.max_ttl_seconds,
            self.cache.negative_ttl_seconds,
            self.cache.stale_ttl_seconds,
            self.cache.max_entries,
            self.cache.max_bytes
        );
        let gemini = format!(
            "{{\"enabled\":{},\"required_for_group\":{},\"group_id\":{},\"model\":{},\"interval_seconds\":{},\"key_file\":{},\"prompt\":{},\"max_output_tokens\":{}}}",
            self.gemini_api.enabled,
            self.gemini_api.required_for_group,
            json_quote(&self.gemini_api.group_id),
            json_quote(&self.gemini_api.model),
            self.gemini_api.interval_seconds,
            json_quote(&self.gemini_api.key_file),
            json_quote(&self.gemini_api.prompt),
            self.gemini_api.max_output_tokens
        );
        let fields = vec![
            ("config_generation", json_quote(&self.config_generation)),
            ("local_hosts", format!("{{{local_hosts}}}")),
            ("smart_hosts_enabled", self.smart_hosts_enabled.to_string()),
            (
                "smart_hosts_source_url",
                json_quote(&self.smart_hosts_source_url),
            ),
            (
                "smart_hosts_source_mode",
                json_quote(&self.smart_hosts_source_mode),
            ),
            (
                "smart_hosts_source_poll_interval_minutes",
                self.smart_hosts_source_poll_interval_minutes.to_string(),
            ),
            ("ipv6_enabled", self.ipv6_enabled.to_string()),
            ("initialized", self.initialized.to_string()),
            (
                "dns_listen_udp",
                self.dns_listen_udp
                    .map(|value| json_quote(&value.to_string()))
                    .unwrap_or_else(|| "null".into()),
            ),
            (
                "dns_listen_tcp",
                self.dns_listen_tcp
                    .map(|value| json_quote(&value.to_string()))
                    .unwrap_or_else(|| "null".into()),
            ),
            ("http_listen", json_quote(&self.http_listen.to_string())),
            (
                "reload_interval_seconds",
                self.reload_interval_seconds.to_string(),
            ),
            (
                "dns_query_timeout_seconds",
                self.dns_query_timeout_seconds.to_string(),
            ),
            ("doh_timeout_seconds", self.doh_timeout_seconds.to_string()),
            ("dns_max_concurrent", self.dns_max_concurrent.to_string()),
            ("health", health),
            ("cache", cache),
            ("upstreams", format!("[{}]", upstreams)),
            (
                "bootstrap_resolvers",
                json_string_array(
                    &self
                        .bootstrap_resolvers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                ),
            ),
            ("quad_doh_url", json_quote(&self.quad_doh_url)),
            (
                "quad_doh_timeout_seconds",
                self.quad_doh_timeout_seconds.to_string(),
            ),
            (
                "quad_doh_bootstrap_resolvers",
                json_string_array(
                    &self
                        .quad_doh_bootstrap_resolvers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                ),
            ),
            ("groups", format!("[{}]", groups)),
            ("gemini_api", gemini),
        ];
        format!(
            "{{\n{}\n}}\n",
            fields
                .iter()
                .map(|(key, value)| format!("  {}: {}", json_quote(key), value))
                .collect::<Vec<_>>()
                .join(",\n")
        )
    }
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.config_generation.as_str(), "1" | "1.1") {
            return Err(format!(
                "unsupported config_generation {:?}",
                self.config_generation
            ));
        }
        let range = |v: u64, min: u64, max: u64| v >= min && v <= max;
        if !range(self.reload_interval_seconds, 1, 300) {
            return Err("reload_interval_seconds must be 1..300".into());
        }
        if !range(self.dns_query_timeout_seconds, 1, 120)
            || !range(self.doh_timeout_seconds, 1, 60)
            || !range(self.dns_max_concurrent as u64, 1, 4096)
        {
            return Err("DNS timeout or concurrency setting out of range".into());
        }
        let unique_bootstrap_resolvers: BTreeSet<_> = self.bootstrap_resolvers.iter().collect();
        if self.bootstrap_resolvers.len() > MAX_BOOTSTRAP_RESOLVERS
            || unique_bootstrap_resolvers.len() != self.bootstrap_resolvers.len()
        {
            return Err(format!(
                "bootstrap_resolvers must contain at most {MAX_BOOTSTRAP_RESOLVERS} unique IP addresses"
            ));
        }
        let unique_quad_bootstrap_resolvers: BTreeSet<_> =
            self.quad_doh_bootstrap_resolvers.iter().collect();
        if self.quad_doh_bootstrap_resolvers.is_empty()
            || self.quad_doh_bootstrap_resolvers.len() > MAX_BOOTSTRAP_RESOLVERS
            || unique_quad_bootstrap_resolvers.len() != self.quad_doh_bootstrap_resolvers.len()
        {
            return Err(format!(
                "quad_doh_bootstrap_resolvers must contain 1..={MAX_BOOTSTRAP_RESOLVERS} unique IP addresses"
            ));
        }
        if !crate::config_sources::valid_https_url(&self.quad_doh_url, true)
            || self.quad_doh_url.len() > 2048
            || !(1..=60).contains(&self.quad_doh_timeout_seconds)
        {
            return Err("invalid Quad DoH URL or timeout".into());
        }
        if !range(self.health.interval_seconds, 5, 3600)
            || !range(self.health.timeout_seconds, 1, 60)
            || !range(self.health.failure_threshold, 1, 20)
            || !range(self.health.success_threshold, 1, 50)
        {
            return Err("invalid health settings".into());
        }
        if self.cache.max_ttl_seconds < 1
            || self.cache.max_ttl_seconds < self.cache.min_ttl_seconds
            || self.cache.negative_ttl_seconds > u32::MAX as u64
            || self.cache.stale_ttl_seconds > 3600
            || self.cache.enabled
                && (!range(self.cache.max_entries as u64, 1, 100000)
                    || !range(self.cache.max_bytes as u64, 1024, MAX_CACHE_BYTES as u64))
        {
            return Err("invalid cache settings".into());
        }
        const LEGACY_SMART_HOSTS_SOURCE_URL: &str = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts";
        if self.smart_hosts_source_url.len() > 2048
            || (!self.smart_hosts_source_url.is_empty()
                && !crate::config_sources::valid_https_url(&self.smart_hosts_source_url, true))
        {
            return Err(
                "smart_hosts_source_url must be empty or a valid HTTPS URL without fragment".into(),
            );
        }
        if !self.smart_hosts_source_url.is_empty()
            && self.smart_hosts_source_url != LEGACY_SMART_HOSTS_SOURCE_URL
        {
            return Err(
                "smart_hosts_source_url is legacy-only and no longer selects SRC sources; edit smart-hosts-sources.json instead"
                    .into(),
            );
        }
        if !crate::smart_hosts_builder::valid_mode(&self.smart_hosts_source_mode)
            || !range(self.smart_hosts_source_poll_interval_minutes, 30, 60)
        {
            return Err("invalid smart hosts source settings".into());
        }
        if self.upstreams.is_empty() {
            return Err("at least one upstream is required".into());
        }
        let mut ids = BTreeSet::new();
        for u in &self.upstreams {
            if u.id.is_empty()
                || !ids.insert(u.id.clone())
                || u.id
                    .chars()
                    .any(|c| matches!(c, '/' | ':' | '@' | ' ' | '\t'))
            {
                return Err(format!("invalid or duplicate upstream id {:?}", u.id));
            }
            if !matches!(u.kind.as_str(), "" | "doh") {
                return Err(format!("unsupported upstream type {:?}", u.kind));
            }
            if !u.bootstrap_ips.is_empty() {
                return Err(format!(
                    "upstream {} has bootstrap_ips, which the Rust runtime does not support; use top-level bootstrap_resolvers",
                    u.id
                ));
            }
        }
        let mut groups = BTreeSet::new();
        for g in &self.groups {
            if g.id.is_empty() || !groups.insert(g.id.clone()) || g.upstreams.is_empty() {
                return Err(format!("invalid group {:?}", g.id));
            }
            for u in &g.upstreams {
                if !ids.contains(u) {
                    return Err(format!("group {} references unknown upstream {}", g.id, u));
                }
            }
            for check in &g.checks {
                if check.domain.trim().is_empty() || check.qtypes.contains(&0) {
                    return Err(format!("invalid check in group {}", g.id));
                }
            }
        }
        if self.groups.len() != 1 || !groups.contains("google") {
            return Err("exactly one group with id 'google' is required".into());
        }

        if self.gemini_api.enabled {
            let key_path = Path::new(&self.gemini_api.key_file);
            let safe_relative = !key_path.is_absolute()
                && key_path.components().all(|component| {
                    matches!(
                        component,
                        std::path::Component::Normal(_) | std::path::Component::CurDir
                    )
                })
                && key_path
                    .components()
                    .any(|component| matches!(component, std::path::Component::Normal(_)));
            let base = key_path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let reserved = matches!(
                base.as_str(),
                "config.json"
                    | "config.json.bak"
                    | "config.json.lock"
                    | "doh-servers.txt"
                    | "tst-domen.txt"
                    | "local-hosts.txt"
                    | "plugin.log"
                    | "webui-admin-check.log"
                    | "status-api.token"
                    | "daemon.lock"
                    | "smart-hosts-cache.txt"
            ) || base.ends_with(".bak")
                || base.ends_with(".tmp");
            if !safe_relative
                || reserved
                || self.gemini_api.model.trim().is_empty()
                || self.gemini_api.key_file.is_empty()
                || !(60..=86400).contains(&self.gemini_api.interval_seconds)
                || self.gemini_api.prompt.len() > 16384
                || !(1..=8192).contains(&self.gemini_api.max_output_tokens)
                || !self
                    .groups
                    .iter()
                    .any(|group| group.id == self.gemini_api.group_id)
            {
                return Err("invalid gemini_api settings".into());
            }
        }
        Ok(())
    }
    pub fn apply_sources(
        mut self,
        providers: &[DoHProvider],
        checks: Vec<HealthCheck>,
        source_hosts: BTreeMap<String, LocalHost>,
    ) -> Result<(Self, BTreeMap<String, String>), String> {
        if self.groups.is_empty() {
            return Err("config.json has no Google group".into());
        }
        let group = self
            .groups
            .iter()
            .find(|g| g.id == "google")
            .cloned()
            .ok_or("config.json has no Google group")?;
        let existing = self
            .upstreams
            .iter()
            .map(|u| (u.id.clone(), u.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut upstreams = Vec::with_capacity(providers.len());
        let mut ordered = Vec::with_capacity(providers.len());
        let mut urls = BTreeMap::new();
        for provider in providers {
            let mut upstream = existing.get(&provider.id).cloned().unwrap_or(Upstream {
                id: provider.id.clone(),
                name: provider.id.clone(),
                kind: String::new(),
                bootstrap_ips: Vec::new(),
            });
            upstream.id = provider.id.clone();
            upstream.kind.clear();
            if upstream.name.trim().is_empty() {
                upstream.name = provider.id.clone()
            }
            ordered.push(provider.id.clone());
            urls.insert(provider.id.clone(), provider.url.clone());
            upstreams.push(upstream);
        }
        if ordered.is_empty() {
            return Err("at least one DoH upstream must be enabled".into());
        }
        self.upstreams = upstreams;
        self.local_hosts = source_hosts;
        let mut group = group;
        group.upstreams = ordered;
        group.checks = checks;
        if !group.checks.iter().any(|check| check.required) {
            return Err("ActiveDoH + SmartDNS requires at least one required health check".into());
        }
        self.groups = vec![group];
        self.validate()?;
        Ok((self, urls))
    }
    pub fn bootstrap_sockets(&self) -> Vec<SocketAddr> {
        let ips = if self.bootstrap_resolvers.is_empty() {
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap(),
            ]
        } else {
            self.bootstrap_resolvers.clone()
        };
        ips.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect()
    }
    pub fn doh_timeout(&self) -> Duration {
        Duration::from_secs(self.doh_timeout_seconds)
    }
    pub fn quad_doh_bootstrap_sockets(&self) -> Vec<SocketAddr> {
        self.quad_doh_bootstrap_resolvers
            .iter()
            .copied()
            .map(|ip| SocketAddr::new(ip, 53))
            .collect()
    }
    pub fn quad_doh_timeout(&self) -> Duration {
        Duration::from_secs(self.quad_doh_timeout_seconds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = r#"{"initialized":true,"dns_listen_udp":"127.0.0.1:5355","dns_listen_tcp":"127.0.0.1:5355","http_listen":"127.0.0.1:18765","reload_interval_seconds":5,"dns_query_timeout_seconds":15,"doh_timeout_seconds":10,"dns_max_concurrent":256,"health":{"interval_seconds":1500,"timeout_seconds":5,"failure_threshold":1,"success_threshold":1},"cache":{"enabled":false,"min_ttl_seconds":0,"max_ttl_seconds":1,"negative_ttl_seconds":0,"stale_ttl_seconds":0,"max_entries":0,"max_bytes":0},"upstreams":[{"id":"one","name":"One"}],"groups":[{"id":"google","upstreams":["one"]}]}"#;
    fn config(extra: &str) -> String {
        let mut s = BASE.trim_end_matches('}').to_owned();
        if !extra.is_empty() {
            s.push(',');
            s.push_str(extra);
        }
        s.push('}');
        s
    }
    static TEMP_SEQUENCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    #[test]
    fn loads_embedded_defaults_and_applies_source_files() {
        let dir = std::env::temp_dir().join(format!(
            "doh-rust-config-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let (cfg, urls) = Config::load_directory(&dir).unwrap();
        assert_eq!(cfg.upstreams.len(), 5);
        assert_eq!(cfg.groups[0].checks.len(), 9);
        assert_eq!(urls.len(), 5);
        std::fs::write(
            dir.join("local-hosts.txt"),
            "# hosts\nlocal.example;192.0.2.5;\n",
        )
        .unwrap();
        let (reloaded, _) = Config::load_directory(&dir).unwrap();
        assert_eq!(
            reloaded.local_hosts["local.example"].ipv4,
            vec!["192.0.2.5"]
        );
        let persisted =
            crate::config_sources::read_regular_text(&dir.join("config.json"), MAX_CONFIG_BYTES)
                .unwrap();
        assert!(persisted.contains("local.example"));
        assert!(persisted.contains("\"checks\""));
        let round_trip = Config::from_json(&persisted).unwrap();
        assert_eq!(
            round_trip.local_hosts["local.example"].ipv4,
            vec!["192.0.2.5"]
        );
        assert_eq!(round_trip.groups[0].checks.len(), 9);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn existing_empty_config_is_rejected_not_replaced_by_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "doh-rust-empty-config-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        assert!(Config::load_directory(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn uninitialized_config_round_trips_without_a_dns_listener_port() {
        let defaults = Config::default_config();
        let serialized = defaults.to_json_pretty();
        assert!(serialized.contains(r#""initialized": false"#));
        assert!(serialized.contains(r#""dns_listen_udp": null"#));
        assert!(serialized.contains(r#""dns_listen_tcp": null"#));

        let parsed = Config::from_json(&serialized).unwrap();
        assert!(!parsed.initialized);
        assert_eq!(parsed.dns_listen_udp, None);
        assert_eq!(parsed.dns_listen_tcp, None);
    }

    #[test]
    fn initialized_config_requires_matching_udp_and_tcp_listener_addresses() {
        let mismatched = BASE.replace(
            r#""dns_listen_tcp":"127.0.0.1:5355""#,
            r#""dns_listen_tcp":"127.0.0.1:5356""#,
        );
        assert!(Config::from_json(&mismatched).is_err());
    }

    #[test]
    fn parses_rust_default_config_contract() {
        let c = Config::default_config();
        assert!(!c.initialized);
        assert!(c.dns_listen_udp.is_none());
        assert!(c.dns_listen_tcp.is_none());
        assert_eq!(c.upstreams.len(), 5);
        assert_eq!(c.groups[0].id, "google");
        assert_eq!(c.groups[0].checks.len(), 9);
        assert_eq!(c.bootstrap_sockets().len(), 2);
        assert!(Config::from_json("{}").is_err());
    }
    #[test]
    fn rejects_unknown_fields_and_duplicate_json_keys() {
        assert!(
            Config::from_json(&config(r#""unexpected":true"#))
                .unwrap_err()
                .contains("unknown field")
        );
        assert!(
            Config::from_json(r#"{"smartdns_enabled":true,"smartdns_enabled":false}"#)
                .unwrap_err()
                .contains("duplicate JSON key")
        );
    }
    #[test]
    fn legacy_smartdns_true_is_accepted_but_false_requires_explicit_migration() {
        for smart_hosts_enabled in ["true", "false"] {
            let input =
                format!(r#""smartdns_enabled":true,"smart_hosts_enabled":{smart_hosts_enabled}"#);
            let config = Config::from_json(&config(&input)).unwrap();
            assert_eq!(config.smart_hosts_enabled, smart_hosts_enabled == "true");
            let serialized = config.to_json_pretty();
            assert!(!serialized.contains("smartdns_enabled"));
            assert_eq!(Config::from_json(&serialized).unwrap(), config);
        }

        let error = Config::from_json(&config(
            r#""smartdns_enabled":false,"smart_hosts_enabled":true"#,
        ))
        .unwrap_err();
        assert!(error.contains("smartdns_enabled=false is no longer supported"));
        assert!(error.contains("SmartDNS is mandatory"));
    }

    #[test]
    fn validates_loopback_listeners_and_numeric_ranges() {
        assert!(Config::from_json(&config(r#""dns_listen_udp":"0.0.0.0:53""#)).is_err());
        assert!(
            Config::from_json(&config(r#""bootstrap_resolvers":["1.1.1.1","1.1.1.1"]"#)).is_err()
        );
        assert!(Config::from_json(&config(r#""http_listen":"127.0.0.1:5355""#)).is_err());
        assert!(Config::from_json(&config(r#""reload_interval_seconds":0"#)).is_err());
        assert!(
            Config::from_json(&config(r#""bootstrap_resolvers":["resolver.example"]"#)).is_err()
        );
    }
    #[test]
    fn quad_doh_defaults_and_settings_round_trip_independently() {
        let defaults = Config::default_config();
        assert_eq!(defaults.quad_doh_url, "https://dns.quad9.net/dns-query");
        assert_eq!(defaults.quad_doh_timeout_seconds, 10);
        assert_eq!(
            defaults.quad_doh_bootstrap_resolvers,
            vec![
                "9.9.9.9".parse::<IpAddr>().unwrap(),
                "149.112.112.112".parse().unwrap()
            ]
        );
        let restored = Config::from_json(&defaults.to_json_pretty()).unwrap();
        assert_eq!(restored.quad_doh_url, defaults.quad_doh_url);
        assert_eq!(
            restored.quad_doh_timeout_seconds,
            defaults.quad_doh_timeout_seconds
        );
        assert_eq!(
            restored.quad_doh_bootstrap_resolvers,
            defaults.quad_doh_bootstrap_resolvers
        );
    }

    #[test]
    fn rejects_invalid_quad_doh_endpoint_timeout_and_bootstrap() {
        assert!(
            Config::from_json(&config(
                r#""quad_doh_url":"http://dns.quad9.net/dns-query""#
            ))
            .is_err()
        );
        assert!(Config::from_json(&config(r#""quad_doh_timeout_seconds":0"#)).is_err());
        assert!(Config::from_json(&config(r#""quad_doh_bootstrap_resolvers":[]"#)).is_err());
        assert!(
            Config::from_json(&config(
                r#""quad_doh_bootstrap_resolvers":["resolver.example"]"#
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_too_many_bootstrap_resolvers() {
        let addresses = (1..=17)
            .map(|last| format!("\"192.0.2.{last}\""))
            .collect::<Vec<_>>()
            .join(",");
        let raw = config(&format!("\"bootstrap_resolvers\":[{addresses}]"));
        assert!(Config::from_json(&raw).is_err());
    }

    #[test]
    fn decodes_groups_and_check_policy() {
        let raw=BASE.replace(r#""groups":[{"id":"google","upstreams":["one"]}]"#,r#""groups":[{"id":"google","upstreams":["one"],"checks":[{"domain":"example.com","qtypes":[1,28],"required":true}]}]"#);
        let c = Config::from_json(&raw).unwrap();
        assert_eq!(c.groups[0].checks[0].qtypes, vec![1, 28]);
        assert!(c.groups[0].checks[0].required);
    }
    #[test]
    fn rejects_invalid_group_references_and_cache_bounds() {
        let raw = BASE
            .replace(
                r#""upstreams":[{"id":"one","name":"One"}]"#,
                r#""upstreams":[{"id":"one"}]"#,
            )
            .replace(r#""upstreams":["one"]"#, r#""upstreams":["missing"]"#);
        assert!(Config::from_json(&raw).is_err());
        let raw = BASE.replace(
            r#""enabled":false,"min_ttl_seconds":0,"max_ttl_seconds":1"#,
            r#""enabled":true,"min_ttl_seconds":0,"max_ttl_seconds":1"#,
        );
        assert!(Config::from_json(&raw).is_err());
    }
    #[test]
    fn applies_provider_source_order_and_preserves_upstream_metadata() {
        let base = Config::from_json(BASE).unwrap();
        let providers = vec![
            DoHProvider {
                id: "new".into(),
                url: "https://new.example/dns-query".into(),
            },
            DoHProvider {
                id: "one".into(),
                url: "https://one.example/dns-query".into(),
            },
        ];
        let mut base = base;
        base.upstreams[0].name = "Preserved label".into();
        let required_check = HealthCheck {
            domain: "required.example".into(),
            qtypes: vec![1],
            required: true,
            http_url: None,
            expected_status: vec![],
            verify_oidc: false,
        };
        let (applied, urls) = base
            .apply_sources(&providers, vec![required_check], BTreeMap::new())
            .unwrap();
        assert_eq!(applied.groups[0].upstreams, vec!["new", "one"]);
        assert_eq!(applied.upstreams[1].name, "Preserved label");
        assert!(applied.upstreams[1].bootstrap_ips.is_empty());
        assert_eq!(urls["new"], "https://new.example/dns-query");
    }
    #[test]
    fn applies_source_checks_hosts_and_requires_required_health_check() {
        let base = Config::from_json(BASE).unwrap();
        let providers = vec![DoHProvider {
            id: "one".into(),
            url: "https://one.example/dns-query".into(),
        }];
        let check = HealthCheck {
            domain: "example.com".into(),
            qtypes: vec![1, 28],
            required: true,
            http_url: None,
            expected_status: vec![],
            verify_oidc: false,
        };
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "local.example".into(),
            LocalHost {
                ipv4: vec!["192.0.2.1".into()],
                ipv6: vec![],
            },
        );
        let (applied, _) = base
            .clone()
            .apply_sources(&providers, vec![check], hosts)
            .unwrap();
        assert!(applied.local_hosts.contains_key("local.example"));
        assert!(
            base.apply_sources(&providers, vec![], BTreeMap::new())
                .is_err()
        );
    }
    #[test]
    fn legacy_smart_hosts_source_url_is_only_accepted_at_its_default_value() {
        let default_url = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts";
        let raw = Config::default_config()
            .to_json_pretty()
            .replace(default_url, "");
        let parsed = Config::from_json(&raw).unwrap();
        assert!(parsed.smart_hosts_source_url.is_empty());

        let custom = Config::default_config()
            .to_json_pretty()
            .replace(default_url, "https://example.com/custom-hosts.txt");
        let error = Config::from_json(&custom).unwrap_err();
        assert!(error.contains("smart_hosts_source_url is legacy-only"));
        assert!(error.contains("smart-hosts-sources.json"));
    }

    #[test]
    fn rejects_unsupported_per_upstream_bootstrap_ips() {
        let raw = BASE.replace(
            r#""upstreams":[{"id":"one","name":"One"}]"#,
            r#""upstreams":[{"id":"one","name":"One","bootstrap_ips":["1.1.1.1"]}]"#,
        );
        let error = Config::from_json(&raw).unwrap_err();
        assert!(error.contains("upstream one has bootstrap_ips"));
        assert!(error.contains("bootstrap_resolvers"));
    }

    #[test]
    fn accepts_null_collection_fields_as_go_zero_values() {
        let raw = config(r#""local_hosts":null,"bootstrap_resolvers":null"#);
        let c = Config::from_json(&raw).unwrap();
        assert!(c.local_hosts.is_empty());
        assert_eq!(c.bootstrap_sockets().len(), 2);
    }
    #[test]
    fn validates_gemini_group_and_managed_key_path() {
        let valid = config(
            r#""gemini_api":{"enabled":true,"required_for_group":true,"group_id":"google","model":"gemini-3.8-flash","interval_seconds":1800,"key_file":"gemini_api_key","prompt":"Reply OK","max_output_tokens":8}"#,
        );
        assert!(Config::from_json(&valid).is_ok());
        let unknown_group = config(
            r#""gemini_api":{"enabled":true,"required_for_group":true,"group_id":"missing","model":"gemini-3.8-flash","interval_seconds":1800,"key_file":"gemini_api_key","prompt":"Reply OK","max_output_tokens":8}"#,
        );
        assert!(Config::from_json(&unknown_group).is_err());
        let managed = config(
            r#""gemini_api":{"enabled":true,"required_for_group":false,"group_id":"google","model":"gemini-3.8-flash","interval_seconds":1800,"key_file":"config.json","prompt":"Reply OK","max_output_tokens":8}"#,
        );
        assert!(Config::from_json(&managed).is_err());
        let traversal = config(
            r#""gemini_api":{"enabled":true,"required_for_group":false,"group_id":"google","model":"gemini-3.8-flash","interval_seconds":1800,"key_file":"../secret","prompt":"Reply OK","max_output_tokens":8}"#,
        );
        assert!(Config::from_json(&traversal).is_err());
    }
    #[test]
    fn parses_unicode_escapes_and_rejects_bad_surrogates() {
        let raw = config(r#""gemini_api":{"prompt":"hello \uD83D\uDE00"}"#);
        let c = Config::from_json(&raw).unwrap();
        assert!(c.gemini_api.prompt.contains('😀'));
        let raw = config(r#""gemini_api":{"prompt":"\uD800"}"#);
        assert!(Config::from_json(&raw).is_err());
    }
}

#[cfg(test)]
mod config_generation_tests {
    use super::Config;

    const LEGACY: &str = r#"{"initialized":true,"dns_listen_udp":"127.0.0.1:5533","dns_listen_tcp":"127.0.0.1:5533","http_listen":"127.0.0.1:18765","reload_interval_seconds":5,"dns_query_timeout_seconds":15,"doh_timeout_seconds":10,"dns_max_concurrent":256,"health":{"interval_seconds":1500,"timeout_seconds":5,"failure_threshold":1,"success_threshold":1},"cache":{"enabled":false,"min_ttl_seconds":0,"max_ttl_seconds":1,"negative_ttl_seconds":0,"stale_ttl_seconds":0,"max_entries":0,"max_bytes":0},"upstreams":[{"id":"one","name":"One"}],"groups":[{"id":"google","upstreams":["one"]}]}"#;

    #[test]
    fn legacy_config_without_generation_is_generation_one() {
        let config = Config::from_json(LEGACY).unwrap();
        assert_eq!(config.config_generation, "1");
    }

    #[test]
    fn synthetic_generation_one_infers_initialized_from_both_dns_listeners() {
        let raw = LEGACY.replace("\\\"initialized\\\":true,", "");
        let config = Config::from_json(&raw).unwrap();
        assert_eq!(config.config_generation, "1");
        assert!(config.initialized);
    }

    #[test]
    fn synthetic_generation_one_without_both_dns_listeners_remains_uninitialized() {
        let raw = LEGACY
            .replace("\\\"initialized\\\":true,", "")
            .replace(
                "\\\"dns_listen_udp\\\":\\\"127.0.0.1:5533\\\",\\\"dns_listen_tcp\\\":\\\"127.0.0.1:5533\\\",",
                "",
            );
        let config = Config::from_json(&raw).unwrap();
        assert!(!config.initialized);
    }

    #[test]
    fn explicit_initialized_value_is_not_overridden_by_legacy_inference() {
        let raw = LEGACY.replace(
            "\\\"initialized\\\":true",
            "\\\"initialized\\\":false",
        );
        assert!(Config::from_json(&raw).is_err());
    }

    #[test]
    fn explicit_generation_one_point_one_round_trips() {
        let raw = LEGACY.replacen(
            "{\"initialized\"",
            "{\"config_generation\":\"1.1\",\"initialized\"",
            1,
        );
        let config = Config::from_json(&raw).unwrap();
        assert_eq!(config.config_generation, "1.1");
        let persisted = config.to_json_pretty();
        assert!(persisted.contains("\"config_generation\": \"1.1\""));
        assert_eq!(
            Config::from_json(&persisted).unwrap().config_generation,
            "1.1"
        );
    }

    #[test]
    fn unknown_config_generation_is_rejected() {
        let raw = LEGACY.replacen(
            "{\"initialized\"",
            "{\"config_generation\":\"9.0\",\"initialized\"",
            1,
        );
        assert!(Config::from_json(&raw).is_err());
    }

    #[test]
    fn default_config_targets_generation_one_point_one() {
        assert_eq!(Config::default_config().config_generation, "1.1");
    }
}
