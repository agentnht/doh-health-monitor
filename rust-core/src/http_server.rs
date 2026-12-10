//! Minimal loopback-only daemon health/status HTTP API.
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
pub type StatusHandler = Arc<dyn Fn() -> String + Send + Sync>;

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: String,
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() { return false; }
    left.iter().zip(right).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

fn response_for(request: &[u8], token: &str, status: &dyn Fn() -> String) -> HttpResponse {
    let bad = || HttpResponse {
        status: 400, reason: "Bad Request", content_type: "text/plain; charset=utf-8",
        body: "bad request".into(),
    };
    let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
        return bad();
    };
    if header_end > MAX_HTTP_HEADER_BYTES { return bad(); }
    let Ok(headers) = std::str::from_utf8(&request[..header_end]) else { return bad(); };
    let mut lines = headers.split("\r\n");
    let Some(request_line) = lines.next() else { return bad(); };
    let mut parts = request_line.split_ascii_whitespace();
    let (Some(method), Some(path), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return bad();
    };
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return bad();
    }
    let mut authorization = None;
    let mut duplicate_authorization = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { return bad(); };
        if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() { duplicate_authorization = true; }
            authorization = Some(value.trim());
        }
    }
    if method != "GET" {
        return HttpResponse {
            status: 405, reason: "Method Not Allowed", content_type: "text/plain; charset=utf-8",
            body: "method not allowed".into(),
        };
    }
    match path {
        "/healthz" => HttpResponse {
            status: 200, reason: "OK", content_type: "text/plain; charset=utf-8", body: "ok".into(),
        },
        "/status" => {
            let expected = format!("Bearer {token}");
            if duplicate_authorization || !authorization.is_some_and(|value| {
                constant_time_equal(value.as_bytes(), expected.as_bytes())
            }) {
                return HttpResponse {
                    status: 401, reason: "Unauthorized", content_type: "text/plain; charset=utf-8",
                    body: "unauthorized".into(),
                };
            }
            HttpResponse {
                status: 200, reason: "OK", content_type: "application/json", body: status(),
            }
        }
        _ => HttpResponse {
            status: 404, reason: "Not Found", content_type: "text/plain; charset=utf-8",
            body: "not found".into(),
        },
    }
}

fn write_response(stream: &mut TcpStream, response: HttpResponse) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        response.status, response.reason, response.content_type, response.body.len(),
    )?;
    if response.status == 401 {
        stream.write_all(b"WWW-Authenticate: Bearer\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(response.body.as_bytes())
}

fn handle_connection(mut stream: TcpStream, token: &str, status: &dyn Fn() -> String) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut request = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 { break; }
        request.extend_from_slice(&chunk[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") { break; }
        if request.len() >= MAX_HTTP_HEADER_BYTES { break; }
    }
    let response = response_for(&request, token, status);
    write_response(&mut stream, response)
}

/// Write a fresh 256-bit bearer token with mode 0600 into the private data directory.
pub fn write_status_token(data_dir: &Path) -> Result<String, String> {
    let mut random = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|error| format!("read secure random source: {error}"))?;
    let token = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let token_file = data_dir.join("status-api.token");
    crate::config_sources::atomic_write_regular_file(&token_file, format!("{token}\n").as_bytes())?;
    Ok(token)
}

pub fn serve(
    listener: TcpListener,
    token: String,
    status: StatusHandler,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = handle_connection(stream, &token, status.as_ref());
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str, authorization: Option<&str>) -> Vec<u8> {
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n").into_bytes();
        if let Some(value) = authorization {
            request.extend_from_slice(format!("Authorization: {value}\r\n").as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        request
    }

    #[test]
    fn status_token_is_256_bit_hex_and_written_private() {
        let dir = std::env::temp_dir().join(format!("rust-status-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = write_status_token(&dir).unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        let path = dir.join("status-api.token");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{token}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn healthz_is_minimal_and_does_not_require_authentication() {
        let response = response_for(&request("/healthz", None), "secret", &|| "{}".into());
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "ok");
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
    }

    #[test]
    fn status_requires_exact_bearer_token_and_returns_json() {
        let unauthorized = response_for(&request("/status", None), "secret", &|| "{}".into());
        assert_eq!(unauthorized.status, 401);
        let wrong = response_for(&request("/status", Some("Bearer wrong")), "secret", &|| "{}".into());
        assert_eq!(wrong.status, 401);
        let accepted = response_for(&request("/status", Some("Bearer secret")), "secret", &|| "{\"ok\":true}".into());
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.content_type, "application/json");
        assert_eq!(accepted.body, "{\"ok\":true}");
    }

    #[test]
    fn rejects_duplicate_authorization_headers_and_unknown_paths() {
        let mut duplicate = request("/status", Some("Bearer secret"));
        duplicate.splice(duplicate.len() - 2..duplicate.len() - 2, b"Authorization: Bearer secret\r\n".iter().copied());
        assert_eq!(response_for(&duplicate, "secret", &|| "{}".into()).status, 401);
        assert_eq!(response_for(&request("/other", None), "secret", &|| "{}".into()).status, 404);
    }
}
