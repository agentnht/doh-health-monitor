//! Private LucX event socket compatible with the Go sidecar contract.
use crate::config::{Json, parse_json_value};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const MAX_EVENT_BODY: usize = 64 * 1024;
const MAX_EVENT_HEADERS: usize = 16 * 1024;

fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !before.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to remove non-socket LucX event path",
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "LucX event socket is already active",
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) => {}
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot verify stale LucX event socket: {error}"),
            ));
        }
    }
    let current = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !current.file_type().is_socket()
        || current.dev() != before.dev()
        || current.ino() != before.ino()
    {
        return Err(io::Error::other(
            "LucX event socket path changed during stale-socket check",
        ));
    }
    fs::remove_file(path)
}

fn read_event_request(stream: &mut UnixStream) -> io::Result<(String, String, Vec<u8>)> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut request = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut expected = None;
    loop {
        if let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            if header_end > MAX_EVENT_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LucX event headers too large",
                ));
            }
            if expected.is_none() {
                let headers = std::str::from_utf8(&request[..header_end]).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "LucX event headers are not UTF-8",
                    )
                })?;
                let mut lines = headers.split("\r\n");
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_ascii_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let target = parts.next().unwrap_or_default().to_owned();
                if parts.next().is_none() || parts.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid LucX event request line",
                    ));
                }
                let mut content_length = None;
                for line in lines {
                    let Some((name, value)) = line.split_once(':') else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid LucX event header",
                        ));
                    };
                    if name.eq_ignore_ascii_case("transfer-encoding") {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked LucX events are unsupported",
                        ));
                    }
                    if name.eq_ignore_ascii_case("content-length") {
                        if content_length.is_some() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "duplicate LucX event Content-Length",
                            ));
                        }
                        let length = value.trim().parse::<usize>().map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid LucX event Content-Length",
                            )
                        })?;
                        if length > MAX_EVENT_BODY {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "LucX event body too large",
                            ));
                        }
                        content_length = Some(length);
                    }
                }
                expected = Some((method, target, header_end + 4 + content_length.unwrap_or(0)));
            }
            let (_, _, total) = expected.as_ref().unwrap();
            if request.len() >= *total {
                break;
            }
        }
        if request.len() > MAX_EVENT_HEADERS + MAX_EVENT_BODY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LucX event request too large",
            ));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "LucX event request deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(Duration::from_secs(2).min(remaining)))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete LucX event request",
            ));
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let (method, target, total) = expected.unwrap();
    if request.len() != total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "extra bytes after LucX event body",
        ));
    }
    let header_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    Ok((method, target, request[header_end + 4..total].to_vec()))
}

fn safe_log(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(128)
        .collect()
}

fn respond(stream: &mut UnixStream, status: u16, reason: &str) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn handle_event(mut stream: UnixStream) -> io::Result<()> {
    let (method, target, body) = match read_event_request(&mut stream) {
        Ok(request) => request,
        Err(_) => return respond(&mut stream, 400, "Bad Request"),
    };
    if method != "POST" {
        return respond(&mut stream, 405, "Method Not Allowed");
    }
    if target != "/_lucx/events" {
        return respond(&mut stream, 404, "Not Found");
    }
    let text = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(_) => return respond(&mut stream, 400, "Bad Request"),
    };
    let event = match parse_json_value(text) {
        Ok(Json::Object(object)) => object,
        _ => return respond(&mut stream, 400, "Bad Request"),
    };
    let string_field = |key: &str| match event.get(key) {
        Some(Json::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let Some(event_type) = string_field("type").filter(|value| !value.is_empty()) else {
        return respond(&mut stream, 400, "Bad Request");
    };
    crate::logging::emit(
        "INFO",
        format_args!(
            "EVENT received id={} type={} source={}",
            string_field("id").map(safe_log).unwrap_or_default(),
            safe_log(event_type),
            string_field("source").map(safe_log).unwrap_or_default()
        ),
    );
    respond(&mut stream, 204, "No Content")
}

pub fn serve(path: PathBuf, stop: Arc<AtomicBool>) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    remove_stale_socket(&path)?;
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let identity = fs::symlink_metadata(&path)?;
    if !identity.file_type().is_socket() || identity.mode() & 0o077 != 0 {
        let _ = fs::remove_file(&path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "LucX event socket permissions are not private",
        ));
    }
    listener.set_nonblocking(true)?;
    crate::logging::emit(
        "INFO",
        format_args!(
            "EVENT_SOCKET identity verified path={} permissions=0600",
            path.display()
        ),
    );
    crate::logging::emit(
        "INFO",
        format_args!("EVENT_SOCKET listening path={}", path.display()),
    );
    let mut request_errors = 0usize;
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if handle_event(stream).is_err() {
                    request_errors = request_errors.saturating_add(1);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                crate::logging::emit(
                    "ERROR",
                    format_args!("EVENT_SOCKET accept failed: {error}"),
                );
                let _ = remove_if_same(&path, &identity);
                return Err(error);
            }
        }
    }
    if request_errors > 0 {
        crate::logging::emit(
            "WARN",
            format_args!("EVENT_SOCKET client_io_errors={request_errors}"),
        );
    }
    match remove_if_same(&path, &identity) {
        Ok(()) => {
            crate::logging::emit("INFO", format_args!("EVENT_SOCKET stopped socket_removed=true"));
            Ok(())
        }
        Err(error) => {
            crate::logging::emit(
                "ERROR",
                format_args!("EVENT_SOCKET shutdown cleanup failed: {error}"),
            );
            Err(error)
        }
    }
}

fn remove_if_same(path: &Path, expected: &fs::Metadata) -> io::Result<()> {
    let current = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !current.file_type().is_socket()
        || current.dev() != expected.dev()
        || current.ino() != expected.ino()
    {
        return Err(io::Error::other(
            "refusing to remove changed LucX event socket",
        ));
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;

    static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn socket_path() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "lucx-events-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        (dir.clone(), dir.join("events.sock"))
    }

    fn wait_for_private_socket(path: &Path) -> io::Result<()> {
        for _ in 0..200 {
            match fs::symlink_metadata(path) {
                Ok(metadata)
                    if metadata.file_type().is_socket()
                        && metadata.permissions().mode() & 0o777 == 0o600 =>
                {
                    return Ok(());
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            thread::sleep(Duration::from_millis(5));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "LucX event socket did not become private and ready",
        ))
    }

    fn request(path: &Path, method: &str, target: &str, body: &[u8]) -> io::Result<String> {
        let mut stream = UnixStream::connect(path)?;
        write!(
            stream,
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(body)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response.lines().next().unwrap_or_default().to_owned())
    }

    #[test]
    fn event_socket_matches_lucx_http_contract_and_cleans_up() {
        let (dir, path) = socket_path();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_path = path.clone();
        let listener = thread::spawn(move || serve(thread_path, thread_stop));

        wait_for_private_socket(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        assert!(
            request(&path, "GET", "/_lucx/events", b"")
                .unwrap()
                .starts_with("HTTP/1.1 405 ")
        );
        assert!(
            request(&path, "POST", "/wrong", b"{}")
                .unwrap()
                .starts_with("HTTP/1.1 404 ")
        );
        assert!(
            request(&path, "POST", "/_lucx/events", b"not-json")
                .unwrap()
                .starts_with("HTTP/1.1 400 ")
        );
        assert!(
            request(&path, "POST", "/_lucx/events", br#"{"id":"missing-type"}"#)
                .unwrap()
                .starts_with("HTTP/1.1 400 ")
        );
        for event_type in ["xray.crash", "outbound.down", "outbound.up"] {
            let body = format!(r#"{{"id":"test","type":"{event_type}","source":"test"}}"#);
            assert!(
                request(&path, "POST", "/_lucx/events", body.as_bytes())
                    .unwrap()
                    .starts_with("HTTP/1.1 204 "),
                "manifest event {event_type} must be accepted"
            );
        }

        stop.store(true, Ordering::Release);
        listener.join().unwrap().unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn event_socket_rejects_oversized_content_length() {
        let (dir, path) = socket_path();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_path = path.clone();
        let listener = thread::spawn(move || serve(thread_path, thread_stop));

        wait_for_private_socket(&path).unwrap();
        let response = {
            let mut stream = UnixStream::connect(&path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            write!(
                stream,
                "POST /_lucx/events HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Length: {}\\r\\nConnection: close\\r\\n\\r\\n",
                MAX_EVENT_BODY + 1
            )
            .unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        assert!(response.starts_with("HTTP/1.1 400 "));

        stop.store(true, Ordering::Release);
        listener.join().unwrap().unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
