use std::fmt;
use std::time::SystemTime;

fn format_line(level: &str, message: &str, at: SystemTime) -> String {
    let timestamp = crate::active_doh_service::rfc3339_utc(at);
    let message = message.replace('\n', " ").replace('\r', " ");
    format!("{timestamp} [{level}] {message}")
}

/// Emit timestamped, level-tagged messages to stderr. LucX/systemd captures
/// this stream, keeping daemon output compatible with journalctl workflows.
pub(crate) fn emit(level: &str, message: fmt::Arguments<'_>) {
    eprintln!("{}", format_line(level, &message.to_string(), SystemTime::now()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_have_rfc3339_timestamp_level_and_single_line_message() {
        let line = format_line(
            "WARN",
            "reload failed\nsecond line",
            std::time::UNIX_EPOCH,
        );
        assert!(line.starts_with("1970-01-01T00:00:00Z [WARN] "));
        assert!(line.ends_with("reload failed second line"));
        assert!(!line.contains('\n'));
    }
}
