use crate::ops::{ErrorKind, OpError};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchFailure {
    Status(u16),
    Failed(String),
}

impl fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchFailure::Status(status) => write!(f, "the server answered {status}"),
            FetchFailure::Failed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for FetchFailure {}

pub fn net_error(host: &str, failure: FetchFailure, missing: &str) -> OpError {
    match failure {
        FetchFailure::Status(404) => OpError::new(
            ErrorKind::NotFound,
            format!("{missing} ({host} answered 404)"),
        ),
        e => OpError::new(ErrorKind::Network, format!("could not reach {host}: {e}")),
    }
}

pub fn download_error(host: &str, failure: &FetchFailure) -> OpError {
    OpError::new(
        ErrorKind::Storage,
        format!("the download from {host} did not finish: {failure}"),
    )
}

#[cfg(test)]
pub(crate) fn audit_lines(env: &crate::ops::Env) -> Vec<String> {
    fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                out.extend(text.lines().map(str::to_owned));
            }
        }
    }
    let mut out = Vec::new();
    walk(&env.dirs.logs, &mut out);
    out
}

#[cfg(test)]
pub(crate) fn audit_count(env: &crate::ops::Env, action: &str, result: &str) -> usize {
    audit_lines(env)
        .iter()
        .filter(|l| l.contains(&format!("\"{action}\"")) && l.contains(&format!("\"{result}\"")))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_1_fetch_failures_become_the_same_messages_as_before() {
        let missing = net_error("h.example", FetchFailure::Status(404), "gone");
        assert_eq!(missing.kind, ErrorKind::NotFound);
        assert_eq!(missing.message, "gone (h.example answered 404)");
        let status = net_error("h.example", FetchFailure::Status(500), "gone");
        assert_eq!(status.kind, ErrorKind::Network);
        assert_eq!(
            status.message,
            "could not reach h.example: the server answered 500"
        );
        let failed = net_error(
            "h.example",
            FetchFailure::Failed("no full answer in 15 seconds".to_owned()),
            "gone",
        );
        assert_eq!(failed.kind, ErrorKind::Network);
        assert_eq!(
            failed.message,
            "could not reach h.example: no full answer in 15 seconds"
        );
        let download = download_error("h.example", &FetchFailure::Status(503));
        assert_eq!(download.kind, ErrorKind::Storage);
        assert_eq!(
            download.message,
            "the download from h.example did not finish: the server answered 503"
        );
    }
}
