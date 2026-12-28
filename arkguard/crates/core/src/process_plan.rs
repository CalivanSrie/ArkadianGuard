use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdinPlan {
    Null,
    Bytes(Vec<u8>),
    Inherit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessPlan {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub env_remove: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub stdin: StdinPlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutcome {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub fn first_lines(bytes: &[u8], count: usize) -> String {
    String::from_utf8_lossy(bytes)
        .trim()
        .lines()
        .take(count)
        .collect::<Vec<_>>()
        .join(" · ")
}
