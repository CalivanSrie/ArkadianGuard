use crate::paths::SafePath;
use crate::secrets::Severity;
use serde::Serialize;

pub const SECURITY_EVENTS: &[&str] = &[
    "redacted-secret",
    "secret-in-output",
    "sensitive-file",
    "secret-revealed",
    "blocked-command",
    "privilege-escalation",
    "network-reference",
    "out-of-scope-patch",
    "critical-file-change",
    "ai-instruction-change",
    "hidden-unicode",
    "prompt-injection-suspect",
    "unverified-dependency",
    "typosquat-suspect",
    "placeholder-detected",
    "truncated-output",
    "parse-failed",
    "check-failed",
    "protection-reduced",
    "policy-changed",
    "policy-invalid",
    "unknown-config-key",
    "snapshot-failed",
    "rollback-performed",
    "audit-chain-broken",
    "log-tail-set-aside",
    "diag-bundle-created",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: String,
    pub rule_id: String,
    pub severity: Severity,
    pub path: Option<SafePath>,
    pub line: Option<usize>,
    pub message: String,
    pub evidence: Option<String>,
    pub event: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CheckStatus {
    Completed,
    Skipped { reason: String },
    Failed { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckRun {
    pub check: String,
    pub rules_version: Option<u32>,
    pub status: CheckStatus,
    pub findings: Vec<Finding>,
}

impl CheckRun {
    pub fn completed(check: &str, rules_version: Option<u32>, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| (&a.path, a.line, &a.rule_id).cmp(&(&b.path, b.line, &b.rule_id)));
        CheckRun {
            check: check.to_owned(),
            rules_version,
            status: CheckStatus::Completed,
            findings,
        }
    }
}
