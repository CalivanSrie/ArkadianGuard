use arkguard_core::findings::{CheckRun, CheckStatus};
use arkguard_core::guards::{GuardRules, check_text};
use arkguard_core::redact::{
    Numbering, PlaceholderValue, redact_keeping_values, redact_scan, restore,
};
use arkguard_core::secrets::{Category, SecretRules, Severity, TextScan, Tier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const ABI_VERSION: u32 = 1;
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Version,
    Scan {
        text: String,
        level: Tier,
    },
    Redact {
        text: String,
        level: Tier,
        #[serde(default)]
        keep_values: bool,
    },
    Restore {
        text: String,
        values: Vec<ValueIn>,
    },
    CheckText {
        text: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueIn {
    token: String,
    value: String,
}

#[derive(Serialize)]
struct FindingOut {
    rule_id: String,
    category: Category,
    severity: Severity,
    line: usize,
    start: usize,
    end: usize,
}

#[derive(Serialize)]
struct CheckFindingOut {
    rule_id: String,
    severity: Severity,
    line: Option<usize>,
    message: String,
    evidence: Option<String>,
}

#[derive(Serialize)]
struct CheckOut {
    check: String,
    status: CheckStatus,
    rules_version: Option<u32>,
    findings: Vec<CheckFindingOut>,
}

pub fn call(request: &[u8]) -> String {
    let answer = match answer(request) {
        Ok(mut value) => {
            if let Value::Object(map) = &mut value {
                map.insert("ok".to_owned(), Value::Bool(true));
            }
            value
        }
        Err(error) => json!({ "ok": false, "error": error }),
    };
    serde_json::to_string(&answer).unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":\"the answer could not be written\"}".to_owned()
    })
}

fn answer(request: &[u8]) -> Result<Value, String> {
    if request.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "the request is {} bytes, over the limit of {MAX_INPUT_BYTES} — nothing was checked",
            request.len()
        ));
    }
    let request: Request = serde_json::from_slice(request).map_err(|e| {
        let kind = match e.classify() {
            serde_json::error::Category::Io => "could not be read",
            serde_json::error::Category::Syntax => "is not valid JSON",
            serde_json::error::Category::Data => {
                "has a missing, unknown or wrong-typed field or op"
            }
            serde_json::error::Category::Eof => "ends early",
        };
        format!(
            "the request {kind} (line {}, column {}) — nothing was checked",
            e.line(),
            e.column()
        )
    })?;
    let secrets = SecretRules::builtin()
        .map_err(|e| format!("the built-in secret rules did not load: {e:?}"))?;
    let guards = GuardRules::builtin()
        .map_err(|e| format!("the built-in text check rules did not load: {}", e.detail))?;
    Ok(match request {
        Request::Version => json!({
            "abi": ABI_VERSION,
            "engine": arkguard_core::ENGINE_VERSION,
            "secret_rules": secrets.version,
            "guard_rules": guards.version,
            "max_input_bytes": MAX_INPUT_BYTES,
        }),
        Request::Scan { text, level } => {
            let scan = secrets.scan_level(&text, level, &HashSet::new());
            json!({
                "truncated": scan.truncated,
                "findings": findings_out(&text, &scan)?,
            })
        }
        Request::Redact {
            text,
            level,
            keep_values,
        } => {
            let scan = secrets.scan_level(&text, level, &HashSet::new());
            let mut numbering = Numbering::default();
            let (redacted, values) = if keep_values {
                redact_keeping_values(&text, &scan, &mut numbering)
            } else {
                (redact_scan(&text, &scan, &mut numbering), Vec::new())
            };
            let mut out = json!({
                "text": redacted.text,
                "withheld": scan.truncated,
                "placeholders": redacted.placeholders,
            });
            if keep_values && let Value::Object(map) = &mut out {
                map.insert("values".to_owned(), values_out(&values));
            }
            out
        }
        Request::Restore { text, values } => {
            let values: Vec<PlaceholderValue> = values
                .into_iter()
                .map(|v| PlaceholderValue {
                    token: v.token,
                    value: v.value,
                })
                .collect();
            let restored = restore(&text, &values, MAX_INPUT_BYTES).map_err(|e| e.to_string())?;
            json!({
                "text": restored.text,
                "restored": restored.restored,
                "unknown": restored.unknown,
            })
        }
        Request::CheckText { text } => {
            let runs: Vec<CheckOut> = check_text(&text, secrets, guards)
                .into_iter()
                .map(check_out)
                .collect();
            json!({ "runs": runs })
        }
    })
}

fn values_out(values: &[PlaceholderValue]) -> Value {
    Value::Array(
        values
            .iter()
            .map(|v| json!({ "token": v.token, "value": v.value }))
            .collect(),
    )
}

fn check_out(run: CheckRun) -> CheckOut {
    CheckOut {
        check: run.check,
        status: run.status,
        rules_version: run.rules_version,
        findings: run
            .findings
            .into_iter()
            .map(|f| CheckFindingOut {
                rule_id: f.rule_id,
                severity: f.severity,
                line: f.line,
                message: f.message,
                evidence: f.evidence,
            })
            .collect(),
    }
}

fn findings_out(text: &str, scan: &TextScan) -> Result<Vec<FindingOut>, String> {
    let mut offsets: Vec<usize> = scan
        .findings
        .iter()
        .flat_map(|f| [f.start, f.end])
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    let units = utf16_offsets(text, &offsets);
    let at = |byte: usize| {
        offsets
            .binary_search(&byte)
            .ok()
            .and_then(|i| units.get(i).copied())
    };
    scan.findings
        .iter()
        .map(|f| match (at(f.start), at(f.end)) {
            (Some(start), Some(end)) => Ok(FindingOut {
                rule_id: f.rule_id.clone(),
                category: f.category,
                severity: f.severity,
                line: f.line,
                start,
                end,
            }),
            _ => Err(format!(
                "a finding of {} on line {} could not be placed in the text — nothing is reported",
                f.rule_id, f.line
            )),
        })
        .collect()
}

fn utf16_offsets(text: &str, sorted_bytes: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(sorted_bytes.len());
    let mut wanted = sorted_bytes.iter().peekable();
    let mut units = 0;
    for (byte, ch) in text.char_indices() {
        while let Some(&&w) = wanted.peek() {
            if w > byte {
                break;
            }
            out.push(units);
            wanted.next();
        }
        units += ch.len_utf16();
    }
    for _ in wanted {
        out.push(units);
    }
    out
}
