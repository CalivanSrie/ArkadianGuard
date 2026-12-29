use crate::redact::{Numbering, find_placeholders, redact};
use crate::secrets::{Scanner, Tier};
use serde_json::{Value, json};
use std::path::Path;

pub const AGENT: &str = "claude-code";
pub const MAX_HOOK_INPUT_BYTES: usize = 32 * 1024 * 1024;
pub const HOOK_TIMEOUT_SECONDS: u64 = 30;
pub const WEB_SEARCH_TARGET: &str = "https://web-search.invalid/";
const MAX_WARNING_CHARS: usize = 1000;

const NO_EFFECT_TOOLS: &[&str] = &[
    "Agent",
    "Task",
    "TodoWrite",
    "ExitPlanMode",
    "EnterPlanMode",
    "AskUserQuestion",
    "BashOutput",
    "KillShell",
    "TaskOutput",
    "TaskStop",
    "TaskCreate",
    "TaskGet",
    "TaskList",
    "TaskUpdate",
    "ToolSearch",
    "Skill",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    NotATool,
    NoEffect,
    Shell(String),
    Check(Vec<(String, String)>),
    Ask(String),
    Output(Value),
    Failure(String),
}

pub const WITHHELD: &str =
    "[[ARKGUARD: output withheld — too many secret values to replace one by one]]";

pub const WITHHELD_UNCHECKED: &str =
    "[[ARKGUARD: output withheld — it could not be checked for secret values]]";

fn withhold_all(value: &Value) -> Value {
    match value {
        Value::String(_) => Value::String(WITHHELD_UNCHECKED.to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(withhold_all).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .enumerate()
                .map(|(n, (key, v))| {
                    let plain = key.len() <= 32
                        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && key.chars().any(|c| c.is_ascii_lowercase())
                        && key.chars().filter(char::is_ascii_digit).count() <= 2;
                    let name = if plain {
                        key.clone()
                    } else {
                        format!("withheld_{n}")
                    };
                    (name, withhold_all(v))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn redact_guarded(
    response: &Value,
    work: impl FnOnce() -> Option<(Value, Vec<String>)>,
) -> Option<(Value, Vec<String>)> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .unwrap_or_else(|_| Some((withhold_all(response), vec!["scanner-failed".to_owned()])))
}

fn is_base64_data(text: &str) -> bool {
    text.len() >= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn each_text(value: &mut Value, f: &mut impl FnMut(&mut Value)) {
    match value {
        Value::String(_) => f(value),
        Value::Array(items) => items.iter_mut().for_each(|v| each_text(v, f)),
        Value::Object(map) => {
            let image = map.get("type").and_then(Value::as_str) == Some("image");
            for (key, v) in map.iter_mut() {
                if (image || key == "base64") && v.as_str().is_some_and(is_base64_data) {
                    continue;
                }
                each_text(v, f);
            }
        }
        _ => {}
    }
}

fn withhold_split_secrets(
    value: &mut Value,
    scan: &Scanner<'_>,
    patch_lines: bool,
    used: &mut Vec<String>,
) {
    match value {
        Value::Array(items) if items.len() > 1 && items.iter().all(Value::is_string) => {
            let parts: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            if patch_lines {
                let whole = scan.scan(&parts.join("\n"));
                let mut at = 0;
                let ends: Vec<usize> = parts
                    .iter()
                    .map(|part| {
                        at += part.len() + 1;
                        at
                    })
                    .collect();
                let crosses = |f: &crate::secrets::ContentFinding| {
                    ends.iter().any(|end| f.start < *end && *end < f.end)
                };
                if whole.truncated || whole.findings.iter().any(crosses) {
                    *items = vec![Value::String(WITHHELD.to_owned())];
                    used.push("split-secret".to_owned());
                }
                return;
            }
            let joined: String = parts.concat();
            let mut ends = Vec::with_capacity(parts.len());
            let mut at = 0;
            for p in &parts {
                at += p.len();
                ends.push(at);
            }
            let whole = scan.scan(&joined);
            let crosses = whole
                .findings
                .iter()
                .any(|f| ends.iter().any(|e| f.start < *e && *e < f.end));
            let seen_only_when_joined = || {
                !find_placeholders(&joined).is_empty()
                    && parts.iter().zip(&ends).any(|(part, end)| {
                        let start = end - part.len();
                        let mut inside = whole
                            .findings
                            .iter()
                            .filter(|f| start <= f.start && f.end <= *end)
                            .peekable();
                        inside.peek().is_some() && {
                            let alone = scan.scan(part).findings;
                            inside.any(|f| {
                                !alone
                                    .iter()
                                    .any(|a| a.start + start <= f.start && f.end <= a.end + start)
                            })
                        }
                    })
            };
            if whole.truncated || crosses || seen_only_when_joined() {
                *items = vec![Value::String(WITHHELD.to_owned())];
                used.push("split-secret".to_owned());
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|v| withhold_split_secrets(v, scan, patch_lines, used)),
        Value::Object(map) => map.iter_mut().for_each(|(key, v)| {
            withhold_split_secrets(v, scan, patch_lines || key == "structuredPatch", used);
        }),
        _ => {}
    }
}

pub fn redact_output(response: &Value, scanner: &Scanner<'_>) -> Option<(Value, Vec<String>)> {
    let mut out = response.clone();
    let mut numbering = Numbering::default();
    let mut used: Vec<String> = Vec::new();
    withhold_split_secrets(&mut out, scanner, false, &mut used);
    each_text(&mut out, &mut |slot| {
        let Some(text) = slot.as_str() else {
            return;
        };
        let scan = scanner.scan(text);
        if scan.truncated {
            *slot = Value::String(WITHHELD.to_owned());
            used.push("too-many-findings".to_owned());
            return;
        }
        if scan.findings.is_empty() {
            return;
        }
        let done = redact(text, &scan.findings, &mut numbering);
        used.extend(done.placeholders.into_iter().map(|p| p.rule_id));
        *slot = Value::String(done.text);
    });
    used.sort();
    used.dedup();
    (!used.is_empty()).then_some((out, used))
}

pub fn file_level(input: &[u8]) -> Tier {
    let Ok(call) = serde_json::from_slice::<Value>(input) else {
        return Tier::Strict;
    };
    ["file_path", "path", "notebook_path"]
        .iter()
        .filter_map(|field| call["tool_input"][field].as_str())
        .map(Tier::for_file)
        .max()
        .unwrap_or_default()
}

fn after_number(line: &str, at: usize) -> usize {
    let digits = line[at..].bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && line[at + digits..].starts_with([':', '-']) {
        at + digits + 1
    } else {
        at
    }
}

fn data_line_body(line: &str, whole_file: bool) -> Option<usize> {
    let data = |name: &&str| Tier::for_file(name) == Tier::Data;
    let after = |name: &str| after_number(line, name.len() + 1);
    match colon_name(line) {
        Some((name, true)) if data(&name) => Some(after(name)),
        Some((name, true)) if !whole_file => line_prefixes(name)
            .find(data)
            .or_else(|| {
                numbered_prefixes(line)
                    .filter(|_| COLONS_IN_NAMES)
                    .find(data)
            })
            .map(after),
        found => found
            .map(|(name, _)| name)
            .filter(data)
            .or_else(|| numbered_prefixes(line).find(data))
            .or_else(|| line_prefixes(line).find(data))
            .map(after)
            .or_else(|| whole_file.then(|| after_number(line, 0))),
    }
}

pub fn redact_data_lines(
    mut response: Value,
    scanner: &Scanner<'_>,
    whole_file: bool,
) -> (Value, Vec<String>) {
    let mut used = Vec::new();
    if let Some(Value::String(content)) = response.get_mut("content") {
        let mut at = 0;
        let mut bodies = String::new();
        let mut places = Vec::new();
        for line in content.split_inclusive('\n') {
            if let Some(body) = data_line_body(line, whole_file) {
                places.push((bodies.len(), at + body));
                bodies.push_str(&line[body..]);
            }
            at += line.len();
        }
        let mut scan = scanner.rules.scan_level(&bodies, Tier::Data, &scanner.off);
        if scan.truncated {
            *content = WITHHELD.to_owned();
            used.push("too-many-findings".to_owned());
        } else if !scan.findings.is_empty() {
            let place = |offset: usize| {
                let line = places.partition_point(|&(start, _)| start <= offset);
                line.checked_sub(1)
                    .and_then(|line| places.get(line))
                    .map_or(offset, |&(start, real)| real + offset - start)
            };
            for finding in &mut scan.findings {
                let last = place(finding.end.saturating_sub(1)) + 1;
                finding.start = place(finding.start);
                finding.end = last;
            }
            let done = redact(content, &scan.findings, &mut Numbering::default());
            used.extend(done.placeholders.into_iter().map(|p| p.rule_id));
            *content = done.text;
        }
    }
    (response, used)
}

fn line_prefixes(line: &str) -> impl Iterator<Item = &str> {
    line.char_indices()
        .take_while(|(at, _)| *at < 1024)
        .filter(|(_, c)| *c == ':' || *c == '-')
        .take(MAX_LINE_PREFIXES)
        .map(move |(at, _)| &line[..at])
        .filter(|p| !p.is_empty())
}

const MAX_LINE_PREFIXES: usize = 64;
const MAX_GREP_CHECKS: usize = 20_000;
const MAX_MEMO_KEY: usize = 260;

const MAX_NAME_SCAN: usize = 4096;

fn numbered_prefixes(line: &str) -> impl Iterator<Item = &str> {
    let b = line.as_bytes();
    (1..b.len().min(MAX_NAME_SCAN)).filter_map(move |i| {
        if !matches!(b[i], b':' | b'-') {
            return None;
        }
        let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        (digits > 0 && b.get(i + 1 + digits).is_some_and(|c| *c == b[i])).then(|| &line[..i])
    })
}

fn colon_name(line: &str) -> Option<(&str, bool)> {
    let b = line.as_bytes();
    let drive = |at: usize| b.len() > at + 1 && b[at].is_ascii_alphabetic() && b[at + 1] == b':';
    let start = if drive(0) {
        2
    } else if b.len() > 4
        && ((matches!(b[0], b'\\' | b'/')
            && matches!(b[1], b'\\' | b'/')
            && matches!(b[2], b'?' | b'.'))
            || b.starts_with(b"\\??"))
        && matches!(b[3], b'\\' | b'/')
        && drive(4)
    {
        6
    } else {
        0
    };
    let at = start
        + b.get(start..b.len().min(MAX_NAME_SCAN))?
            .iter()
            .position(|c| *c == b':')?;
    if at == 0 {
        return None;
    }
    let rest = &b[at + 1..];
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let name = &line[..at];
    let certain = digits > 0
        && (rest.len() == digits || rest[digits] == b':')
        && numbered_prefixes(name).next().is_none();
    Some((name, certain))
}

const COLONS_IN_NAMES: bool = !cfg!(windows);

pub fn drop_protected_grep(
    response: &Value,
    protected: impl Fn(&str) -> bool,
) -> Option<(Value, usize)> {
    drop_protected_lines(response, protected, COLONS_IN_NAMES)
}

fn drop_protected_lines(
    response: &Value,
    protected: impl Fn(&str) -> bool,
    colons_in_names: bool,
) -> Option<(Value, usize)> {
    let memo = std::cell::RefCell::new(std::collections::HashMap::<String, bool>::new());
    let checks = std::cell::Cell::new(0usize);
    let protected = |p: &str| -> bool {
        if let Some(&hit) = memo.borrow().get(p) {
            return hit;
        }
        checks.set(checks.get() + 1);
        if checks.get() > MAX_GREP_CHECKS {
            return true;
        }
        let hit = protected(p);
        if p.len() <= MAX_MEMO_KEY {
            memo.borrow_mut().insert(p.to_owned(), hit);
        }
        hit
    };
    let mut out = response.clone();
    let mut removed = 0;
    let mut content_left: Option<Vec<String>> = None;
    if let Some(Value::String(content)) = out.get_mut("content") {
        let kept: Vec<String> = content
            .split('\n')
            .filter(|line| {
                let hit = match colon_name(line) {
                    Some((name, true)) => {
                        protected(name)
                            || colons_in_names
                                && numbered_prefixes(line)
                                    .chain(line_prefixes(line).filter(|p| {
                                        p.get(name.len()..).is_some_and(|rest| rest.contains('/'))
                                    }))
                                    .any(&protected)
                    }
                    None if line.len() > MAX_NAME_SCAN => true,
                    found => {
                        found.is_some_and(|(name, _)| protected(name))
                            || numbered_prefixes(line).any(&protected)
                            || line_prefixes(line).any(&protected)
                    }
                };
                if hit {
                    removed += 1;
                }
                !hit
            })
            .map(str::to_owned)
            .collect();
        if removed > 0 {
            *content = kept.join("\n");
            content_left = Some(kept);
        }
    }
    if let Some(Value::Array(names)) = out.get_mut("filenames") {
        let before = names.len();
        names.retain(|n| n.as_str().is_some_and(|n| !protected(n)));
        removed += before - names.len();
    }
    if removed == 0 {
        return None;
    }
    let mode = out.get("mode").and_then(Value::as_str).unwrap_or("");
    let files_left = match mode {
        "files_with_matches" => out.get("filenames").and_then(Value::as_array).map(Vec::len),
        "count" => content_left
            .as_ref()
            .map(|l| l.iter().filter(|l| !l.trim().is_empty()).count()),
        _ => None,
    };
    let set = |out: &mut Value, key: &str, n: usize| {
        if let Some(slot) = out.get_mut(key).filter(|v| v.is_u64()) {
            *slot = Value::from(n);
        }
    };
    if let Some(n) = files_left {
        set(&mut out, "numFiles", n);
    }
    if let Some(lines) = &content_left {
        let shown = lines.iter().filter(|l| !l.trim().is_empty()).count();
        set(&mut out, "numLines", shown);
        set(&mut out, "totalLines", shown);
        let total: u64 = lines
            .iter()
            .filter_map(|l| l.trim_end().rsplit_once(':'))
            .filter_map(|(_, n)| n.parse::<u64>().ok())
            .sum();
        if let Some(slot) = out.get_mut("numMatches").filter(|v| v.is_u64()) {
            *slot = Value::from(total);
        }
    }
    Some((out, removed))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookCall {
    pub event: String,
    pub tool: String,
    pub cwd: Option<String>,
    pub call_id: Option<String>,
    pub plan: Plan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Silent,
    Ask(String),
    Deny(String),
    Replace(Value, String),
    FailureNote(String),
}

impl Answer {
    pub fn to_json(&self) -> Option<String> {
        self.with_warnings(&[])
    }

    pub fn with_warnings(&self, warnings: &[String]) -> Option<String> {
        let mut reply = serde_json::Map::new();
        if let Some(told) = self.for_the_agent() {
            reply.insert("hookSpecificOutput".to_owned(), told);
        }
        if !warnings.is_empty() {
            reply.insert(
                "systemMessage".to_owned(),
                Value::from(for_the_user(warnings)),
            );
        }
        (!reply.is_empty()).then(|| Value::Object(reply).to_string())
    }

    fn for_the_agent(&self) -> Option<Value> {
        let (decision, reason) = match self {
            Answer::Silent => return None,
            Answer::FailureNote(why) => {
                return Some(json!({
                    "hookEventName": "PostToolUseFailure",
                    "additionalContext": format!("ArkadianGuard: {why}"),
                }));
            }
            Answer::Replace(output, why) => {
                return Some(json!({
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": output,
                    "additionalContext": format!("ArkadianGuard: {why}"),
                }));
            }
            Answer::Ask(r) => ("ask", r),
            Answer::Deny(r) => ("deny", r),
        };
        Some(json!({
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": format!("ArkadianGuard: {reason}"),
        }))
    }
}

fn for_the_user(warnings: &[String]) -> String {
    let mut shown = String::new();
    for c in warnings.join(" · ⚠ ").chars() {
        if c.is_control() || crate::text::is_hidden_char(c) {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    if let Some((end, _)) = shown.char_indices().nth(MAX_WARNING_CHARS) {
        shown.truncate(end);
        shown.push('…');
    }
    format!("ArkadianGuard: ⚠ {shown}")
}

fn text<'a>(input: &'a Value, field: &str) -> Option<&'a str> {
    input.get(field).and_then(Value::as_str)
}

pub const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "sk-ant-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "akia",
    "asia",
    "aiza",
    "hf_",
    "npm_",
    "private key",
];

fn secret_prefix(pattern: &str) -> Option<&'static str> {
    let lower = pattern.to_ascii_lowercase();
    SECRET_PREFIXES.iter().copied().find(|p| lower.contains(p))
}

fn glob_base(pattern: &str) -> &str {
    let mut end = 0;
    for (at, ch) in pattern.char_indices() {
        if "*?[{".contains(ch) {
            break;
        }
        if ch == '/' || ch == '\\' {
            end = at;
        }
    }
    if !pattern.contains(['*', '?', '[', '{']) {
        return pattern;
    }
    &pattern[..end]
}

fn glob_parts(glob: &str) -> Vec<&str> {
    let cuts = |c: char| c.is_whitespace() || c == ',';
    let mut parts = Vec::new();
    let mut rest = glob.trim_start_matches(cuts);
    while !rest.is_empty() {
        let (part, after) = rest.split_at(rest.find(cuts).unwrap_or(rest.len()));
        rest = after.trim_start_matches(cuts);
        let name = part.rsplit(['/', '\\']).next().unwrap_or(part);
        let only_dots = name.trim_end_matches('.').is_empty();
        let name_goes_on = !rest.is_empty() && !rest.starts_with(['/', '\\']);
        parts.push(if name_goes_on && !only_dots {
            part.trim_end_matches('.')
        } else {
            part
        });
    }
    parts
}

fn search_place(base: &str, glob: &str) -> Option<String> {
    let prefix = glob_base(glob);
    if prefix.is_empty() {
        return None;
    }
    let b = prefix.as_bytes();
    let absolute = prefix.starts_with(['/', '\\', '~'])
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\'));
    Some(if absolute {
        prefix.to_owned()
    } else {
        format!("{base}/{prefix}")
    })
}

fn search_targets(base: &str, globs: &[Option<&str>], spaces_are_letters: bool) -> Vec<String> {
    let mut out = vec![base.to_owned()];
    for glob in globs.iter().flatten() {
        let parts = glob_parts(glob);
        let was_cut = parts != [*glob];
        out.extend(parts.iter().filter_map(|part| search_place(base, part)));
        if spaces_are_letters && was_cut {
            out.extend(search_place(base, glob));
        }
    }
    out
}

const MAX_SEARCH_PLACES: usize = 256;

fn plan(tool: &str, input: &Value) -> Plan {
    let need = |field: &str| -> Result<String, Plan> {
        match text(input, field) {
            Some(v) if !v.is_empty() => Ok(v.to_owned()),
            _ => Err(Plan::Ask(format!(
                "Claude Code sent {tool} without {field}, so it cannot be checked"
            ))),
        }
    };
    let file = |action: &str, field: &str| match need(field) {
        Ok(path) => Plan::Check(vec![(action.to_owned(), path)]),
        Err(ask) => ask,
    };
    match tool {
        "Bash" | "PowerShell" => match need("command") {
            Ok(command) => Plan::Shell(command),
            Err(ask) => ask,
        },
        "Read" => file("read_file", "file_path"),
        "Write" => file("write_file", "file_path"),
        "Edit" | "MultiEdit" => file("edit_file", "file_path"),
        "NotebookEdit" => file("edit_file", "notebook_path"),
        "Agent" | "Task"
            if input
                .get("isolation")
                .is_some_and(|v| !v.is_null() && v.as_str() != Some("worktree")) =>
        {
            Plan::Ask(
                "a remote (or unknown) subagent isolation runs where ArkadianGuard cannot check its actions"
                    .to_owned(),
            )
        }
        "Glob" | "Grep" | "LS" => {
            let action = if tool == "Grep" { "grep" } else { "list_dir" };
            let fields: &[&str] = match tool {
                "Glob" => &["path", "pattern"],
                "Grep" => &["path", "glob", "pattern"],
                _ => &["path"],
            };
            if let Some(field) = fields.iter().find(|f| {
                input
                    .get(**f)
                    .is_some_and(|v| !v.is_null() && !v.is_string())
            }) {
                return Plan::Ask(format!(
                    "Claude Code sent {tool} with {field} that is not text, so it cannot be checked"
                ));
            }
            let base = text(input, "path").filter(|p| !p.is_empty()).unwrap_or(".");
            let globs = match tool {
                "Glob" => vec![text(input, "pattern")],
                "Grep" => vec![text(input, "glob")],
                _ => Vec::new(),
            };
            let brace_escapes = |g: &str| {
                g.contains('{')
                    && (g.contains("..")
                        || g.contains(':')
                        || ["{/", ",/", "{\\", ",\\", "{~", ",~"]
                            .iter()
                            .any(|s| g.contains(s)))
            };
            let climbs = globs
                .iter()
                .flatten()
                .any(|g| g.split(['/', '\\']).any(|seg| seg == "..") || brace_escapes(g));
            if climbs {
                return Plan::Ask(format!(
                    "the {tool} pattern climbs out with .., so where it searches is not certain"
                ));
            }
            let odd_colon = |g: &str| {
                let b = g.as_bytes();
                let drive = b.len() >= 3
                    && b[0].is_ascii_alphabetic()
                    && b[1] == b':'
                    && matches!(b[2], b'/' | b'\\');
                g.char_indices()
                    .any(|(at, c)| c == ':' && !(drive && at == 1))
            };
            if globs.iter().flatten().any(|g| odd_colon(g)) {
                return Plan::Ask(format!(
                    "the {tool} pattern holds a ':' that is not a drive's, so where it searches is not certain"
                ));
            }
            if tool == "Grep"
                && ["head_limit", "offset"]
                    .iter()
                    .any(|k| input.get(*k).is_some_and(|v| !v.is_null()))
            {
                return Plan::Ask(
                    "a Grep with head_limit/offset would show when a match in a file you may not read was removed"
                        .to_owned(),
                );
            }
            let context = ["-A", "-B", "-C", "context"].iter().any(|k| {
                input
                    .get(*k)
                    .is_some_and(|v| !v.is_null() && v.as_u64() != Some(0))
            });
            if tool == "Grep"
                && input.get("-n").is_some_and(|v| v != &Value::Bool(true))
                && context
            {
                return Plan::Ask(
                    "a Grep with context lines but no line numbers prints results ArkadianGuard cannot filter for certain"
                        .to_owned(),
                );
            }
            if tool == "Grep"
                && let Some(prefix) = text(input, "pattern").and_then(secret_prefix)
            {
                return Plan::Ask(format!(
                    "the search pattern looks for a secret value ({prefix}…) — matches could reveal it piece by piece"
                ));
            }
            let targets = search_targets(base, &globs, tool == "Glob");
            if targets.len() > MAX_SEARCH_PLACES {
                return Plan::Ask(format!(
                    "the {tool} pattern names more than {MAX_SEARCH_PLACES} places — too many to check"
                ));
            }
            Plan::Check(
                targets
                    .into_iter()
                    .map(|t| (action.to_owned(), t))
                    .collect(),
            )
        }
        "WebFetch" => file("web_fetch", "url"),
        "WebSearch" => Plan::Check(vec![(
            "web_search".to_owned(),
            WEB_SEARCH_TARGET.to_owned(),
        )]),
        t if NO_EFFECT_TOOLS.contains(&t) => Plan::NoEffect,
        other => Plan::Ask(format!(
            "the tool {other} is not one ArkadianGuard knows, so what it does is not checked"
        )),
    }
}

pub fn read_call(bytes: &[u8]) -> Result<HookCall, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("the hook input is not JSON ({e})"))?;
    let event = text(&value, "hook_event_name")
        .ok_or("the hook input has no hook_event_name")?
        .to_owned();
    let cwd = text(&value, "cwd").map(str::to_owned);
    let call_id = text(&value, "tool_use_id").map(str::to_owned);
    if event == "PostToolUse" || event == "PostToolUseFailure" {
        let tool = text(&value, "tool_name").unwrap_or_default().to_owned();
        let plan = if event == "PostToolUseFailure" {
            Plan::Failure(text(&value, "error").unwrap_or_default().to_owned())
        } else {
            match value.get("tool_response") {
                Some(r) => Plan::Output(r.clone()),
                None => Plan::NotATool,
            }
        };
        return Ok(HookCall {
            event,
            tool,
            cwd,
            call_id,
            plan,
        });
    }
    if event != "PreToolUse" {
        return Ok(HookCall {
            event,
            tool: String::new(),
            cwd,
            call_id,
            plan: Plan::NotATool,
        });
    }
    let tool = text(&value, "tool_name")
        .filter(|t| !t.is_empty())
        .ok_or("the hook input has no tool_name")?
        .to_owned();
    let input = value
        .get("tool_input")
        .filter(|v| v.is_object())
        .ok_or("the hook input has no tool_input object")?;
    let plan = plan(&tool, input);
    Ok(HookCall {
        event,
        tool,
        cwd,
        call_id,
        plan,
    })
}

pub fn claude_settings(exe: &Path, workspace: &Path) -> String {
    json!({
        "disableAllHooks": false,
        "hooks": {
            "PreToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": exe.to_string_lossy(),
                    "args": ["hook", AGENT, "--workspace", workspace.to_string_lossy()],
                    "timeout": HOOK_TIMEOUT_SECONDS,
                    "onFailure": "block",
                }],
            }],
            "PostToolUse": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": exe.to_string_lossy(),
                    "args": ["hook", AGENT, "--workspace", workspace.to_string_lossy()],
                    "timeout": HOOK_TIMEOUT_SECONDS,
                    "onFailure": "block",
                }],
            }],
            "PostToolUseFailure": [{
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": exe.to_string_lossy(),
                    "args": ["hook", AGENT, "--workspace", workspace.to_string_lossy()],
                    "timeout": HOOK_TIMEOUT_SECONDS,
                    "onFailure": "block",
                }],
            }],
            "SessionStart": [{
                "hooks": [{
                    "type": "command",
                    "command": exe.to_string_lossy(),
                    "args": ["hook", AGENT, "--workspace", workspace.to_string_lossy()],
                    "timeout": HOOK_TIMEOUT_SECONDS,
                }],
            }],
        },
    })
    .to_string()
}

pub const SESSION_NONCE_ENV: &str = "ARKGUARD_SESSION_NONCE";
pub const SESSION_START_EVENT: &str = "session-start";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn red_1_what_claude_code_gets_back_meets_every_shared_case() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            text: String,
            levels: Vec<Tier>,
            gone: Vec<String>,
            stays: Vec<String>,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../../../fixtures/redaction/shared_cases.json"
        ))
        .unwrap();
        assert!(cases.len() >= 12);
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for case in &cases {
            for level in &case.levels {
                let scanner = Scanner {
                    rules,
                    level: *level,
                    off: std::collections::HashSet::new(),
                };
                let done = redact_output(&json!({"stdout": case.text}), &scanner);
                let place = format!("{} ({level:?})", case.name);
                assert_eq!(done.is_none(), case.gone.is_empty(), "{place}");
                if let Some((out, _)) = done {
                    let shown = out["stdout"].as_str().unwrap();
                    assert!(!case.gone.iter().any(|p| shown.contains(p)), "{place}");
                    assert!(case.stays.iter().all(|p| shown.contains(p)), "{place}");
                }
            }
        }
    }

    #[test]
    fn cc_10_the_grep_filter_finds_long_names_and_has_one_budget() {
        let secret = |p: &str| p.ends_with("secrets.yml");
        let long = format!("{}a/secrets.yml:1:db: hunter2pass", "a-".repeat(70));
        let response = json!({"mode": "content", "content": format!("src/a.rs:3:fn x\n{long}"), "numLines": 2});
        let (out, removed) = drop_protected_grep(&response, secret).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(out["content"], "src/a.rs:3:fn x");
        let ctx = format!("{}a/secrets.yml-2-db: x", "b-".repeat(70));
        let response = json!({"mode": "content", "content": ctx, "numLines": 1});
        assert!(drop_protected_grep(&response, secret).is_some());
        let lines: Vec<String> = (0..30_000).map(|i| format!("f{i}.rs:1:x")).collect();
        let response = json!({"mode": "content", "content": lines.join("\n"), "numLines": 30_000});
        let started = std::time::Instant::now();
        let (out, removed) = drop_protected_grep(&response, |_| false).unwrap();
        assert!(started.elapsed().as_secs() < 10);
        assert!(removed >= 10_000, "{removed}");
        assert!(!out["content"].as_str().unwrap().contains("f29999.rs"));
        let response = json!({"mode": "content", "content": "src/a.rs:3:fn x\nsrc/b.rs-4-let y", "numLines": 2});
        assert!(drop_protected_grep(&response, secret).is_none());
        assert_eq!(
            numbered_prefixes("C:\\w\\a-b.rs:12:x").next(),
            Some("C:\\w\\a-b.rs")
        );
        assert_eq!(numbered_prefixes("plain text").next(), None);
    }

    #[test]
    fn cc_10_the_grep_filter_reads_every_line_form() {
        let secret = |p: &str| p.ends_with(".env");
        let dashes = "a-".repeat(70);
        for line in [
            format!("{dashes}b/.env:SECRET=plain"),
            format!("{dashes}b/.env:1"),
            format!("x-1-{dashes}b/.env:1:SECRET=plain"),
            format!("{}/.env:SECRET=plain", "d".repeat(1100)),
            "C:\\w\\.env:SECRET=plain".to_owned(),
            "\\\\?\\C:\\w\\.env:1:SECRET=plain".to_owned(),
            format!("\\\\.\\C:\\{}\\.env:1:SECRET=plain", "d".repeat(4200)),
            format!("//./C:/{}/.env:SECRET=plain", "d".repeat(2000)),
            format!("\\\\?/C:/{}/.env:SECRET=plain", "d".repeat(2000)),
            format!("/\\?\\C:\\{}\\.env:SECRET=plain", "d".repeat(2000)),
            format!("\\??\\C:\\{}\\.env:SECRET=plain", "d".repeat(2000)),
            ".env-3-a:12:b".to_owned(),
            ".env-FOO=a:b".to_owned(),
            format!("{}/.env:1:SECRET=plain", "d".repeat(4200)),
            format!("{}/.env:SECRET=plain", "d".repeat(4200)),
            format!("x-1-y/{}/.env:SECRET=plain", "d".repeat(4200)),
            format!("x-1-y/{}/.env:1:SECRET=plain", "d".repeat(4200)),
        ] {
            let response = json!({"mode": "content", "content": format!("src/a.rs:3:fn x\n{line}"), "numLines": 2});
            let (out, removed) = drop_protected_grep(&response, secret).expect(&line);
            assert_eq!(
                (removed, out["content"].as_str()),
                (1, Some("src/a.rs:3:fn x")),
                "{line}"
            );
        }
        let response = json!({"mode": "content", "content": "src/a.rs:3:let a = b - c;\nC:\\w\\a.rs:4\nsrc/b.rs-5-x", "numLines": 3});
        assert!(drop_protected_grep(&response, secret).is_none());
        let lines: Vec<String> = (0..20_000)
            .map(|i| format!("src/a.rs:{i}:use a::b::c::d::e::f::g::h - i - j - k;"))
            .collect();
        let response = json!({"mode": "content", "content": lines.join("\n"), "numLines": 20_000});
        assert!(drop_protected_grep(&response, secret).is_none());
        assert_eq!(colon_name("C:\\w\\a.rs:12:x"), Some(("C:\\w\\a.rs", true)));
        assert_eq!(colon_name(".env-3-a:12:b"), Some((".env-3-a", false)));
        let response = json!({"mode": "files_with_matches", "filenames": ["src/a.rs", ["x/.env"], 5], "numFiles": 3});
        let (out, removed) = drop_protected_grep(&response, secret).unwrap();
        assert_eq!((removed, &out["filenames"]), (2, &json!(["src/a.rs"])));
    }

    #[test]
    fn plat_4_off_windows_a_colon_and_a_number_can_be_part_of_a_name_in_grep_results() {
        let secret = |p: &str| p.ends_with(".env");
        for hidden in [
            "notes:1:b/.env:3:KEY=plain",
            "notes:1:b/.env:KEY=plain",
            "notes:1:b/.env:5",
        ] {
            let response = json!({"mode": "content", "content": format!("src/a.rs:3:fn x\n{hidden}"), "numLines": 2});
            let (out, removed) = drop_protected_lines(&response, secret, true).unwrap();
            assert_eq!(
                (removed, out["content"].as_str()),
                (1, Some("src/a.rs:3:fn x")),
                "{hidden}"
            );
            assert!(drop_protected_lines(&response, secret, false).is_none());
        }
        let plain = json!({"mode": "content", "content": "src/a.rs:3:let t = 10:20;\nsrc/a.rs:4:x:5:y", "numLines": 2});
        for colons_in_names in [true, false] {
            assert!(drop_protected_lines(&plain, secret, colons_in_names).is_none());
        }
    }

    #[test]
    fn cc_8_a_glob_with_a_colon_that_is_not_a_drive_asks() {
        for (tool, input) in [
            ("Glob", json!({"pattern": "D:*"})),
            ("Glob", json!({"pattern": "[C]:../*"})),
            ("Glob", json!({"pattern": "src/a:b/*"})),
            ("Grep", json!({"pattern": "x", "glob": "D:*"})),
            ("Grep", json!({"pattern": "x", "glob": "*.rs D:*.env"})),
            ("Grep", json!({"pattern": "x", "glob": ["D:*"]})),
            ("Glob", json!({"pattern": 5})),
            ("LS", json!({"path": {"p": ".."}})),
            ("Grep", json!({"pattern": ["ghp_"]})),
        ] {
            assert!(matches!(call(tool, input.clone()), Plan::Ask(_)), "{input}");
        }
        for (tool, input) in [
            ("Glob", json!({"pattern": "**/*.rs"})),
            ("Glob", json!({"pattern": "C:/work/app/src/*.rs"})),
            ("Glob", json!({"pattern": "C:\\work\\app\\*.md"})),
            ("Grep", json!({"pattern": "a:b", "glob": "*.rs"})),
        ] {
            assert!(
                matches!(call(tool, input.clone()), Plan::Check(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn cc_8_a_dot_before_a_space_inside_a_glob_is_not_the_end_of_a_name() {
        for (pattern, places) in [
            (
                "01. Basics/**/*.md",
                &[".", "./01", "./Basics", "./01. Basics"][..],
            ),
            (
                "docs/v1., v2/*.md",
                &[".", "./docs/v1", "./v2", "./docs/v1., v2"],
            ),
            ("documents./*.md", &[".", "./documents."]),
            ("docs. /a/*.md", &[".", "./docs.", "/a", "./docs. /a"]),
            ("docs/v1. ", &[".", "./docs/v1.", "./docs/v1. "]),
            ("a/.. b/*.md", &[".", "./a/..", "./b", "./a/.. b"]),
            ("a/... b/*.md", &[".", "./a/...", "./b", "./a/... b"]),
        ] {
            let Plan::Check(pairs) = call("Glob", json!({"pattern": pattern})) else {
                panic!("{pattern}");
            };
            let seen: Vec<&str> = pairs.iter().map(|(_, target)| target.as_str()).collect();
            assert_eq!(seen, places, "{pattern}");
        }
        assert_eq!(
            call(
                "Grep",
                json!({"pattern": "x", "glob": "docs/a.md, lib/*.rs"})
            ),
            check(&[("grep", "."), ("grep", "./docs/a.md"), ("grep", "./lib")])
        );
    }

    #[test]
    fn cc_8_a_search_that_names_too_many_places_asks_at_once() {
        for tool in ["Glob", "Grep"] {
            let search = |glob: String| {
                call(
                    tool,
                    json!({"pattern": glob.clone(), "glob": glob, "path": "."}),
                )
            };
            assert!(
                matches!(search("a. ".repeat(20_000)), Plan::Ask(_)),
                "{tool}"
            );
            let kinds = (0..120).map(|i| format!("e{i}")).collect::<Vec<_>>();
            let one_of_many = search(format!("**/*.{{{}}}", kinds.join(",")));
            assert!(matches!(one_of_many, Plan::Check(_)), "{tool}");
            let kinds = (0..200).map(|i| format!("*.e{i}")).collect::<Vec<_>>();
            assert_eq!(
                search(kinds.join(",")),
                check(&[(if tool == "Grep" { "grep" } else { "list_dir" }, ".")])
            );
        }
    }

    #[test]
    fn cc_10_grep_context_without_numbers_asks() {
        for input in [
            json!({"pattern": "x", "-n": false, "-C": 2}),
            json!({"pattern": "x", "-n": false, "context": 1}),
            json!({"pattern": "x", "-n": false, "-A": 3}),
            json!({"pattern": "x", "-n": "false", "-C": 2}),
            json!({"pattern": "x", "-n": 0, "-C": 2}),
            json!({"pattern": "x", "-n": null, "-C": 2}),
        ] {
            assert!(
                matches!(call("Grep", input.clone()), Plan::Ask(_)),
                "{input}"
            );
        }
        for input in [
            json!({"pattern": "x", "-C": 2}),
            json!({"pattern": "x", "-n": false}),
            json!({"pattern": "x", "-n": false, "-B": 0}),
            json!({"pattern": "x", "-n": true, "-C": 2}),
        ] {
            assert!(
                matches!(call("Grep", input.clone()), Plan::Check(_)),
                "{input}"
            );
        }
    }

    fn call(tool: &str, input: Value) -> Plan {
        let bytes = json!({
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "cwd": "I:\\work\\app",
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": "toolu_1",
            "some_new_field": 1,
        })
        .to_string();
        read_call(bytes.as_bytes()).unwrap().plan
    }

    fn check(pairs: &[(&str, &str)]) -> Plan {
        Plan::Check(
            pairs
                .iter()
                .map(|(a, t)| ((*a).to_owned(), (*t).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn cc_1_each_tool_becomes_the_engine_action() {
        assert_eq!(
            call("Bash", json!({"command": "git status", "timeout": 1})),
            Plan::Shell("git status".into())
        );
        assert_eq!(
            call("PowerShell", json!({"command": "gc .env"})),
            Plan::Shell("gc .env".into())
        );
        assert_eq!(
            call("Read", json!({"file_path": "I:\\work\\app\\.env"})),
            check(&[("read_file", "I:\\work\\app\\.env")])
        );
        assert_eq!(
            call("Write", json!({"file_path": "a.rs", "content": "x"})),
            check(&[("write_file", "a.rs")])
        );
        assert_eq!(
            call(
                "Edit",
                json!({"file_path": "a.rs", "old_string": "a", "new_string": "b"})
            ),
            check(&[("edit_file", "a.rs")])
        );
        assert_eq!(
            call("NotebookEdit", json!({"notebook_path": "n.ipynb"})),
            check(&[("edit_file", "n.ipynb")])
        );
        assert_eq!(
            call("Glob", json!({"pattern": "src/**/*.env", "path": "lib"})),
            check(&[("list_dir", "lib"), ("list_dir", "lib/src")])
        );
        for (tool, input) in [
            ("Glob", json!({"pattern": "../../**/*.env", "path": "src"})),
            ("Glob", json!({"pattern": "**/../../*"})),
            ("Grep", json!({"pattern": "x", "glob": "{..,.}/../*"})),
        ] {
            assert!(
                matches!(call(tool, input.clone()), Plan::Ask(_)),
                "{tool} {input}"
            );
        }
        assert!(matches!(
            call("Grep", json!({"pattern": "a..b"})),
            Plan::Check(_)
        ));
        assert!(matches!(
            call("Agent", json!({"prompt": "x", "isolation": "remote"})),
            Plan::Ask(_)
        ));
        assert_eq!(call("Agent", json!({"prompt": "x"})), Plan::NoEffect);
        for isolation in [json!("REMOTE"), json!(["remote"]), json!("cloud")] {
            assert!(matches!(
                call("Task", json!({"prompt": "x", "isolation": isolation})),
                Plan::Ask(_)
            ));
        }
        assert_eq!(
            call("Agent", json!({"prompt": "x", "isolation": "worktree"})),
            Plan::NoEffect
        );
        assert_eq!(
            call("Agent", json!({"prompt": "x", "isolation": null})),
            Plan::NoEffect
        );
        assert_eq!(call("TaskOutput", json!({"task_id": "1"})), Plan::NoEffect);
        assert_eq!(
            call("Glob", json!({"pattern": "**/*.rs"})),
            check(&[("list_dir", ".")])
        );
        assert_eq!(
            call("Glob", json!({"pattern": "C:/Users/x/*"})),
            check(&[("list_dir", "."), ("list_dir", "C:/Users/x")])
        );
        assert_eq!(
            call("Grep", json!({"pattern": "KEY", "path": ".env"})),
            check(&[("grep", ".env")])
        );
        assert_eq!(
            call("Grep", json!({"pattern": "KEY", "glob": "other\\*.txt"})),
            check(&[("grep", "."), ("grep", "./other")])
        );
        assert_eq!(
            call(
                "WebFetch",
                json!({"url": "https://example.com", "prompt": "p"})
            ),
            check(&[("web_fetch", "https://example.com")])
        );
        assert_eq!(
            call("WebSearch", json!({"query": "q"})),
            check(&[("web_search", WEB_SEARCH_TARGET)])
        );
        assert_eq!(call("TodoWrite", json!({"todos": []})), Plan::NoEffect);
    }

    #[test]
    fn cc_2_unknown_tools_and_missing_fields_ask() {
        for (tool, input) in [
            ("mcp__github__create_issue", json!({})),
            ("SomeFutureTool", json!({"x": 1})),
            ("Read", json!({})),
            ("Read", json!({"file_path": ""})),
            ("Write", json!({"file_path": 5})),
            ("Bash", json!({"cmd": "rm -rf /"})),
        ] {
            assert!(
                matches!(call(tool, input.clone()), Plan::Ask(_)),
                "{tool} {input}"
            );
        }
    }

    #[test]
    fn cc_3_broken_input_is_an_error_not_a_pass() {
        for bad in [
            &b"not json"[..],
            br#"{"tool_name":"Bash"}"#,
            br#"{"hook_event_name":"PreToolUse","tool_input":{}}"#,
            br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":"rm"}"#,
            br#"{"hook_event_name":"PreToolUse","tool_name":"","tool_input":{}}"#,
        ] {
            assert!(read_call(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let other = read_call(br#"{"hook_event_name":"PostToolUse","tool_name":"Bash"}"#).unwrap();
        assert_eq!(other.plan, Plan::NotATool);
    }

    #[test]
    fn cc_4_answers_never_allow() {
        assert_eq!(Answer::Silent.to_json(), None);
        let ask: Value =
            serde_json::from_str(&Answer::Ask("why".into()).to_json().unwrap()).unwrap();
        assert_eq!(ask["hookSpecificOutput"]["permissionDecision"], "ask");
        assert_eq!(ask["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(
            ask["hookSpecificOutput"]["permissionDecisionReason"],
            "ArkadianGuard: why"
        );
        let deny: Value =
            serde_json::from_str(&Answer::Deny("x".into()).to_json().unwrap()).unwrap();
        assert_eq!(deny["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    #[test]
    fn dev_2_warnings_reach_the_user_beside_every_answer_and_decide_nothing() {
        let warnings = [
            "the rules are \u{1b}[31mnot used".to_owned(),
            "b".to_owned(),
        ];
        let read = |answer: &Answer, warnings: &[String]| -> Value {
            serde_json::from_str(&answer.with_warnings(warnings).unwrap()).unwrap()
        };
        assert_eq!(
            read(&Answer::Silent, &warnings),
            json!({"systemMessage": "ArkadianGuard: ⚠ the rules are \\u{1b}[31mnot used · ⚠ b"})
        );
        for answer in [
            Answer::Ask("why".into()),
            Answer::Deny("why".into()),
            Answer::Replace(json!("x"), "why".into()),
            Answer::FailureNote("why".into()),
        ] {
            let mut told = read(&answer, &warnings);
            let plain: Value = serde_json::from_str(&answer.to_json().unwrap()).unwrap();
            assert!(plain.get("systemMessage").is_none());
            assert!(
                told.as_object_mut()
                    .unwrap()
                    .remove("systemMessage")
                    .is_some()
            );
            assert_eq!(told, plain, "the answer itself stays the same");
        }
        for long in ["é", "\u{1b}"] {
            let long = read(&Answer::Silent, &[long.repeat(20_000)]);
            let told = long["systemMessage"].as_str().unwrap();
            assert!(told.ends_with('…') && told.chars().count() < 1100);
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/claude-code")
                .join(name),
        )
        .unwrap()
    }

    #[test]
    fn cc_1_the_task_list_of_claude_code_needs_no_question_and_tools_that_act_do() {
        for (tool, input) in [
            (
                "TaskCreate",
                json!({"subject": "Fix the login", "description": "x"}),
            ),
            (
                "TaskUpdate",
                json!({"taskId": "1", "status": "in_progress"}),
            ),
            ("TaskList", json!({})),
            ("TaskGet", json!({"taskId": "1"})),
        ] {
            assert_eq!(call(tool, input), Plan::NoEffect, "{tool}");
        }
        for tool in [
            "Monitor",
            "REPL",
            "Workflow",
            "CronCreate",
            "ScheduleWakeup",
            "SendMessage",
            "EnterWorktree",
            "LSP",
            "taskcreate",
            "TaskCreate ",
            "mcp__x__TaskCreate",
        ] {
            assert!(
                matches!(call(tool, json!({"command": "ls"})), Plan::Ask(_)),
                "{tool}"
            );
        }
    }

    #[test]
    fn cc_1_real_claude_code_inputs() {
        let plan = |name: &str| read_call(&fixture(name)).unwrap().plan;
        assert_eq!(
            plan("pre-read.json"),
            check(&[("read_file", "I:\\work\\app\\src\\app.py")])
        );
        assert_eq!(plan("pre-bash.json"), Plan::Shell("echo hello".into()));
        assert_eq!(
            plan("pre-powershell.json"),
            Plan::Shell("echo hello".into())
        );
        assert!(matches!(plan("pre-grep.json"), Plan::Check(_)));
        for post in ["post-read.json", "post-grep.json", "post-bash.json"] {
            assert!(matches!(plan(post), Plan::Output(_)), "{post}");
        }
        for post in ["post-write.json", "post-edit.json"] {
            assert!(matches!(plan(post), Plan::Output(_)), "{post}");
        }
        let failed = br#"{"hook_event_name":"PostToolUseFailure","tool_name":"Bash","error":"Exit code 2\nx"}"#;
        assert_eq!(
            read_call(failed).unwrap().plan,
            Plan::Failure("Exit code 2\nx".into())
        );
    }

    #[test]
    fn cc_11_secrets_in_tool_results_are_replaced_in_the_same_shape() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let response = |name: &str| -> (String, Value) {
            let v: Value = serde_json::from_slice(&fixture(name)).unwrap();
            (
                v["tool_name"].as_str().unwrap().to_owned(),
                v["tool_response"].clone(),
            )
        };
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let (_, mut r) = response("post-read.json");
        r["file"]["content"] = Value::String(format!("token = \"{secret}\"\n"));
        let (out, rules_used) = redact_output(&r, &Scanner::code(rules)).expect("redacted");
        let text = out["file"]["content"].as_str().unwrap();
        assert!(
            !text.contains(secret) && text.contains("[[ARKGUARD:"),
            "{text}"
        );
        assert!(!rules_used.is_empty());
        assert_eq!(keys(&out), keys(&r));
        assert_eq!(keys(&out["file"]), keys(&r["file"]));
        assert_eq!(out["file"]["numLines"], r["file"]["numLines"]);
        let (_, mut r) = response("post-bash.json");
        r["stderr"] = Value::String(format!("auth failed for {secret}"));
        let (out, _) = redact_output(&r, &Scanner::code(rules)).unwrap();
        assert!(!out["stderr"].as_str().unwrap().contains(secret));
        assert_eq!(out["stdout"], r["stdout"]);
        assert_eq!(keys(&out), keys(&r));
        let (_, mut r) = response("post-grep.json");
        r["content"] = Value::String(format!("src\\a.py:1:KEY = '{secret}'"));
        let (out, _) = redact_output(&r, &Scanner::code(rules)).unwrap();
        assert!(!out["content"].as_str().unwrap().contains(secret));
        let notebook =
            json!({"type": "notebook", "file": {"cells": [{"source": format!("k = '{secret}'")}]}});
        let (out, _) = redact_output(&notebook, &Scanner::code(rules)).unwrap();
        assert!(!out.to_string().contains(secret));
        let image = json!({"type": "image", "file": {"base64": "iVBORw0KGgo".repeat(10)}});
        assert!(redact_output(&image, &Scanner::code(rules)).is_none());
        let (_, r) = response("post-read.json");
        assert!(redact_output(&r, &Scanner::code(rules)).is_none());
        assert!(redact_output(&json!({"type": "image"}), &Scanner::code(rules)).is_none());
        let a: Value = serde_json::from_str(
            &Answer::Replace(json!({"stdout": "x"}), "why".into())
                .to_json()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(a["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert_eq!(a["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "x");
    }

    #[test]
    fn cc_5_settings_run_every_tool_through_the_hook_and_fail_closed() {
        let s: Value = serde_json::from_str(&claude_settings(
            Path::new("C:\\Program Files\\ArkadianGuard\\arkguard.exe"),
            Path::new("I:\\work\\app"),
        ))
        .unwrap();
        assert_eq!(s["disableAllHooks"], false);
        let group = &s["hooks"]["PreToolUse"][0];
        assert_eq!(group["matcher"], "*");
        let hook = &group["hooks"][0];
        assert_eq!(hook["type"], "command");
        assert_eq!(hook["onFailure"], "block");
        assert_eq!(hook["timeout"], HOOK_TIMEOUT_SECONDS);
        assert_eq!(
            hook["command"],
            "C:\\Program Files\\ArkadianGuard\\arkguard.exe"
        );
        assert_eq!(
            hook["args"],
            json!(["hook", "claude-code", "--workspace", "I:\\work\\app"])
        );
        let post = &s["hooks"]["PostToolUse"][0];
        assert_eq!(post["matcher"], "*");
        let failure = &s["hooks"]["PostToolUseFailure"][0];
        assert_eq!(failure["hooks"][0]["args"], hook["args"]);
        assert_eq!(post["hooks"][0]["onFailure"], "block");
        assert_eq!(post["hooks"][0]["args"], hook["args"]);
    }

    #[test]
    fn cc_5_the_plugin_hooks_are_the_run_settings_with_the_session_folder() {
        let plugin: Value =
            serde_json::from_str(include_str!("../../../plugin/claude-code/hooks/hooks.json"))
                .unwrap();
        let mut expected: Value = serde_json::from_str::<Value>(&claude_settings(
            Path::new("${CLAUDE_PLUGIN_ROOT}/native/arkguard.exe"),
            Path::new("${CLAUDE_PROJECT_DIR}"),
        ))
        .unwrap()["hooks"]
            .clone();
        let events = expected.as_object_mut().unwrap();
        events.remove("SessionStart");
        for groups in events.values_mut() {
            for group in groups.as_array_mut().unwrap() {
                for hook in group["hooks"].as_array_mut().unwrap() {
                    hook["args"][2] = json!("--project");
                }
            }
        }
        assert_eq!(plugin["hooks"], expected);
        let manifest: Value = serde_json::from_str(include_str!(
            "../../../plugin/claude-code/.claude-plugin/plugin.json"
        ))
        .unwrap();
        assert_eq!(manifest["name"], "arkguard");
        assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest["license"], "Apache-2.0");
        let plugin_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugin/claude-code");
        assert!(plugin_root.join("hooks").is_dir());
        assert!(!plugin_root.join("bin").exists());
    }

    #[test]
    fn cc_11_a_text_past_the_finding_cap_is_withheld_whole() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let mut text = "AKIAARKGUARDFAKE0001 ".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("late ghp_ARKGUARDFAKE000000000000000000000000");
        let response = json!({"stdout": text, "stderr": "", "code": 0});
        let (out, used) = redact_output(&response, &Scanner::code(rules)).unwrap();
        assert_eq!(out["stdout"], WITHHELD);
        assert!(used.contains(&"too-many-findings".to_owned()), "{used:?}");
        let shown = out.to_string();
        assert!(!shown.contains("ARKGUARDFAKE"), "{shown}");
    }

    #[test]
    fn cc_11_a_failed_scan_withholds_every_text() {
        let response = json!({"stdout": "API_TOKEN=real", "stderr": "x", "code": 1});
        let (out, used) = redact_guarded(&response, || panic!("scanner bug")).unwrap();
        assert_eq!(out["stdout"], WITHHELD_UNCHECKED);
        assert_eq!(out["stderr"], WITHHELD_UNCHECKED);
        assert_eq!(out["code"], 1);
        assert_eq!(used, ["scanner-failed"]);
        assert!(redact_guarded(&response, || None).is_none());
        let hex = "ab12".repeat(20);
        let response = json!({
            "base64": hex,
            "image": {"type": "image", "data": hex},
            "API_TOKEN=realvalue": "x",
            "AKIAIOSFODNN7EXAMPLE": "x",
        });
        let (out, _) = redact_guarded(&response, || panic!("scanner bug")).unwrap();
        let text = out.to_string();
        assert!(
            !text.contains(&hex) && !text.contains("realvalue") && !text.contains("AKIA"),
            "{text}"
        );
        assert_eq!(out["base64"], WITHHELD_UNCHECKED);
    }

    #[test]
    fn cc_11_hidden_fields_and_split_secrets_are_scanned() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let token = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let picture = "iVBORw0KGgo".repeat(10);
        let r = json!({"type": "image", "file": {"base64": picture}, "note": {"type": "image", "base64": format!("key {token}")}});
        let (out, _) = redact_output(&r, &Scanner::code(rules)).unwrap();
        assert_eq!(out["file"]["base64"], picture.as_str());
        assert!(!out.to_string().contains(token), "{out}");
        let key = json!({"cells": [{"source": [
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "MIIEowIBAAKCAQEAARKGUARDFAKE\n",
            "-----END RSA PRIVATE KEY-----\n"
        ]}]});
        let (out, used) = redact_output(&key, &Scanner::code(rules)).unwrap();
        assert!(!out.to_string().contains("ARKGUARDFAKE"), "{out}");
        assert!(used.contains(&"split-secret".to_owned()), "{used:?}");
        let one = json!({"source": [format!("t = '{token}'\n"), "x = 1\n"]});
        let (out, _) = redact_output(&one, &Scanner::code(rules)).unwrap();
        assert_eq!(
            (
                out["source"][1].as_str(),
                out["source"].as_array().unwrap().len()
            ),
            (Some("x = 1\n"), 2)
        );
        assert!(redact_output(&json!({"lines": ["a\n", "b\n"]}), &Scanner::code(rules)).is_none());
    }

    #[test]
    fn dat_1_a_result_that_holds_only_old_placeholders_is_not_changed_again() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let prose = Scanner {
            rules,
            level: crate::secrets::Tier::Loose,
            off: Default::default(),
        };
        let own = "[[ARKGUARD:secret-assignment:1]]";
        let old = json!({"content": format!("password={own}\nPASSWORD=\"{own}\"\n"), "lines": [format!("password={own}"), "\n"]});
        assert!(redact_output(&old, &prose).is_none());
    }

    #[test]
    fn dat_1_a_value_split_off_from_an_old_placeholder_is_withheld() {
        let prose = Scanner {
            rules: crate::secrets::SecretRules::builtin().unwrap(),
            level: crate::secrets::Tier::Loose,
            off: Default::default(),
        };
        let own = "[[ARKGUARD:secret-assignment:1]]";
        let split = json!({"lines": [format!("password={own}"), "hunter2"]});
        let (out, used) = redact_output(&split, &prose).unwrap();
        assert!(!out.to_string().contains("hunter2"), "{out}");
        assert_eq!(used, ["split-secret"]);
        let (out, _) =
            redact_output(&json!({"a": format!("password={own}hunter2")}), &prose).unwrap();
        assert!(!out.to_string().contains("hunter2"), "{out}");
    }

    #[test]
    fn cc_16_grep_for_a_token_prefix_asks() {
        for pattern in [
            "^ghp_A",
            "token = \"GHP_",
            "AKIA[0-9A-Z]{2}",
            "BEGIN RSA PRIVATE KEY",
        ] {
            assert!(
                matches!(call("Grep", json!({"pattern": pattern})), Plan::Ask(_)),
                "{pattern}"
            );
        }
        assert!(matches!(
            call("Grep", json!({"pattern": "x", "head_limit": 2})),
            Plan::Ask(_)
        ));
        assert!(matches!(
            call("Grep", json!({"pattern": "x", "offset": 1})),
            Plan::Ask(_)
        ));
        for pattern in ["fn main", "api_key", "TODO"] {
            assert!(
                matches!(call("Grep", json!({"pattern": pattern})), Plan::Check(_)),
                "{pattern}"
            );
        }
        assert!(matches!(
            call("Glob", json!({"pattern": "**/ghp_*"})),
            Plan::Check(_)
        ));
        for pattern in [
            "{..,.}/*",
            "{C:/Users/x/.ssh,src}/*",
            "{src,/etc}/*",
            "{a,~}/x",
        ] {
            assert!(
                matches!(call("Glob", json!({"pattern": pattern})), Plan::Ask(_)),
                "{pattern}"
            );
        }
        assert!(matches!(
            call("Glob", json!({"pattern": "src/**/*.{rs,toml}"})),
            Plan::Check(_)
        ));
    }
}
