use crate::agent_ops;
use crate::agent_policy::{Decision, fold_shell_quotes};
use crate::digest::{sha256_hex, sha256_hex_parts};
use crate::explorer::{is_private, parse, walk_parents};
use crate::local_history::{self, Reason, RunGuard};
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::WorkspaceRoot;
use crate::secrets::{SecretRules, Tier};
use crate::snapshot::workspace_id;
use crate::text::is_hidden_char;
use crate::view::{TextLine, ViewLimits, file_lines_at};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::OnceLock;

pub const MAX_LINE_BYTES: usize = 8 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
pub const NO_CWD_EXE_SEARCH: &str = "NoDefaultCurrentDirectoryInExePath";
pub const NOT_AT_ROOT: &str = "TERMINAL-NOT-AT-ROOT";
pub const CANNOT_CHECK: &str = "TERMINAL-CANNOT-CHECK";
pub const OUTPUT_PREFIX: &str = "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n";
const OWN_ENV_PREFIX: &str = "ARKGUARD_";
const KEPT_OWN_ENV: &[&str] = &["ARKGUARD_HOME"];
const POWERSHELL: &[&str] = &["WindowsPowerShell", "v1.0", "powershell.exe"];
const TASKKILL: &str = "taskkill.exe";
const ASK_ID_LEN: usize = 16;
const CD_WORDS: &[&str] = &["cd", "chdir", "sl", "set-location"];
const CLEAR_WORDS: &[&str] = &["cls", "clear", "clear-host"];
const PWD_WORDS: &[&str] = &["pwd", "get-location", "gl"];
const CD_REFUSED: &[char] = &[';', '|', '&', '<', '>', '`', '$', '*', '?', '"', '%'];

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    pub rule_id: String,
    pub reason: String,
    pub lowered: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Step {
    Nothing,
    Folder {
        folder: String,
        display: String,
    },
    Clear,
    Pwd {
        display: String,
    },
    Denied {
        verdict: Verdict,
    },
    Ask {
        verdict: Verdict,
        ask_id: String,
    },
    Started {
        verdict: Verdict,
        history: Option<String>,
    },
}

pub struct RunPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env_remove: Vec<OsString>,
    pub env_set: Vec<(OsString, OsString)>,
    pub line_hash: String,
    pub folder: String,
    pub verdict: Verdict,
    pub history: Option<String>,
    pub warnings: Vec<String>,
    pub guard: Option<RunGuard>,
}

pub enum Next {
    Done(Step),
    Run(Box<RunPlan>),
}

pub fn check_line(line: &str) -> Result<(), OpError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(err(
            ErrorKind::Input,
            format!(
                "the command is longer than {} KB — not checked, not run",
                MAX_LINE_BYTES / 1024
            ),
        ));
    }
    if line.contains(['\n', '\r']) {
        return Err(err(
            ErrorKind::Input,
            "the terminal runs one line at a time — a command with more than one line is not run",
        ));
    }
    if let Some(c) = line.chars().find(|c| c.is_control()) {
        return Err(err(
            ErrorKind::Input,
            format!(
                "the command holds a control character (U+{:04X}) — not run",
                u32::from(c)
            ),
        ));
    }
    if let Some(c) = line.chars().find(|c| is_hidden_char(*c)) {
        return Err(err(
            ErrorKind::Input,
            format!(
                "the command holds a hidden or direction-changing character (U+{:04X}), so what you see is not what would run — not run",
                u32::from(c)
            ),
        ));
    }
    Ok(())
}

fn rules() -> Result<&'static SecretRules, OpError> {
    SecretRules::builtin().map_err(|e| {
        err(
            ErrorKind::Internal,
            format!("built-in secret rules are damaged: {e} — reinstall the program"),
        )
    })
}

pub fn folder_path(root: &WorkspaceRoot, folder: &str) -> Result<PathBuf, OpError> {
    if folder.is_empty() {
        return Ok(root.path().to_path_buf());
    }
    let rules = rules()?;
    let safe = parse(folder)?;
    let parts: Vec<&str> = safe.as_str().split('/').collect();
    if parts.iter().any(|p| is_private(rules, p)) {
        return Err(err(
            ErrorKind::Refused,
            "this folder holds private data (for example Git or SSH settings), so the terminal does not work in it",
        ));
    }
    walk_parents(root, &parts)
}

pub fn display(root: &WorkspaceRoot, folder: &str) -> String {
    let name = root
        .path()
        .file_name()
        .map_or_else(|| root.display(), |n| n.to_string_lossy().into_owned());
    if folder.is_empty() {
        name
    } else {
        format!("{name}\\{}", folder.replace('/', "\\"))
    }
}

fn unquote(text: &str) -> &str {
    let t = text.trim();
    for q in ['"', '\''] {
        if t.len() >= 2 && t.starts_with(q) && t.ends_with(q) {
            return &t[1..t.len() - 1];
        }
    }
    t
}

fn under_root<'a>(root: &WorkspaceRoot, path: &'a str) -> Option<&'a str> {
    let base = root.display();
    let base = base.trim_end_matches(['\\', '/']);
    let head = path.get(..base.len())?;
    if !head.eq_ignore_ascii_case(base) {
        return None;
    }
    let rest = &path[base.len()..];
    (rest.is_empty() || rest.starts_with(['\\', '/'])).then_some(rest)
}

pub fn resolve_cd(root: &WorkspaceRoot, folder: &str, arg: &str) -> Result<String, OpError> {
    let arg = unquote(arg);
    if arg.is_empty() {
        return Ok(String::new());
    }
    if arg.contains(CD_REFUSED) || arg.starts_with('~') || arg == "-" {
        return Err(err(
            ErrorKind::Input,
            "cd takes one folder of this project (for example cd src or cd ..) — nothing else",
        ));
    }
    let b = arg.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    let (start, rest): (Vec<String>, &str) = if drive || arg.starts_with(['\\', '/']) {
        match under_root(root, arg) {
            Some(rest) => (Vec::new(), rest),
            None => {
                return Err(err(
                    ErrorKind::Refused,
                    "that folder is outside the project — the terminal stays inside the project folder",
                ));
            }
        }
    } else if folder.is_empty() {
        (Vec::new(), arg)
    } else {
        (folder.split('/').map(str::to_owned).collect(), arg)
    };
    let mut parts = start;
    for part in rest.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(err(
                        ErrorKind::Refused,
                        "that folder is above the project folder — the terminal stays inside the project",
                    ));
                }
            }
            name => parts.push(name.to_owned()),
        }
    }
    let rel = parts.join("/");
    if rel.is_empty() {
        return Ok(rel);
    }
    let safe = parse(&rel)?;
    folder_path(root, safe.as_str())?;
    Ok(safe.as_str().to_owned())
}

fn builtin(root: &WorkspaceRoot, folder: &str, line: &str) -> Result<Option<Step>, OpError> {
    let lower = line.to_ascii_lowercase();
    let (word, arg) = match lower.split_once(char::is_whitespace) {
        Some((w, _)) => (w.to_owned(), line[w.len()..].trim()),
        None => (lower.clone(), ""),
    };
    let glued = ["cd..", "cd\\", "cd/"]
        .iter()
        .find(|g| word.starts_with(**g))
        .map(|_| line[2..].trim());
    if CD_WORDS.contains(&word.as_str()) || glued.is_some() {
        let target = glued.unwrap_or(arg);
        let next = resolve_cd(root, folder, target)?;
        let display = display(root, &next);
        return Ok(Some(Step::Folder {
            folder: next,
            display,
        }));
    }
    if arg.is_empty() && CLEAR_WORDS.contains(&word.as_str()) {
        return Ok(Some(Step::Clear));
    }
    if arg.is_empty() && PWD_WORDS.contains(&word.as_str()) {
        return Ok(Some(Step::Pwd {
            display: folder_path(root, folder)?.display().to_string(),
        }));
    }
    Ok(None)
}

pub fn check(
    env: &Env,
    root: &WorkspaceRoot,
    folder: &str,
    line: &str,
) -> Result<Verdict, OpError> {
    check_line(line)?;
    let folded = fold_shell_quotes(line);
    let mut forms = vec![line.to_owned()];
    if folded != line {
        forms.push(folded);
    }
    let mut worst: Option<Verdict> = None;
    for form in &forms {
        let verdict = match agent_ops::eval(env, root, form, ".") {
            Ok(v) => Verdict {
                decision: v.verdict.decision,
                rule_id: v.verdict.rule_id.clone(),
                reason: v.verdict.reason.clone(),
                lowered: v.verdict.lowered,
                warnings: v.warnings,
            },
            Err(e) if e.kind == ErrorKind::Input => Verdict {
                decision: Decision::RequireApproval,
                rule_id: CANNOT_CHECK.to_owned(),
                reason: e.message,
                lowered: false,
                warnings: Vec::new(),
            },
            Err(e) => return Err(e),
        };
        if worst.as_ref().is_none_or(|w| verdict.decision > w.decision) {
            worst = Some(verdict);
        }
    }
    let mut verdict = worst.ok_or_else(|| err(ErrorKind::Internal, "no check was made"))?;
    if !folder.is_empty() && verdict.decision < Decision::RequireApproval {
        verdict.decision = Decision::RequireApproval;
        verdict.rule_id = NOT_AT_ROOT.to_owned();
        verdict.reason = format!(
            "the command runs in {}, but ArkadianGuard checks the paths a command names from the project folder — what it names cannot be checked from there (type cd to go back)",
            display(root, folder)
        );
        verdict.lowered = false;
    }
    Ok(verdict)
}

fn ask_nonce() -> Result<&'static [u8; 32], OpError> {
    static NONCE: OnceLock<[u8; 32]> = OnceLock::new();
    if let Some(n) = NONCE.get() {
        return Ok(n);
    }
    let mut fresh = [0u8; 32];
    getrandom::fill(&mut fresh).map_err(|e| {
        err(
            ErrorKind::Internal,
            format!("cannot make a random value for the approval ({e}) — the command was not run"),
        )
    })?;
    Ok(NONCE.get_or_init(|| fresh))
}

pub fn ask_id(
    root: &WorkspaceRoot,
    folder: &str,
    line: &str,
    rule_id: &str,
) -> Result<String, OpError> {
    let nonce = ask_nonce()?;
    let wid = workspace_id(root);
    Ok(sha256_hex_parts(&[
        nonce,
        wid.as_bytes(),
        folder.as_bytes(),
        rule_id.as_bytes(),
        line.as_bytes(),
    ])[..ASK_ID_LEN]
        .to_owned())
}

pub fn line_hash(line: &str) -> String {
    sha256_hex(line.as_bytes())
}

struct Mark<'a> {
    root: &'a WorkspaceRoot,
    folder: &'a str,
    hash: &'a str,
}

fn audit(
    env: &Env,
    mark: &Mark<'_>,
    rule: Option<&str>,
    result: &str,
    detail: Option<String>,
    warnings: &mut Vec<String>,
) -> bool {
    env.audit(
        AuditRecord {
            action: "terminal-command".to_owned(),
            target: Some(display(mark.root, mark.folder)),
            input_hash: Some(mark.hash.to_owned()),
            rules: rule.map(|r| vec![r.to_owned()]).unwrap_or_default(),
            result: result.to_owned(),
            detail,
            ..AuditRecord::default()
        },
        warnings,
    )
}

fn system_file(parts: &[&str], root: &WorkspaceRoot) -> Result<PathBuf, OpError> {
    let system = arkguard_winsec::system_folder().map_err(|e| {
        err(
            ErrorKind::Storage,
            format!("cannot find the Windows system folder ({e}) — the terminal does not guess where Windows is"),
        )
    })?;
    let mut path = system;
    for part in parts {
        path.push(part);
    }
    if !path.is_file() {
        return Err(err(
            ErrorKind::NotFound,
            format!(
                "{} was not found — the terminal needs Windows PowerShell",
                path.display()
            ),
        ));
    }
    let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let project = std::fs::canonicalize(root.path()).unwrap_or_else(|_| root.path().to_path_buf());
    if real.starts_with(&project) || path.starts_with(root.path()) {
        return Err(err(
            ErrorKind::Refused,
            format!("{} is inside the project, so it is not run", path.display()),
        ));
    }
    Ok(path)
}

pub fn powershell_exe(root: &WorkspaceRoot) -> Result<PathBuf, OpError> {
    system_file(POWERSHELL, root)
}

pub fn taskkill_exe(root: &WorkspaceRoot) -> Result<PathBuf, OpError> {
    system_file(&[TASKKILL], root)
}

pub fn removed_env() -> Vec<OsString> {
    std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            upper.starts_with(OWN_ENV_PREFIX) && !KEPT_OWN_ENV.contains(&upper.as_str())
        })
        .collect()
}

pub fn shell_path(root: &WorkspaceRoot, path_var: &OsStr) -> Result<OsString, OpError> {
    let ws = agent_ops::workspace(root)?;
    let kept = crate::agent_adapter::outside_dirs(path_var, &ws)
        .into_iter()
        .filter(|dir| !dir.as_os_str().to_string_lossy().contains([';', '"']));
    std::env::join_paths(kept).map_err(|e| {
        err(
            ErrorKind::Internal,
            format!("cannot build the shell's PATH ({e}) — the command was not run"),
        )
    })
}

pub fn shell_env(root: &WorkspaceRoot) -> Result<Vec<(OsString, OsString)>, OpError> {
    let path = shell_path(root, &std::env::var_os("PATH").unwrap_or_default())?;
    Ok(vec![
        (OsString::from("PATH"), path),
        (OsString::from(NO_CWD_EXE_SEARCH), OsString::from("1")),
    ])
}

pub fn shell_args(line: &str) -> Vec<String> {
    vec![
        "-NoLogo".to_owned(),
        "-NoProfile".to_owned(),
        "-NonInteractive".to_owned(),
        "-Command".to_owned(),
        format!("{OUTPUT_PREFIX}{line}"),
    ]
}

pub fn submit(
    env: &Env,
    root: &WorkspaceRoot,
    folder: &str,
    line: &str,
    approved: Option<&str>,
) -> Result<Next, OpError> {
    check_line(line)?;
    let line = line.trim();
    if line.is_empty() {
        return Ok(Next::Done(Step::Nothing));
    }
    if let Some(step) = builtin(root, folder, line)? {
        return Ok(Next::Done(step));
    }
    let cwd = folder_path(root, folder).map_err(|e| {
        err(
            e.kind,
            format!(
                "the terminal's folder {} cannot be used now ({}) — type cd to go back to the project folder",
                display(root, folder),
                e.message
            ),
        )
    })?;
    let verdict = check(env, root, folder, line)?;
    let hash = line_hash(line);
    let mark = Mark {
        root,
        folder,
        hash: &hash,
    };
    let mut warnings = verdict.warnings.clone();
    let rule = Some(verdict.rule_id.as_str());
    let summary = Some(format!("{} {}", verdict.decision, verdict.rule_id));
    match verdict.decision {
        Decision::Deny => {
            audit(env, &mark, rule, "denied", summary, &mut warnings);
            let mut verdict = verdict.clone();
            verdict.warnings = warnings;
            return Ok(Next::Done(Step::Denied { verdict }));
        }
        Decision::RequireApproval => {
            let id = ask_id(root, folder, line, &verdict.rule_id)?;
            if approved != Some(id.as_str()) {
                audit(env, &mark, rule, "asked", summary, &mut warnings);
                let mut verdict = verdict.clone();
                verdict.warnings = warnings;
                return Ok(Next::Done(Step::Ask {
                    verdict,
                    ask_id: id,
                }));
            }
        }
        Decision::Allow | Decision::AllowWithAudit => {}
    }
    let program = powershell_exe(root)?;
    let env_set = shell_env(root)?;
    let history = local_history::checkpoint(env, root, &Reason::BeforeTerminal)
    .map_err(|e| {
        err(
            e.kind,
            format!(
                "Local history could not save a point before the command ({}) — the command was not run; fix it or turn local history off",
                e.message
            ),
        )
    })?
    .map(|p| p.subject);
    let guard = match local_history::running(env, root) {
        Ok(g) => Some(g),
        Err(e) if local_history::settings(env, root).enabled => {
            return Err(err(
                e.kind,
                format!(
                    "this command could not be marked for local history ({}) — the command was not run, so a restore cannot happen while it changes files; fix it or turn local history off",
                    e.message
                ),
            ));
        }
        Err(e) => {
            warnings.push(format!(
                "this command could not be marked for local history ({}) — a restore is not blocked while it runs",
                e.message
            ));
            None
        }
    };
    let result = if verdict.decision == Decision::RequireApproval {
        "started-approved"
    } else {
        "started"
    };
    if !audit(env, &mark, rule, result, summary, &mut warnings) {
        return Err(err(
            ErrorKind::Storage,
            format!(
                "could not record the audit — the command was not run: {}",
                warnings.join(" · ")
            ),
        ));
    }
    let mut verdict = verdict;
    verdict.warnings.clone_from(&warnings);
    Ok(Next::Run(Box::new(RunPlan {
        program,
        args: shell_args(line),
        cwd,
        env_remove: removed_env(),
        env_set,
        line_hash: hash,
        folder: folder.to_owned(),
        verdict,
        history,
        warnings,
        guard,
    })))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Ending {
    Exited { code: i32 },
    NoCode,
    Stopped,
    OutputLimit,
    StartFailed { reason: String },
}

impl Ending {
    pub fn text(&self) -> String {
        match self {
            Ending::Exited { code } => format!("exit code {code}"),
            Ending::NoCode => "ended without an exit code".to_owned(),
            Ending::Stopped => "stopped by you".to_owned(),
            Ending::OutputLimit => format!(
                "stopped: the output passed {} MB — the line that reached the limit and everything after it are not shown",
                MAX_OUTPUT_BYTES / (1024 * 1024)
            ),
            Ending::StartFailed { reason } => format!("could not start: {reason}"),
        }
    }
}

pub fn finish(
    env: &Env,
    root: &WorkspaceRoot,
    plan_folder: &str,
    hash: &str,
    ending: &Ending,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let result = match ending {
        Ending::Exited { code: 0 } => "ok",
        Ending::Exited { .. } | Ending::NoCode => "failed",
        Ending::Stopped | Ending::OutputLimit => "stopped",
        Ending::StartFailed { .. } => "not-started",
    };
    let mark = Mark {
        root,
        folder: plan_folder,
        hash,
    };
    audit(env, &mark, None, result, Some(ending.text()), &mut warnings);
    warnings
}

fn terminal_limits() -> ViewLimits {
    ViewLimits {
        lines_per_file: 100_000,
        lines_total: 100_000,
        chars_per_line: 4_000,
        chars_total: 4 * MAX_OUTPUT_BYTES,
    }
}

#[derive(Debug, Default)]
pub struct Output {
    text: String,
    bytes: usize,
    rendered: usize,
    lines: Vec<TextLine>,
    dirty_from: Option<usize>,
    total: usize,
    secrets: usize,
    withheld: bool,
    truncated: bool,
    full: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Chunk {
    pub start: usize,
    pub lines: Vec<TextLine>,
    pub total: usize,
    pub secrets: usize,
    pub withheld: bool,
    pub truncated: bool,
    pub full: bool,
}

fn same_line(a: &TextLine, b: &TextLine) -> bool {
    a.segments == b.segments && a.truncated == b.truncated
}

impl Output {
    pub fn push(&mut self, piece: &[u8]) -> bool {
        if self.full {
            return false;
        }
        let piece = piece.strip_suffix(b"\r").unwrap_or(piece);
        let room = MAX_OUTPUT_BYTES.saturating_sub(self.bytes);
        if piece.len() >= room {
            self.full = true;
            return false;
        }
        self.text.push_str(&String::from_utf8_lossy(piece));
        self.text.push('\n');
        self.bytes += piece.len() + 1;
        if self.bytes >= MAX_OUTPUT_BYTES {
            self.full = true;
            return false;
        }
        true
    }

    pub fn is_full(&self) -> bool {
        self.full
    }

    pub fn needs_render(&self) -> bool {
        self.rendered != self.text.len()
    }

    pub fn render(&mut self, rules: &SecretRules) {
        let shown = file_lines_at(&self.text, rules, terminal_limits(), Tier::Loose);
        let first_changed = if shown.withheld {
            Some(0)
        } else {
            self.lines
                .iter()
                .zip(&shown.lines)
                .position(|(a, b)| !same_line(a, b))
                .or_else(|| {
                    (shown.lines.len() != self.lines.len())
                        .then(|| self.lines.len().min(shown.lines.len()))
                })
        };
        if let Some(at) = first_changed {
            self.dirty_from = Some(self.dirty_from.map_or(at, |d| d.min(at)));
        }
        self.lines = shown.lines;
        self.total = shown.total_lines;
        self.secrets = shown.secrets;
        self.withheld = shown.withheld;
        self.truncated = shown.truncated;
        self.rendered = self.text.len();
    }

    pub fn chunk(&mut self, from: usize) -> Chunk {
        let start = self
            .dirty_from
            .take()
            .map_or(from, |d| d.min(from))
            .min(self.lines.len());
        Chunk {
            start,
            lines: self.lines[start..].to_vec(),
            total: self.total,
            secrets: self.secrets,
            withheld: self.withheld,
            truncated: self.truncated,
            full: self.full,
        }
    }
}

#[derive(Debug, Default)]
pub struct PipeLines {
    partial: Vec<u8>,
    scanned: usize,
}

impl PipeLines {
    pub fn feed(&mut self, bytes: &[u8], mut push: impl FnMut(&[u8]) -> bool) -> bool {
        self.partial.extend_from_slice(bytes);
        let mut used = 0;
        let mut from = self.scanned;
        while let Some(at) = self.partial[from..].iter().position(|b| *b == b'\n') {
            let end = from + at;
            if !push(&self.partial[used..end]) {
                self.partial.clear();
                self.scanned = 0;
                return false;
            }
            used = end + 1;
            from = used;
        }
        self.partial.drain(..used);
        self.scanned = self.partial.len();
        if self.partial.len() >= MAX_OUTPUT_BYTES {
            let all = std::mem::take(&mut self.partial);
            self.scanned = 0;
            return push(&all);
        }
        true
    }

    pub fn finish(&mut self, mut push: impl FnMut(&[u8]) -> bool) -> bool {
        self.scanned = 0;
        if self.partial.is_empty() {
            return true;
        }
        let all = std::mem::take(&mut self.partial);
        push(&all)
    }
}

pub fn render_rules() -> Result<&'static SecretRules, OpError> {
    rules()
}

pub fn echo(line: &str) -> Result<Vec<TextLine>, OpError> {
    let shown = file_lines_at(line.trim(), rules()?, terminal_limits(), Tier::Loose);
    if shown.withheld {
        return Err(err(
            ErrorKind::Refused,
            "the command holds more secret-like values than the checker can count — not shown, not run",
        ));
    }
    Ok(shown.lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::tests::setup;
    use crate::view::Segment;
    use std::fs;
    use std::path::Path;

    fn same_place(a: &Path, b: &Path) -> bool {
        a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
    }

    fn text_of(lines: &[TextLine]) -> String {
        lines
            .iter()
            .map(|l| {
                l.segments
                    .iter()
                    .map(|s| match s {
                        Segment::Text { text } => text.clone(),
                        Segment::Secret { rule_id, .. } => format!("[{rule_id}]"),
                        Segment::Hidden { code } => format!("<{code}>"),
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn user_rules(s: &crate::ops::tests::Setup, text: &str) {
        let plan = agent_ops::rules_import_plan(&s.env, &s.root, text).unwrap();
        agent_ops::rules_import(&s.env, &s.root, text, &plan.plan_id).unwrap();
    }

    fn audit_log(s: &crate::ops::tests::Setup) -> String {
        fs::read_dir(&s.env.dirs.logs)
            .unwrap()
            .map(|e| fs::read_to_string(e.unwrap().path()).unwrap_or_default())
            .collect()
    }

    fn step(next: Next) -> Step {
        match next {
            Next::Done(step) => step,
            Next::Run(plan) => Step::Started {
                verdict: plan.verdict,
                history: plan.history,
            },
        }
    }

    #[test]
    fn ide_5_allowed_commands_run_and_risky_ones_ask_first() {
        let s = setup();
        let v = check(&s.env, &s.root, "", "Write-Output hi").unwrap();
        assert!(v.decision <= Decision::AllowWithAudit, "{v:?}");
        let Next::Run(plan) = submit(&s.env, &s.root, "", "Write-Output hi", None).unwrap() else {
            panic!("an allowed command must run");
        };
        assert_eq!(
            plan.args.last().unwrap(),
            &format!("{OUTPUT_PREFIX}Write-Output hi")
        );
        assert!(same_place(&plan.cwd, s.root.path()));
        let risky = "New-Item made.txt";
        let asked = step(submit(&s.env, &s.root, "", risky, None).unwrap());
        let Step::Ask {
            verdict,
            ask_id: id,
        } = asked
        else {
            panic!("a command outside the allowlist must ask: {asked:?}");
        };
        assert_eq!(verdict.decision, Decision::RequireApproval);
        assert!(!verdict.rule_id.is_empty() && !verdict.reason.is_empty());
        assert!(matches!(
            step(submit(&s.env, &s.root, "", risky, Some("0000000000000000")).unwrap()),
            Step::Ask { .. }
        ));
        assert!(matches!(
            step(submit(&s.env, &s.root, "", "New-Item other.txt", Some(&id)).unwrap()),
            Step::Ask { .. }
        ));
        assert!(matches!(
            step(submit(&s.env, &s.root, "", risky, Some(&id)).unwrap()),
            Step::Started { .. }
        ));
        for cmd in [
            "type .env",
            "git push origin main",
            "Remove-Item -Recurse src",
        ] {
            let v = check(&s.env, &s.root, "", cmd).unwrap();
            assert!(v.decision >= Decision::RequireApproval, "{cmd}: {v:?}");
        }
    }

    #[test]
    fn ide_5_denied_commands_never_run_and_say_why() {
        let s = setup();
        user_rules(&s, "DENY cmd:write-output blocked*\n");
        let denied = step(submit(&s.env, &s.root, "", "Write-Output blocked now", None).unwrap());
        let Step::Denied { verdict } = denied else {
            panic!("a denied command must not run: {denied:?}");
        };
        assert_eq!(verdict.decision, Decision::Deny);
        assert_eq!(verdict.rule_id, "CUSTOM-L1");
        let id = ask_id(&s.root, "", "Write-Output blocked now", "CUSTOM-L1").unwrap();
        assert!(matches!(
            step(submit(&s.env, &s.root, "", "Write-Output blocked now", Some(&id)).unwrap()),
            Step::Denied { .. }
        ));
        assert!(matches!(
            step(submit(&s.env, &s.root, "", "Write-Output fine", None).unwrap()),
            Step::Started { .. }
        ));
    }

    #[test]
    fn ide_5_multi_line_control_hidden_and_long_input_is_refused() {
        let s = setup();
        for bad in [
            "Write-Output a\nRemove-Item -Recurse src",
            "Write-Output a\rRemove-Item src",
            "Write-Output a\u{0007}",
            "Write-Output \u{202e}txt.exe",
            &format!("Write-Output {}", "a".repeat(MAX_LINE_BYTES)),
        ] {
            let e = submit(&s.env, &s.root, "", bad, None).err().unwrap();
            assert_eq!(e.kind, ErrorKind::Input, "{bad:?}: {e:?}");
        }
        assert!(check_line("Write-Output \"a b\" 'c'").is_ok());
        assert!(matches!(
            step(submit(&s.env, &s.root, "", "   ", None).unwrap()),
            Step::Nothing
        ));
    }

    #[test]
    fn ide_6_the_folder_stays_inside_the_project_without_links_or_private_folders() {
        let s = setup();
        let r = s.root.path();
        fs::create_dir_all(r.join("src").join("deep")).unwrap();
        fs::create_dir_all(r.join(".git")).unwrap();
        assert_eq!(resolve_cd(&s.root, "", "src").unwrap(), "src");
        assert_eq!(resolve_cd(&s.root, "src", "deep").unwrap(), "src/deep");
        assert_eq!(resolve_cd(&s.root, "src/deep", "..\\..").unwrap(), "");
        assert_eq!(resolve_cd(&s.root, "src", "").unwrap(), "");
        assert_eq!(
            resolve_cd(&s.root, "", "\"src\\deep\"").unwrap(),
            "src/deep"
        );
        let absolute = r.join("src").display().to_string();
        assert_eq!(resolve_cd(&s.root, "", &absolute).unwrap(), "src");
        for (from, to, kind) in [
            ("", "..", ErrorKind::Refused),
            ("src", "..\\..", ErrorKind::Refused),
            ("", "C:\\Windows", ErrorKind::Refused),
            ("", ".git", ErrorKind::Refused),
            ("", "missing", ErrorKind::NotFound),
            ("", "src; Remove-Item x", ErrorKind::Input),
            ("", "~", ErrorKind::Input),
            ("", "$env:TEMP", ErrorKind::Input),
        ] {
            assert_eq!(
                resolve_cd(&s.root, from, to).unwrap_err().kind,
                kind,
                "{from} → {to}"
            );
        }
        let outside = tempfile::tempdir().unwrap();
        if make_link(&r.join("jump"), outside.path()) {
            assert_eq!(
                resolve_cd(&s.root, "", "jump").unwrap_err().kind,
                ErrorKind::Refused
            );
            fs::create_dir_all(outside.path().join("inner")).unwrap();
            assert!(resolve_cd(&s.root, "", "jump/inner").is_err());
        }
        let Step::Folder {
            folder,
            display: shown,
        } = step(submit(&s.env, &s.root, "", "cd src\\deep", None).unwrap())
        else {
            panic!("cd is done by ArkadianGuard");
        };
        assert_eq!(folder, "src/deep");
        assert!(shown.ends_with("\\src\\deep"), "{shown}");
        assert!(matches!(
            step(submit(&s.env, &s.root, "src", "cd..", None).unwrap()),
            Step::Folder { folder, .. } if folder.is_empty()
        ));
        assert!(matches!(
            step(submit(&s.env, &s.root, "src", "cd", None).unwrap()),
            Step::Folder { folder, .. } if folder.is_empty()
        ));
        assert!(matches!(
            step(submit(&s.env, &s.root, "", "cls", None).unwrap()),
            Step::Clear
        ));
        assert!(
            matches!(step(submit(&s.env, &s.root, "src", "pwd", None).unwrap()), Step::Pwd { display } if display.ends_with("src"))
        );
        let sub = check(&s.env, &s.root, "src", "Write-Output hi").unwrap();
        assert_eq!(
            (sub.decision, sub.rule_id.as_str()),
            (Decision::RequireApproval, NOT_AT_ROOT)
        );
        let Next::Run(plan) = submit(
            &s.env,
            &s.root,
            "src",
            "Write-Output hi",
            Some(&ask_id(&s.root, "src", "Write-Output hi", NOT_AT_ROOT).unwrap()),
        )
        .unwrap() else {
            panic!("an approved command runs");
        };
        assert!(same_place(&plan.cwd, &r.join("src")));
        fs::remove_dir_all(r.join("src").join("deep")).unwrap();
        let gone = submit(&s.env, &s.root, "src/deep", "Write-Output hi", None)
            .err()
            .unwrap();
        assert!(gone.message.contains("type cd"), "{}", gone.message);
    }

    #[test]
    fn ide_6_the_shell_is_windows_powershell_from_the_system_folder() {
        let s = setup();
        if !cfg!(windows) {
            return;
        }
        let exe = powershell_exe(&s.root).unwrap();
        let system = arkguard_winsec::system_folder().unwrap();
        assert!(exe.starts_with(&system), "{}", exe.display());
        assert!(
            exe.display()
                .to_string()
                .to_ascii_lowercase()
                .ends_with("\\windowspowershell\\v1.0\\powershell.exe")
        );
        assert!(taskkill_exe(&s.root).unwrap().starts_with(&system));
        let args = shell_args("Get-Date");
        assert_eq!(
            &args[..4],
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
        );
        assert!(
            !args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("-ExecutionPolicy"))
        );
        assert!(
            args.iter()
                .all(|a| !a.eq_ignore_ascii_case("-EncodedCommand"))
        );
        let inside = WorkspaceRoot::open(&system).unwrap();
        assert_eq!(
            powershell_exe(&inside).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn ide_7_output_lines_hide_secret_values() {
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let rules = render_rules().unwrap();
        let mut out = Output::default();
        assert!(out.push(b"plain line\r"));
        assert!(out.push(format!("TOKEN = \"{key}\"").as_bytes()));
        out.render(rules);
        let first = out.chunk(0);
        let shown = text_of(&first.lines);
        assert!(!shown.contains("ARKGUARDFAKE0123"), "{shown}");
        assert!(shown.starts_with("plain line\nTOKEN = "), "{shown}");
        assert_eq!(first.secrets, 1);
        assert_eq!(out.chunk(first.lines.len()).lines.len(), 0);
        let echoed = text_of(&echo(&format!("Write-Output 'TOKEN = \"{key}\"'")).unwrap());
        assert!(echoed.starts_with("Write-Output 'TOKEN = "), "{echoed}");
        assert!(!echoed.contains("ARKGUARDFAKE0123"), "{echoed}");
        let mut pem = Output::default();
        assert!(pem.push(b"-----BEGIN RSA PRIVATE KEY-----"));
        assert!(pem.push(b"MIIEowIBAAKCAQEAARKGUARDFAKEbase64bodylinexxxxxxxxxxxxxxxxxxxx"));
        pem.render(rules);
        let partial = text_of(&pem.chunk(0).lines);
        assert!(!partial.contains("ARKGUARDFAKEbase64"), "{partial}");
        assert!(pem.push(b"-----END RSA PRIVATE KEY-----"));
        pem.render(rules);
        assert!(!text_of(&pem.chunk(2).lines).contains("ARKGUARDFAKE"));
        let mut big = Output::default();
        let piece = vec![b'x'; 16 * 1024];
        let mut pushed = 0;
        while big.push(&piece) {
            pushed += 1;
        }
        assert!(big.is_full());
        assert!(pushed * (piece.len() + 1) <= MAX_OUTPUT_BYTES);
        assert!(!big.push(b"more"));
    }

    #[test]
    fn ide_8_every_command_is_audited_by_hash_and_history_saves_a_point_first() {
        let s = setup();
        local_history::set_enabled(&s.env, &s.root, true).unwrap();
        let line = "Write-Output audited";
        let Next::Run(plan) = submit(&s.env, &s.root, "", line, None).unwrap() else {
            panic!("allowed");
        };
        assert_eq!(plan.line_hash, line_hash(line));
        let point = plan.history.clone().unwrap();
        assert!(point.contains("terminal"), "{point}");
        drop(plan);
        let log = audit_log(&s);
        assert!(log.contains("terminal-command"), "{log}");
        assert!(log.contains(&line_hash(line)));
        assert!(
            !log.contains(line),
            "the command text is not written to the audit log"
        );
        assert!(
            finish(
                &s.env,
                &s.root,
                "",
                &line_hash(line),
                &Ending::Exited { code: 3 }
            )
            .is_empty()
        );
        let log = audit_log(&s);
        assert!(log.contains("exit code 3"), "{log}");
        submit(&s.env, &s.root, "", "New-Item asked.txt", None).unwrap();
        assert!(audit_log(&s).contains("\"asked\""));
        user_rules(&s, "DENY cmd:write-output nope*\n");
        submit(&s.env, &s.root, "", "Write-Output nope", None).unwrap();
        assert!(audit_log(&s).contains("\"denied\""));
        local_history::set_enabled(&s.env, &s.root, false).unwrap();
        let Next::Run(off) = submit(&s.env, &s.root, "", "Write-Output again", None).unwrap()
        else {
            panic!("allowed");
        };
        assert!(off.history.is_none());
    }

    #[test]
    fn ide_6_own_settings_are_not_passed_to_the_shell() {
        let names: Vec<String> = removed_env()
            .iter()
            .map(|n| n.to_string_lossy().to_ascii_uppercase())
            .collect();
        assert!(names.iter().all(|n| n.starts_with(OWN_ENV_PREFIX)));
        assert!(!names.iter().any(|n| n == "ARKGUARD_HOME"));
    }

    #[test]
    fn ide_6_the_shell_path_keeps_only_absolute_folders_outside_the_project() {
        if !cfg!(windows) {
            return;
        }
        let s = setup();
        let r = s.root.path();
        fs::create_dir_all(r.join("bin")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let system = arkguard_winsec::system_folder().unwrap();
        let var = std::env::join_paths([
            PathBuf::from("."),
            PathBuf::from("bin"),
            PathBuf::from("\\bin"),
            r.to_path_buf(),
            r.join("bin"),
            outside.path().to_path_buf(),
            system.clone(),
            outside.path().join("missing"),
        ])
        .unwrap();
        let kept: Vec<PathBuf> =
            std::env::split_paths(&shell_path(&s.root, &var).unwrap()).collect();
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert!(same_place(&kept[0], outside.path()), "{kept:?}");
        assert!(same_place(&kept[1], &system), "{kept:?}");
        let Next::Run(plan) = submit(&s.env, &s.root, "", "Write-Output hi", None).unwrap() else {
            panic!("allowed");
        };
        assert!(
            plan.env_set
                .iter()
                .any(|(k, v)| k == NO_CWD_EXE_SEARCH && v == "1")
        );
        let path = &plan.env_set.iter().find(|(k, _)| k == "PATH").unwrap().1;
        assert!(
            std::env::split_paths(path)
                .all(|d| d.is_absolute() && !d.starts_with(r) && !same_place(&d, r))
        );
    }

    #[cfg(windows)]
    fn shell_runs(s: &crate::ops::tests::Setup, env_set: &[(OsString, OsString)]) -> String {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new(powershell_exe(&s.root).unwrap());
        c.args(shell_args("arkguardplanted"))
            .current_dir(s.root.path())
            .stdin(std::process::Stdio::null())
            .creation_flags(0x0800_0000);
        for (k, v) in env_set {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    #[cfg(windows)]
    #[test]
    fn ide_6_a_program_planted_in_the_project_is_not_run_by_its_bare_name() {
        let s = setup();
        let r = s.root.path();
        fs::write(r.join("arkguardplanted.bat"), "@echo PLANTED-RAN\r\n").unwrap();
        let system = arkguard_winsec::system_folder().unwrap();
        let raw = std::env::join_paths([PathBuf::from("."), r.to_path_buf(), system]).unwrap();
        let unfiltered = shell_runs(&s, &[(OsString::from("PATH"), raw.clone())]);
        assert!(unfiltered.contains("PLANTED-RAN"), "{unfiltered}");
        let filtered = shell_runs(
            &s,
            &[
                (OsString::from("PATH"), shell_path(&s.root, &raw).unwrap()),
                (OsString::from(NO_CWD_EXE_SEARCH), OsString::from("1")),
            ],
        );
        assert!(!filtered.contains("PLANTED-RAN"), "{filtered}");
        assert!(filtered.contains("arkguardplanted"), "{filtered}");
    }

    #[test]
    fn ide_7_output_and_echo_hide_shell_style_secrets() {
        let rules = render_rules().unwrap();
        let bearer = "ARKGUARDFAKEtoken0123456789";
        let lines = [
            "plain words stay".to_owned(),
            format!("retrying with Bearer {bearer}"),
            "login: admin/hunter22".to_owned(),
            "DB_PASSWORD   hunter2".to_owned(),
        ];
        let mut out = Output::default();
        for l in &lines {
            assert!(out.push(l.as_bytes()));
        }
        out.render(rules);
        let chunk = out.chunk(0);
        let shown = text_of(&chunk.lines);
        assert!(
            shown.starts_with("plain words stay\nretrying with Bearer "),
            "{shown}"
        );
        for secret in [bearer, "hunter2", "admin/"] {
            assert!(!shown.contains(secret), "{secret}: {shown}");
        }
        assert_eq!(chunk.secrets, 3, "{shown}");
        let strict = text_of(
            &file_lines_at(&lines.join("\n"), rules, terminal_limits(), Tier::Strict).lines,
        );
        assert!(
            strict.contains("hunter22") && strict.contains("DB_PASSWORD   hunter2"),
            "{strict}"
        );
        let echoed =
            text_of(&echo(&format!("curl -H 'Authorization: Bearer {bearer}' x")).unwrap());
        assert!(!echoed.contains(bearer), "{echoed}");
        assert!(echoed.starts_with("curl -H "), "{echoed}");
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        for text in [
            format!("TOKEN = \"{key}\""),
            format!("export GH={key}"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAARKGUARDFAKEbase64bodylinexxxxxxxxxxxxxxxxxxxx\n-----END RSA PRIVATE KEY-----".to_owned(),
            "password = \"ARKGUARD-FAKE-s3cret\"".to_owned(),
            "AWS_SECRET_ACCESS_KEY=ARKGUARDFAKEwJalrXUtnFEMIK7MDENGbPxRfiCY".to_owned(),
        ] {
            let tight = rules.scan_text(&text).findings;
            let loose = rules.scan_prose(&text).findings;
            assert!(!tight.is_empty(), "{text}");
            for f in &tight {
                assert!(
                    (f.start..f.end).all(|at| loose.iter().any(|l| l.start <= at && at < l.end)),
                    "{text}: {} not hidden at the shell level",
                    f.rule_id
                );
            }
        }
    }

    #[test]
    fn ide_7_a_long_line_is_scanned_whole_across_read_pieces() {
        let rules = render_rules().unwrap();
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let mut line = "x".repeat(16 * 1024 - 20);
        line.push_str(&format!(" {key} end"));
        let bytes = line.as_bytes();
        let cut = 16 * 1024;
        let at = line.find(key).unwrap();
        assert!(at < cut && cut < at + key.len());
        let mut split = Output::default();
        assert!(split.push(&bytes[..cut]));
        assert!(split.push(&bytes[cut..]));
        split.render(rules);
        let broken = split.chunk(0);
        assert_eq!(broken.secrets, 0, "a token cut by a line break is not seen");
        let mut out = Output::default();
        let mut pipe = PipeLines::default();
        let mut whole = bytes.to_vec();
        whole.extend_from_slice(b"\nnext line\npartial");
        for piece in whole.chunks(8 * 1024) {
            assert!(pipe.feed(piece, |l| out.push(l)));
        }
        assert!(pipe.finish(|l| out.push(l)));
        out.render(rules);
        let chunk = out.chunk(0);
        assert_eq!(chunk.secrets, 1);
        assert_eq!(chunk.total, 3);
        let shown = text_of(&chunk.lines);
        assert!(
            shown.ends_with("\nnext line\npartial"),
            "{}",
            &shown[shown.len() - 40..]
        );
        assert!(!shown.contains("ARKGUARDFAKE0123"));
        let mut huge = PipeLines::default();
        let mut pushed = Vec::new();
        assert!(!huge.feed(&vec![b'y'; MAX_OUTPUT_BYTES], |l| {
            pushed.push(l.len());
            false
        }));
        assert_eq!(pushed, [MAX_OUTPUT_BYTES]);
    }

    #[test]
    fn ide_7_a_secret_on_the_line_that_reaches_the_cap_never_shows_even_in_part() {
        let rules = render_rules().unwrap();
        let key = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let filler = vec![b'x'; 1023];
        let mut out = Output::default();
        let lines = MAX_OUTPUT_BYTES / 1024 - 1;
        for _ in 0..lines {
            assert!(out.push(&filler));
        }
        let last = format!("{} {key} end", "x".repeat(1000));
        let room = MAX_OUTPUT_BYTES - lines * 1024;
        let at = last.find(key).unwrap();
        assert!(at < room && room < at + key.len());
        assert!(!out.push(last.as_bytes()));
        assert!(out.is_full());
        out.render(rules);
        let chunk = out.chunk(0);
        assert!(chunk.full);
        assert_eq!(chunk.total, lines);
        let shown = text_of(&chunk.lines);
        for part in ["ghp_", "ARKG", "FAKE", " end"] {
            assert!(!shown.contains(part), "{part} shown");
        }
        assert!(Ending::OutputLimit.text().contains("not shown"));
        let mut exact = Output::default();
        assert!(!exact.push(&vec![b'y'; MAX_OUTPUT_BYTES]));
        exact.render(rules);
        assert_eq!(exact.chunk(0).total, 0);
    }

    #[test]
    fn ide_7_output_with_too_many_secret_like_values_is_hidden_and_says_why() {
        let rules = render_rules().unwrap();
        let mut out = Output::default();
        assert!(out.push(b"plain first line"));
        out.render(rules);
        let first = out.chunk(0);
        assert!(!first.withheld);
        assert_eq!(text_of(&first.lines), "plain first line");
        for _ in 0..=crate::secrets::MAX_FINDINGS_PER_TEXT {
            assert!(out.push(b"AKIAARKGUARDFAKE0001"));
        }
        out.render(rules);
        let hidden = out.chunk(first.lines.len());
        assert!(hidden.withheld);
        assert_eq!(hidden.start, 0);
        assert!(hidden.lines.is_empty());
        let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui");
        let script = fs::read_to_string(ui.join("terminal.js")).unwrap();
        assert!(
            script.contains("if (chunk.withheld && !flagged.withheld)")
                && script.contains("note(t('term.withheld'), 'red')"),
            "the terminal screen tells the user when output is withheld"
        );
        let text = fs::read_to_string(ui.join("i18n").join("en.js")).unwrap();
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("'term.withheld':"))
            .unwrap();
        assert!(
            line.contains("too many secret-like values") && line.contains("none of it is shown"),
            "{line}"
        );
    }

    #[test]
    fn ide_7_lines_fed_one_byte_at_a_time_stay_whole() {
        let mut pipe = PipeLines::default();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for b in b"first line\nsecond\r\n\nlast" {
            assert!(pipe.feed(std::slice::from_ref(b), |l| {
                got.push(l.to_vec());
                true
            }));
        }
        assert!(pipe.finish(|l| {
            got.push(l.to_vec());
            true
        }));
        let want: [&[u8]; 4] = [b"first line", b"second\r", b"", b"last"];
        assert_eq!(got, want);
    }

    #[test]
    fn ide_8_a_command_is_not_run_when_local_history_cannot_mark_it() {
        let s = setup();
        local_history::set_enabled(&s.env, &s.root, true).unwrap();
        fs::create_dir_all(&s.env.dirs.state).unwrap();
        fs::write(s.env.dirs.state.join("history-running"), "not a folder").unwrap();
        let line = "Write-Output marked";
        let e = submit(&s.env, &s.root, "", line, None).err().unwrap();
        assert!(e.message.contains("was not run"), "{}", e.message);
        assert!(!audit_log(&s).contains("\"started\""));
        local_history::set_enabled(&s.env, &s.root, false).unwrap();
        let Next::Run(plan) = submit(&s.env, &s.root, "", line, None).unwrap() else {
            panic!("allowed");
        };
        assert!(plan.guard.is_none());
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("could not be marked")),
            "{:?}",
            plan.warnings
        );
    }

    #[test]
    fn ide_5_an_approval_is_bound_to_the_rule_and_this_run_of_the_program() {
        let s = setup();
        let line = "New-Item made.txt";
        let Step::Ask {
            verdict,
            ask_id: id,
        } = step(submit(&s.env, &s.root, "", line, None).unwrap())
        else {
            panic!("asks");
        };
        assert_eq!(id, ask_id(&s.root, "", line, &verdict.rule_id).unwrap());
        assert_ne!(id, ask_id(&s.root, "", line, "OTHER-RULE").unwrap());
        let wid = workspace_id(&s.root);
        let guessed =
            sha256_hex_parts(&[wid.as_bytes(), b"", line.as_bytes()])[..ASK_ID_LEN].to_owned();
        assert_ne!(id, guessed);
        assert!(matches!(
            step(submit(&s.env, &s.root, "", line, Some(&guessed)).unwrap()),
            Step::Ask { .. }
        ));
        user_rules(&s, "ASK cmd:new-item made*\n");
        let Step::Ask {
            verdict: changed,
            ask_id: new_id,
        } = step(submit(&s.env, &s.root, "", line, Some(&id)).unwrap())
        else {
            panic!("a changed rule asks again");
        };
        assert_ne!(changed.rule_id, verdict.rule_id);
        assert_ne!(new_id, id);
        assert!(matches!(
            step(submit(&s.env, &s.root, "", line, Some(&new_id)).unwrap()),
            Step::Started { .. }
        ));
    }

    #[cfg(windows)]
    fn make_link(link: &Path, target: &Path) -> bool {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
            || std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|o| o.status.success())
    }

    #[cfg(not(windows))]
    fn make_link(link: &Path, target: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}
