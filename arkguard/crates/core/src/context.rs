use crate::PRODUCT_NAME;
use crate::digest::sha256_hex;
use crate::logs::{self, AuditRecord, SecurityRecord};
use crate::ops::{Env, ErrorKind, OpError, SavedFile, input, rules, write_user_file};
use crate::paths::{SafePath, WorkspaceRoot};
use crate::redact::{Numbering, Placeholder, redact};
use crate::scope::compile_glob;
use crate::secrets::SecretRules;
use crate::snapshot::workspace_id;
use crate::text::{Decoded, decode, is_hidden_char};
use crate::workspace::{DirRules, ReadError, WalkLimits, index_workspace, read_file_bounded};
use arkguard_winsec::WinSecError;
use globset::GlobMatcher;
use serde::Serialize;
use std::path::Path;

pub const DEFAULT_MAX_FILES: usize = 20;
pub const DEFAULT_MAX_BYTES: u64 = 200 * 1024;
pub const DEFAULT_PER_FILE_BYTES: u64 = 100 * 1024;
const MAX_TASK_CHARS: usize = 4_000;
const MAX_INCLUDE: usize = 64;
const MAX_SCORED_FILES: usize = 5_000;
const MAX_SCORE_READ: u64 = 256 * 1024;
const MAX_WORDS: usize = 32;
const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "this", "that", "from", "into", "file", "files", "code", "make",
    "add", "fix", "use", "new", "please", "should", "when",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextRequest {
    pub task: String,
    pub include: Vec<String>,
    pub max_files: usize,
    pub max_bytes: u64,
    pub per_file_bytes: u64,
}

impl ContextRequest {
    pub fn new(task: &str, include: Vec<String>) -> Self {
        ContextRequest {
            task: task.to_owned(),
            include,
            max_files: DEFAULT_MAX_FILES,
            max_bytes: DEFAULT_MAX_BYTES,
            per_file_bytes: DEFAULT_PER_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BlockReason {
    Sensitive { rule_id: String },
    GitIgnored,
    TooLarge { size: u64, max: u64 },
    Binary,
    InvalidEncoding,
    Unreadable { detail: String },
    ScanIncomplete,
    OverBudget,
}

impl BlockReason {
    pub fn message(&self) -> String {
        match self {
            BlockReason::Sensitive { rule_id } => {
                format!("sensitive file ({rule_id}) — not sent to AI · if needed, copy only the non-secret parts yourself")
            }
            BlockReason::GitIgnored => {
                "listed in .gitignore (usually a secret or generated file) — not sent".to_owned()
            }
            BlockReason::TooLarge { size, max } => {
                format!("{size} bytes, over the per-file cap of {max} — send only the relevant part instead")
            }
            BlockReason::Binary => "binary file — not sent".to_owned(),
            BlockReason::InvalidEncoding => {
                "not UTF-8 / UTF-16 with BOM — the encoding is never guessed, so it is not sent".to_owned()
            }
            BlockReason::Unreadable { detail } => format!("unreadable ({detail})"),
            BlockReason::ScanIncomplete => {
                "more secrets than the scanner's cap — redaction would be incomplete, so the whole file is held back".to_owned()
            }
            BlockReason::OverBudget => "over the context's total size cap — choose fewer files".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncludedFile {
    pub path: SafePath,
    pub bytes: usize,
    pub score: u32,
    pub placeholders: Vec<Placeholder>,
    pub hidden_chars: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockedFile {
    pub path: SafePath,
    pub reason: BlockReason,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Selection {
    Include { patterns: Vec<String> },
    Suggested { words: Vec<String> },
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextBundle {
    pub workspace_id: String,
    pub task: String,
    pub selection: Selection,
    pub included: Vec<IncludedFile>,
    pub blocked: Vec<BlockedFile>,
    pub omitted: usize,
    pub text: String,
    pub sha256: String,
    pub not_checked: Vec<String>,
    pub warnings: Vec<String>,
}

struct Candidate {
    path: SafePath,
    git_ignored: bool,
    score: u32,
}

fn task_words(task: &str) -> Vec<String> {
    let mut words: Vec<String> = task
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(str::to_lowercase)
        .filter(|w| w.chars().count() >= 3 && !STOP_WORDS.contains(&w.as_str()))
        .collect();
    words.sort();
    words.dedup();
    words.truncate(MAX_WORDS);
    words
}

fn compile_includes(patterns: &[String]) -> Result<Vec<GlobMatcher>, OpError> {
    if patterns.len() > MAX_INCLUDE {
        return Err(input(format!("more than {MAX_INCLUDE} include entries")));
    }
    patterns
        .iter()
        .map(|p| {
            let p = p.trim().replace('\\', "/");
            if p.is_empty() || p.starts_with('/') || p.contains("..") {
                return Err(input(format!(
                    "include {p:?} must be a relative glob inside the workspace (no leading / and no ..)"
                )));
            }
            compile_glob(&p)
                .map(|g| g.compile_matcher())
                .map_err(|e| input(format!("include {p:?} is invalid: {e}")))
        })
        .collect()
}

fn validate(request: &ContextRequest) -> Result<(), OpError> {
    if request.task.chars().count() > MAX_TASK_CHARS {
        return Err(input(format!(
            "task longer than {MAX_TASK_CHARS} characters"
        )));
    }
    if !(1..=500).contains(&request.max_files) {
        return Err(input("maximum number of files must be 1–500"));
    }
    if !(1024..=16 * 1024 * 1024).contains(&request.max_bytes) {
        return Err(input("maximum total size must be 1 KiB – 16 MiB"));
    }
    if !(1024..=request.max_bytes).contains(&request.per_file_bytes) {
        return Err(input(
            "per-file size must be between 1 KiB and the maximum total size",
        ));
    }
    Ok(())
}

fn score(path: &SafePath, content: Option<&str>, words: &[String]) -> u32 {
    let p = path.as_str().to_lowercase();
    let body = content.map(str::to_lowercase);
    let mut total = 0;
    for w in words {
        if p.contains(w.as_str()) {
            total += 3;
        }
        if body.as_deref().is_some_and(|b| b.contains(w.as_str())) {
            total += 1;
        }
    }
    total
}

fn readable_text(root: &WorkspaceRoot, path: &SafePath, max: u64) -> Option<String> {
    match read_file_bounded(root, path, max).ok().map(|b| decode(&b)) {
        Some(Decoded::Text { text, .. }) => Some(text),
        _ => None,
    }
}

fn fence_for(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for ch in text.chars() {
        if ch == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

fn language(path: &SafePath) -> &str {
    path.file_name()
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| ext.len() <= 10 && ext.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or("")
}

fn render(task: &str, files: &[(SafePath, String)]) -> String {
    let mut s = format!("# Context from {PRODUCT_NAME}\n\n");
    if !task.trim().is_empty() {
        s.push_str("## Task\n\n");
        s.push_str(task.trim());
        s.push_str("\n\n");
    }
    s.push_str("> Secrets and personal data were replaced with `[[ARKGUARD:<kind>:<number>]]` — keep them as they are; never guess or invent real values\n\n");
    for (path, text) in files {
        let fence = fence_for(text);
        s.push_str(&format!("## File {path}\n\n{fence}{}\n", language(path)));
        s.push_str(text);
        if !text.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&fence);
        s.push_str("\n\n");
    }
    s
}

pub fn build(
    env: &Env,
    root: &WorkspaceRoot,
    request: &ContextRequest,
) -> Result<ContextBundle, OpError> {
    validate(request)?;
    let rules = rules()?;
    let secrets = rules.secrets;
    let matchers = compile_includes(&request.include)?;
    let words = task_words(&request.task);
    if matchers.is_empty() && words.is_empty() {
        return Err(input(
            "name the files to send (include) or write the task with words that find files (file/function names)",
        ));
    }
    let index = index_workspace(
        root,
        DirRules {
            secret_dirs: secrets.secret_dirs(),
            dependency_dirs: secrets.dependency_dirs(),
        },
        WalkLimits::default(),
    );
    let mut not_checked = vec![
        "prompt injection in the sent file contents was not checked — read it over before sending"
            .to_owned(),
    ];
    if index.truncated {
        not_checked.push("the workspace walk was incomplete (over the limit) — relevant files may not have been considered".to_owned());
    }

    let (selection, candidates) = if matchers.is_empty() {
        let mut scored = Vec::new();
        for (i, file) in index.files.iter().enumerate() {
            let content = (i < MAX_SCORED_FILES
                && secrets.classify_name(file.path.file_name()).is_none())
            .then(|| readable_text(root, &file.path, MAX_SCORE_READ))
            .flatten();
            let s = score(&file.path, content.as_deref(), &words);
            if s > 0 {
                scored.push(Candidate {
                    path: file.path.clone(),
                    git_ignored: false,
                    score: s,
                });
            }
        }
        if index.files.len() > MAX_SCORED_FILES {
            not_checked.push(format!(
                "content scoring used only the first {MAX_SCORED_FILES} files — the rest used the path name only"
            ));
        }
        scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        (Selection::Suggested { words }, scored)
    } else {
        let matches = |p: &SafePath| matchers.iter().any(|m| m.is_match(p.as_str()));
        let mut found: Vec<Candidate> = index
            .files
            .iter()
            .map(|f| (f, false))
            .chain(index.ignored_files.iter().map(|f| (f, true)))
            .filter(|(f, _)| matches(&f.path))
            .map(|(f, git_ignored)| Candidate {
                path: f.path.clone(),
                git_ignored,
                score: 0,
            })
            .collect();
        found.sort_by(|a, b| a.path.cmp(&b.path));
        (
            Selection::Include {
                patterns: request.include.clone(),
            },
            found,
        )
    };

    let mut numbering = Numbering::default();
    let task_scan = secrets.scan_prose(&request.task);
    if task_scan.truncated {
        return Err(input(
            "the task contains too many secrets — remove them from the task text first",
        ));
    }
    let task = redact(&request.task, &task_scan.findings, &mut numbering).text;

    let mut included = Vec::new();
    let mut texts = Vec::new();
    let mut blocked = Vec::new();
    let mut used = 0u64;
    let mut omitted = 0usize;
    for c in candidates {
        if included.len() >= request.max_files {
            omitted += 1;
            continue;
        }
        match take(root, secrets, &c, request, used, &mut numbering) {
            Ok((file, text)) => {
                used += file.bytes as u64;
                included.push(file);
                texts.push((c.path, text));
            }
            Err(reason) => blocked.push(BlockedFile {
                path: c.path,
                message: reason.message(),
                reason,
            }),
        }
    }
    let text = render(&task, &texts);
    let sha256 = sha256_hex(text.as_bytes());
    let wid = workspace_id(root);

    let mut warnings = Vec::new();
    for f in included.iter().filter(|f| f.hidden_chars) {
        warnings.push(format!(
            "{}: contains hidden characters (bidi / zero-width) — may hide text for the AI · check before sending",
            f.path
        ));
    }
    if omitted > 0 {
        warnings.push(format!(
            "{omitted} more matching file(s), but {} files were already included — not added",
            request.max_files
        ));
    }
    record(
        env,
        &wid,
        &included,
        &blocked,
        &sha256,
        secrets,
        &mut warnings,
    );
    Ok(ContextBundle {
        workspace_id: wid,
        task,
        selection,
        included,
        blocked,
        omitted,
        text,
        sha256,
        not_checked,
        warnings,
    })
}

fn take(
    root: &WorkspaceRoot,
    secrets: &SecretRules,
    c: &Candidate,
    request: &ContextRequest,
    used: u64,
    numbering: &mut Numbering,
) -> Result<(IncludedFile, String), BlockReason> {
    if let Some(rule) = secrets.classify_name(c.path.file_name()) {
        return Err(BlockReason::Sensitive {
            rule_id: rule.id.clone(),
        });
    }
    if c.git_ignored {
        return Err(BlockReason::GitIgnored);
    }
    let bytes = read_file_bounded(root, &c.path, request.per_file_bytes).map_err(|e| match e {
        ReadError::TooLarge { size, max } => BlockReason::TooLarge { size, max },
        other => BlockReason::Unreadable {
            detail: format!("{other:?}"),
        },
    })?;
    let text = match decode(&bytes) {
        Decoded::Text { text, .. } => text,
        Decoded::Binary => return Err(BlockReason::Binary),
        Decoded::InvalidEncoding => return Err(BlockReason::InvalidEncoding),
    };
    let scan = secrets.scan_level(
        &text,
        crate::secrets::Tier::for_file(c.path.file_name()),
        &std::collections::HashSet::new(),
    );
    if scan.truncated {
        return Err(BlockReason::ScanIncomplete);
    }
    let redacted = redact(&text, &scan.findings, numbering);
    if used + redacted.text.len() as u64 > request.max_bytes {
        return Err(BlockReason::OverBudget);
    }
    let file = IncludedFile {
        path: c.path.clone(),
        bytes: redacted.text.len(),
        score: c.score,
        placeholders: redacted.placeholders,
        hidden_chars: text.chars().any(is_hidden_char),
    };
    Ok((file, redacted.text))
}

fn record(
    env: &Env,
    wid: &str,
    included: &[IncludedFile],
    blocked: &[BlockedFile],
    sha256: &str,
    secrets: &SecretRules,
    warnings: &mut Vec<String>,
) {
    let placeholders: usize = included.iter().map(|f| f.placeholders.len()).sum();
    env.audit(
        AuditRecord {
            action: "context".to_owned(),
            target: Some(wid.to_owned()),
            input_hash: Some(sha256.to_owned()),
            rules: vec![format!("secrets={}", secrets.version)],
            result: format!(
                "included={} blocked={} placeholders={placeholders}",
                included.len(),
                blocked.len()
            ),
            ..AuditRecord::default()
        },
        warnings,
    );
    let mut events = Vec::new();
    if placeholders > 0 {
        let files = included
            .iter()
            .filter(|f| !f.placeholders.is_empty())
            .count();
        events.push(SecurityRecord {
            event: "redacted-secret".to_owned(),
            reason: format!(
                "replaced {placeholders} secret(s) in {files} file(s) before building the context"
            ),
            check: Some("context".to_owned()),
            ..SecurityRecord::default()
        });
    }
    for b in blocked {
        if let BlockReason::Sensitive { rule_id } = &b.reason {
            events.push(SecurityRecord {
                event: "sensitive-file".to_owned(),
                reason: "a sensitive file was held back from the context".to_owned(),
                check: Some("context".to_owned()),
                rule: Some(rule_id.clone()),
                path: Some(b.path.as_str().to_owned()),
                ..SecurityRecord::default()
            });
        }
    }
    for event in events {
        if let Err(e) = logs::security(&env.dirs, env.channel, &event) {
            warnings.push(format!("could not record the security event: {e}"));
            break;
        }
    }
}

pub fn save(
    env: &Env,
    bundle: &ContextBundle,
    target: &Path,
    overwrite: bool,
) -> Result<SavedFile, OpError> {
    if sha256_hex(bundle.text.as_bytes()) != bundle.sha256 {
        return Err(OpError::new(
            ErrorKind::Internal,
            "the context content does not match the sha256 it was built with — build it again",
        ));
    }
    let shown = write_user_file(target, &bundle.text, overwrite)?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "context-saved".to_owned(),
            target: Some(bundle.workspace_id.clone()),
            input_hash: Some(bundle.sha256.clone()),
            result: "written".to_owned(),
            detail: overwrite.then(|| "overwrite".to_owned()),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(SavedFile {
        path: shown,
        bytes: bundle.text.len(),
        sha256: bundle.sha256.clone(),
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct CopiedBundle {
    pub sha256: String,
    pub bytes: usize,
    pub warnings: Vec<String>,
}

pub fn copy(env: &Env, bundle: &ContextBundle) -> Result<CopiedBundle, OpError> {
    if sha256_hex(bundle.text.as_bytes()) != bundle.sha256 {
        return Err(OpError::new(
            ErrorKind::Internal,
            "the context content does not match the sha256 it was built with — build it again",
        ));
    }
    arkguard_winsec::copy_text_private(&bundle.text).map_err(|e| {
        let kind = match e {
            WinSecError::ClipboardText { .. } => ErrorKind::Input,
            WinSecError::ClipboardBusy => ErrorKind::LogBusy,
            _ => ErrorKind::Storage,
        };
        OpError::new(kind, e.to_string())
    })?;
    let mut warnings = Vec::new();
    env.audit(
        AuditRecord {
            action: "context-copied".to_owned(),
            target: Some(bundle.workspace_id.clone()),
            input_hash: Some(bundle.sha256.clone()),
            result: "clipboard-private".to_owned(),
            ..AuditRecord::default()
        },
        &mut warnings,
    );
    Ok(CopiedBundle {
        sha256: bundle.sha256.clone(),
        bytes: bundle.text.len(),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::ChainKind;
    use crate::ops::tests::setup;
    use std::fs;

    const SECRET_LINE: &str = "KEY = 'AKIAARKGUARDFAKE0001'\n";

    fn prepare(s: &crate::ops::tests::Setup) {
        let w = s.ws.path();
        fs::write(
            w.join("src").join("billing.py"),
            format!("def charge():\n    pass\n{SECRET_LINE}"),
        )
        .unwrap();
        fs::write(w.join(".env"), "TOKEN=x\n").unwrap();
        fs::write(w.join(".gitignore"), "local.txt\n").unwrap();
        fs::write(w.join("local.txt"), "billing notes\n").unwrap();
        fs::write(w.join("src").join("blob.bin"), b"\0\0billing").unwrap();
        fs::write(w.join("src").join("tis.txt"), b"billing \xc1\xd2\n").unwrap();
        fs::write(w.join("src").join("evil.md"), "billing \u{202E}hidden\n").unwrap();
    }

    #[test]
    fn dat_1_bundle_redacts_and_blocks_with_reasons() {
        let s = setup();
        prepare(&s);
        let req = ContextRequest::new(
            "fix billing charge",
            vec!["src/**".into(), ".env".into(), "local.txt".into()],
        );
        let b = build(&s.env, &s.root, &req).unwrap();
        assert!(!b.text.contains("ARKGUARDFAKE"), "{}", b.text);
        assert!(b.text.contains("[[ARKGUARD:"));
        let billing = b
            .included
            .iter()
            .find(|f| f.path.as_str() == "src/billing.py")
            .unwrap();
        assert_eq!(billing.placeholders.len(), 1);
        let reason = |p: &str| {
            b.blocked
                .iter()
                .find(|x| x.path.as_str() == p)
                .map(|x| x.reason.clone())
        };
        assert!(matches!(
            reason(".env"),
            Some(BlockReason::Sensitive { .. })
        ));
        assert_eq!(reason("local.txt"), Some(BlockReason::GitIgnored));
        assert_eq!(reason("src/blob.bin"), Some(BlockReason::Binary));
        assert_eq!(reason("src/tis.txt"), Some(BlockReason::InvalidEncoding));
        assert!(
            b.included
                .iter()
                .any(|f| f.path.as_str() == "src/evil.md" && f.hidden_chars)
        );
        assert!(b.warnings.iter().any(|w| w.contains("src/evil.md")));
        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains("ARKGUARDFAKE") && !json.contains("TOKEN=x"));
        let security = logs::verify(&s.env.dirs, ChainKind::Security).unwrap();
        assert!(security.entries >= 2, "redacted-secret + sensitive-file");
    }

    #[test]
    fn context_suggests_files_from_task_words_without_reading_sensitive_files() {
        let s = setup();
        prepare(&s);
        let b = build(
            &s.env,
            &s.root,
            &ContextRequest::new("billing: add refund to charge()", vec![]),
        )
        .unwrap();
        assert!(
            matches!(&b.selection, Selection::Suggested { words } if words.contains(&"billing".to_owned()))
        );
        assert_eq!(
            b.included.first().map(|f| f.path.as_str()),
            Some("src/billing.py")
        );
        assert!(b.included.iter().all(|f| f.path.as_str() != "local.txt"));
        assert!(!b.text.contains("ARKGUARDFAKE"));
    }

    #[test]
    fn dat_1_task_text_is_redacted_too() {
        let s = setup();
        let req = ContextRequest::new(
            &format!("use key {}", SECRET_LINE.trim()),
            vec!["src/app.py".into()],
        );
        let b = build(&s.env, &s.root, &req).unwrap();
        assert!(!b.task.contains("ARKGUARDFAKE") && !b.text.contains("ARKGUARDFAKE"));
    }

    #[test]
    fn context_limits_and_bad_input() {
        let s = setup();
        prepare(&s);
        let mut req = ContextRequest::new("x", vec!["src/**".into()]);
        req.max_files = 1;
        let b = build(&s.env, &s.root, &req).unwrap();
        assert_eq!(b.included.len(), 1);
        assert!(b.omitted > 0 && !b.warnings.is_empty());
        for bad in [
            vec!["../x".to_owned()],
            vec!["/abs".to_owned()],
            vec!["src/[".to_owned()],
        ] {
            let r = ContextRequest::new("x", bad);
            assert_eq!(
                build(&s.env, &s.root, &r).unwrap_err().kind,
                ErrorKind::Input
            );
        }
        let r = ContextRequest::new("a b", vec![]);
        assert_eq!(
            build(&s.env, &s.root, &r).unwrap_err().kind,
            ErrorKind::Input
        );
        let mut r = ContextRequest::new("x", vec!["src/**".into()]);
        r.per_file_bytes = 10;
        assert_eq!(
            build(&s.env, &s.root, &r).unwrap_err().kind,
            ErrorKind::Input
        );
    }

    #[test]
    fn context_fence_cannot_be_closed_by_file_content() {
        assert_eq!(fence_for("no ticks"), "```");
        assert_eq!(fence_for("a ```` b ` c"), "`````");
        let text = render(
            "t",
            &[(SafePath::parse("a.md").unwrap(), "```\nx\n```".to_owned())],
        );
        assert!(text.contains("````md\n```\nx\n```\n````"), "{text}");
    }

    #[test]
    fn context_bundle_is_deterministic_and_saved_without_overwrite() {
        let s = setup();
        let req = ContextRequest::new("greet", vec!["src/**".into()]);
        let a = build(&s.env, &s.root, &req).unwrap();
        let b = build(&s.env, &s.root, &req).unwrap();
        assert_eq!(a.sha256, b.sha256);
        let target = s.ws.path().join("ctx.md");
        save(&s.env, &a, &target, false).unwrap();
        assert_eq!(
            save(&s.env, &a, &target, false).unwrap_err().kind,
            ErrorKind::Refused
        );
        let mut tampered = a.clone();
        tampered.text.push_str("AKIAARKGUARDFAKE0001");
        assert_eq!(
            save(&s.env, &tampered, &target, true).unwrap_err().kind,
            ErrorKind::Internal
        );
        assert_eq!(
            copy(&s.env, &tampered).unwrap_err().kind,
            ErrorKind::Internal
        );
    }
}
