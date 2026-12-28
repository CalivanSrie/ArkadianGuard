use crate::changes::{ChangeKind, ChangeSet, ChangeSource, ItemStatus};
use crate::findings::{CheckRun, Finding};
use crate::policy::{LayerInfo, LoadedPolicy, Reduction};
use crate::verdict::{CheckState, CheckSummary, Color, Verdict};
use crate::{ENGINE_VERSION, POLICY_ENGINE_NAME, PRODUCT_NAME, release};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ETH_1: &str = "ArkadianGuard is a risk-assessment aid, not a guarantee of security — the results in this report come only from the local checks listed under \"What was checked\"";

const NEVER_CHECKED: &[&str] = &[
    "the project's tests or build were not run (the L1 isolated area does not exist in this version yet)",
    "code logic cannot be checked — the checkers catch known patterns only; a person must review",
    "no online registry was queried — dependencies are confirmed from local data only",
];

const NOT_CHECKED_RULES: &[&str] = &[
    "syntax-not-checked",
    "unchecked-file",
    "sensitive-not-tracked",
    "new-sensitive-file",
    "old-content-withheld",
    "scan-truncated",
    "incomplete-change-set",
    "deps-note",
    "no-diff",
];

pub(crate) fn leaves_unchecked(finding: &Finding) -> bool {
    NOT_CHECKED_RULES.contains(&finding.rule_id.as_str())
        || (finding.check == "integrity" && finding.rule_id == "note")
        || (finding.check == "blast-radius" && finding.rule_id == "binary-change")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Json,
    Markdown,
    Html,
}

impl Format {
    pub fn parse(value: &str) -> Option<Format> {
        match value.to_ascii_lowercase().as_str() {
            "json" => Some(Format::Json),
            "md" | "markdown" => Some(Format::Markdown),
            "html" => Some(Format::Html),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Markdown => "md",
            Format::Html => "html",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportOptions {
    pub workspace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeSetSummary {
    pub id: String,
    pub source: ChangeSource,
    pub files: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub incomplete: bool,
    pub invalid_sections: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckedScope {
    pub checks: Vec<CheckSummary>,
    pub rules_versions: BTreeMap<String, u32>,
    pub policy_hash: String,
    pub policy_layers: Vec<LayerInfo>,
    pub policy_issues: Vec<String>,
    pub reductions: Vec<Reduction>,
    pub sandbox: String,
    pub not_checked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub tool: String,
    pub engine_version: String,
    pub release_status: String,
    pub disclaimer: String,
    pub change_set: ChangeSetSummary,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub scope: CheckedScope,
    pub disclosure: Vec<String>,
    pub workspace: Option<String>,
}

fn source_label(source: &ChangeSource) -> String {
    match source {
        ChangeSource::WorkspaceSinceSnapshot { snapshot_id } => {
            format!("changes in the workspace compared with snapshot {snapshot_id}")
        }
        ChangeSource::Patch { sha256 } => {
            format!("patch (sha256 {}…)", sha256.get(..12).unwrap_or(sha256))
        }
        ChangeSource::LocalHistory { point } => {
            format!("changes in the workspace compared with local history point {point}")
        }
        ChangeSource::Git { against } => {
            format!("changes in the workspace compared with Git {against}")
        }
    }
}

fn color_label(color: Color) -> &'static str {
    match color {
        Color::Green => "🟢 green",
        Color::Yellow => "🟡 yellow",
        Color::Red => "🔴 red",
    }
}

fn state_label(state: &CheckState) -> String {
    match state {
        CheckState::Completed => "completed".to_owned(),
        CheckState::Skipped { reason } => format!("skipped ({reason})"),
        CheckState::Failed { error } => format!("failed ({error})"),
        CheckState::Missing => "did not run".to_owned(),
    }
}

fn status_label(status: &ItemStatus) -> String {
    match status {
        ItemStatus::Extracted => "extracted — not fully checked yet".to_owned(),
        ItemStatus::PartiallyParsed { reasons } => {
            format!("partially-parsed — {}", reasons.join(" · "))
        }
        ItemStatus::Invalid { reasons } => format!("invalid — {}", reasons.join(" · ")),
        ItemStatus::Blocked { reasons } => format!("blocked — {}", reasons.join(" · ")),
        ItemStatus::SafeToReview => {
            "safe-to-review — ready for human review (does not mean safe)".to_owned()
        }
    }
}

fn change_label(change: &ChangeKind) -> String {
    match change {
        ChangeKind::Added => "added".to_owned(),
        ChangeKind::Modified => "modified".to_owned(),
        ChangeKind::Deleted => "deleted".to_owned(),
        ChangeKind::Renamed { from } => format!("renamed from {from}"),
    }
}

pub fn build(
    changes: &ChangeSet,
    runs: &[CheckRun],
    verdict: &Verdict,
    policy: &LoadedPolicy,
    options: &ReportOptions,
) -> Report {
    let mut findings: Vec<Finding> = runs.iter().flat_map(|r| r.findings.clone()).collect();
    findings.sort_by(|a, b| {
        (
            std::cmp::Reverse(a.severity),
            &a.path,
            a.line,
            &a.check,
            &a.rule_id,
        )
            .cmp(&(
                std::cmp::Reverse(b.severity),
                &b.path,
                b.line,
                &b.check,
                &b.rule_id,
            ))
    });
    let mut rules_versions = BTreeMap::new();
    for run in runs {
        if let Some(v) = run.rules_version {
            rules_versions.insert(run.check.clone(), v);
        }
    }
    let mut not_checked: Vec<String> = findings
        .iter()
        .filter(|f| leaves_unchecked(f))
        .map(|f| match &f.path {
            Some(p) if !f.message.contains(p.as_str()) => format!("{p}: {}", f.message),
            _ => f.message.clone(),
        })
        .collect();
    not_checked.extend(NEVER_CHECKED.iter().map(|s| (*s).to_owned()));
    not_checked.dedup();
    let sandbox = match &changes.source {
        ChangeSource::Patch { .. } => {
            "L0 — patch parsed and compared with the real files in memory · no code run · real files not changed yet".to_owned()
        }
        ChangeSource::WorkspaceSinceSnapshot { snapshot_id } => format!(
            "the changes are already in the workspace (made by the AI) · checked without running code · can be rolled back from snapshot {snapshot_id}"
        ),
        ChangeSource::LocalHistory { point } => format!(
            "the changes are already in the workspace · can be restored from local history point {point}"
        ),
        ChangeSource::Git { against } => format!(
            "the changes are already in the workspace · compared with Git {against}"
        ),
    };
    let completed: Vec<&str> = verdict
        .checks
        .iter()
        .filter(|c| c.state == CheckState::Completed)
        .map(|c| c.check.as_str())
        .collect();
    let partial: Vec<&str> = completed
        .iter()
        .copied()
        .filter(|check| {
            findings
                .iter()
                .any(|f| f.check == *check && leaves_unchecked(f))
        })
        .collect();
    let mut disclosure = vec![
        format!(
            "checked with {PRODUCT_NAME} {ENGINE_VERSION} ({}) on this machine — no data sent out",
            release::LABEL[0]
        ),
        format!(
            "checkers that ran: {}: {}{}",
            completed.len(),
            completed.join(", "),
            if partial.is_empty() {
                String::new()
            } else {
                format!(" · could not check everything: {}", partial.join(", "))
            }
        ),
    ];
    if !rules_versions.is_empty() {
        let list: Vec<String> = rules_versions
            .iter()
            .map(|(check, v)| format!("{check} version {v}"))
            .collect();
        disclosure.push(format!("rule files: {}", list.join(", ")));
    }
    disclosure.push(format!(
        "{POLICY_ENGINE_NAME} · policy hash: {}",
        policy.hash
    ));
    disclosure.push(format!(
        "verdict: {} — {}",
        color_label(verdict.color),
        verdict.summary
    ));
    Report {
        tool: PRODUCT_NAME.to_owned(),
        engine_version: ENGINE_VERSION.to_owned(),
        release_status: release::STATUS.to_owned(),
        disclaimer: ETH_1.to_owned(),
        change_set: ChangeSetSummary {
            id: changes.id.clone(),
            source: changes.source.clone(),
            files: changes.items.len(),
            lines_added: changes.items.iter().map(|i| i.lines_added).sum(),
            lines_removed: changes.items.iter().map(|i| i.lines_removed).sum(),
            incomplete: changes.incomplete,
            invalid_sections: changes.invalid_sections.len(),
        },
        verdict: verdict.clone(),
        findings,
        scope: CheckedScope {
            checks: verdict.checks.clone(),
            rules_versions,
            policy_hash: policy.hash.clone(),
            policy_layers: policy.layers.clone(),
            policy_issues: policy.issues.iter().map(|i| i.message()).collect(),
            reductions: policy.reductions.clone(),
            sandbox,
            not_checked,
        },
        disclosure,
        workspace: options.workspace.clone(),
    }
}

pub fn render(report: &Report, format: Format) -> Result<String, String> {
    match format {
        Format::Json => serde_json::to_string_pretty(report).map_err(|e| e.to_string()),
        Format::Markdown => Ok(markdown(report)),
        Format::Html => Ok(html(report)),
    }
}

fn md(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '|' | '*' | '_' | '[' | ']' | '`' | '#' => {
                out.push('\\');
                out.push(c);
            }
            '\r' | '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn md_path(path: &str, line: Option<usize>) -> String {
    match line {
        Some(l) => format!("{}:{l}", md(path)),
        None => md(path),
    }
}

fn markdown(r: &Report) -> String {
    let mut s = String::new();
    s.push_str(&format!("# {PRODUCT_NAME} report\n\n"));
    s.push_str(&format!("> ⚠️ {}\n\n", md(&r.disclaimer)));
    s.push_str(&format!(
        "- version: {PRODUCT_NAME} {} · {}\n",
        md(&r.engine_version),
        md(&r.release_status)
    ));
    s.push_str(&format!(
        "- change set: {} — {} · {} file(s) · +{} / −{} lines\n",
        md(&r.change_set.id),
        md(&source_label(&r.change_set.source)),
        r.change_set.files,
        r.change_set.lines_added,
        r.change_set.lines_removed
    ));
    if let Some(ws) = &r.workspace {
        s.push_str(&format!("- workspace: {}\n", md(ws)));
    }
    s.push_str(&format!("- policy hash: {}\n\n", md(&r.scope.policy_hash)));

    s.push_str(&format!(
        "## Verdict: {}\n\n{}\n\n",
        color_label(r.verdict.color),
        md(&r.verdict.summary)
    ));
    if !r.verdict.reasons.is_empty() {
        s.push_str("| Color | Checker / rule | File | Details |\n|---|---|---|---|\n");
        for x in &r.verdict.reasons {
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                color_label(x.color),
                md(&format!(
                    "{}/{}",
                    x.check.as_deref().unwrap_or("-"),
                    x.rule_id.as_deref().unwrap_or("-")
                )),
                x.path
                    .as_ref()
                    .map_or("-".to_owned(), |p| md_path(p.as_str(), x.line)),
                md(&x.message)
            ));
        }
        s.push('\n');
    }
    for note in &r.verdict.notes {
        s.push_str(&format!("- note: {}\n", md(note)));
    }

    s.push_str(
        "\n## Per file (IO-4 confidence status)\n\n| File | Change | Status |\n|---|---|---|\n",
    );
    for item in &r.verdict.items {
        s.push_str(&format!(
            "| {} | {} | {} |\n",
            md(item.path.as_str()),
            md(&change_label(&item.change)),
            md(&status_label(&item.status))
        ));
    }

    s.push_str("\n## All findings\n\n| Severity | Checker / rule | File | Message | Evidence (redacted) |\n|---|---|---|---|---|\n");
    for f in &r.findings {
        s.push_str(&format!(
            "| {:?} | {} | {} | {} | {} |\n",
            f.severity,
            md(&format!("{}/{}", f.check, f.rule_id)),
            f.path
                .as_ref()
                .map_or("-".to_owned(), |p| md_path(p.as_str(), f.line)),
            md(&f.message),
            md(f.evidence.as_deref().unwrap_or("-"))
        ));
    }

    s.push_str(
        "\n## What was checked\n\n| Checker | Required | Status | Rule version | Findings |\n|---|---|---|---|---|\n",
    );
    for c in &r.scope.checks {
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            md(&c.check),
            if c.required { "yes" } else { "optional" },
            md(&state_label(&c.state)),
            c.rules_version.map_or("-".to_owned(), |v| v.to_string()),
            c.findings
        ));
    }
    s.push_str(&format!("\n- isolation: {}\n", md(&r.scope.sandbox)));
    for layer in &r.scope.policy_layers {
        s.push_str(&format!(
            "- policy layer {:?}: {:?}{}\n",
            layer.layer,
            layer.status,
            layer
                .sha256
                .as_ref()
                .map_or(String::new(), |h| format!(" (sha256 {})", md(h)))
        ));
    }
    for issue in &r.scope.policy_issues {
        s.push_str(&format!("- ⚠️ {}\n", md(issue)));
    }
    for red in &r.scope.reductions {
        s.push_str(&format!(
            "- ⚠️ protection reduced (ETH-4): {} from {} to {} (layer {:?})\n",
            md(&red.key),
            md(&red.from),
            md(&red.to),
            red.layer
        ));
    }
    s.push_str("\n### What was not checked\n\n");
    for n in &r.scope.not_checked {
        s.push_str(&format!("- {}\n", md(n)));
    }
    s.push_str("\n## Tool disclosure (ETH-3)\n\n");
    for d in &r.disclosure {
        s.push_str(&format!("- {}\n", md(d)));
    }
    s
}

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn color_class(color: Color) -> &'static str {
    match color {
        Color::Green => "green",
        Color::Yellow => "yellow",
        Color::Red => "red",
    }
}

const STYLE: &str = "body{font-family:'Segoe UI',Tahoma,sans-serif;margin:24px;color:#1b1b1b;background:#fff;line-height:1.5}\
h1{font-size:1.5em}h2{margin-top:1.6em;font-size:1.2em}table{border-collapse:collapse;width:100%;margin:8px 0}\
th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f2f2f2}\
.badge{display:inline-block;padding:2px 10px;border-radius:10px;font-weight:600}\
.green{background:#d8f5dd;color:#0b5d1e}.yellow{background:#fff3c4;color:#6b5200}.red{background:#fde0e0;color:#8a1111}\
.note{background:#f6f6f6;border-left:4px solid #999;padding:8px 12px}code{font-family:Consolas,monospace}\
@media (prefers-color-scheme:dark){body{background:#151515;color:#e6e6e6}th{background:#262626}th,td{border-color:#444}\
.note{background:#222}}";

fn html(r: &Report) -> String {
    let mut s = String::new();
    s.push_str("<!doctype html>\n<html lang=\"th\"><head><meta charset=\"utf-8\">");
    s.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
    s.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    s.push_str(&format!(
        "<title>{PRODUCT_NAME} report — {}</title>",
        esc(&r.change_set.id)
    ));
    s.push_str(&format!("<style>{STYLE}</style></head><body>\n"));
    s.push_str(&format!("<h1>{PRODUCT_NAME} report</h1>\n"));
    s.push_str(&format!(
        "<p class=\"note\">⚠️ {}</p>\n",
        esc(&r.disclaimer)
    ));
    s.push_str("<ul>");
    s.push_str(&format!(
        "<li>version: {PRODUCT_NAME} {} · {}</li>",
        esc(&r.engine_version),
        esc(&r.release_status)
    ));
    s.push_str(&format!(
        "<li>change set: <code>{}</code> — {} · {} file(s) · +{} / −{} lines</li>",
        esc(&r.change_set.id),
        esc(&source_label(&r.change_set.source)),
        r.change_set.files,
        r.change_set.lines_added,
        r.change_set.lines_removed
    ));
    if let Some(ws) = &r.workspace {
        s.push_str(&format!("<li>workspace: <code>{}</code></li>", esc(ws)));
    }
    s.push_str(&format!(
        "<li>policy hash: <code>{}</code></li></ul>\n",
        esc(&r.scope.policy_hash)
    ));

    s.push_str(&format!(
        "<h2>Verdict: <span class=\"badge {}\">{}</span></h2>\n<p>{}</p>\n",
        color_class(r.verdict.color),
        color_label(r.verdict.color),
        esc(&r.verdict.summary)
    ));
    if !r.verdict.reasons.is_empty() {
        s.push_str(
            "<table><tr><th>Color</th><th>Checker / rule</th><th>File</th><th>Details</th></tr>\n",
        );
        for x in &r.verdict.reasons {
            let place = x.path.as_ref().map_or("-".to_owned(), |p| match x.line {
                Some(l) => format!("{p}:{l}"),
                None => p.to_string(),
            });
            s.push_str(&format!(
                "<tr><td><span class=\"badge {}\">{}</span></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                color_class(x.color),
                color_label(x.color),
                esc(&format!(
                    "{}/{}",
                    x.check.as_deref().unwrap_or("-"),
                    x.rule_id.as_deref().unwrap_or("-")
                )),
                esc(&place),
                esc(&x.message)
            ));
        }
        s.push_str("</table>\n");
    }
    for note in &r.verdict.notes {
        s.push_str(&format!("<p class=\"note\">note: {}</p>\n", esc(note)));
    }

    s.push_str("<h2>Per file (IO-4 confidence status)</h2>\n<table><tr><th>File</th><th>Change</th><th>Status</th></tr>\n");
    for item in &r.verdict.items {
        s.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            esc(item.path.as_str()),
            esc(&change_label(&item.change)),
            esc(&status_label(&item.status))
        ));
    }
    s.push_str("</table>\n");

    s.push_str("<h2>All findings</h2>\n<table><tr><th>Severity</th><th>Checker / rule</th><th>File</th><th>Message</th><th>Evidence (redacted)</th></tr>\n");
    for f in &r.findings {
        let place = f.path.as_ref().map_or("-".to_owned(), |p| match f.line {
            Some(l) => format!("{p}:{l}"),
            None => p.to_string(),
        });
        s.push_str(&format!(
            "<tr><td>{:?}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>\n",
            f.severity,
            esc(&format!("{}/{}", f.check, f.rule_id)),
            esc(&place),
            esc(&f.message),
            esc(f.evidence.as_deref().unwrap_or("-"))
        ));
    }
    s.push_str("</table>\n");

    s.push_str("<h2>What was checked</h2>\n<table><tr><th>Checker</th><th>Required</th><th>Status</th><th>Rule version</th><th>Findings</th></tr>\n");
    for c in &r.scope.checks {
        s.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&c.check),
            if c.required { "yes" } else { "optional" },
            esc(&state_label(&c.state)),
            c.rules_version.map_or("-".to_owned(), |v| v.to_string()),
            c.findings
        ));
    }
    s.push_str("</table>\n<ul>");
    s.push_str(&format!("<li>isolation: {}</li>", esc(&r.scope.sandbox)));
    for layer in &r.scope.policy_layers {
        s.push_str(&format!(
            "<li>policy layer {}: {}{}</li>",
            esc(&format!("{:?}", layer.layer)),
            esc(&format!("{:?}", layer.status)),
            layer.sha256.as_ref().map_or(String::new(), |h| format!(
                " (sha256 <code>{}</code>)",
                esc(h)
            ))
        ));
    }
    for issue in &r.scope.policy_issues {
        s.push_str(&format!("<li>⚠️ {}</li>", esc(issue)));
    }
    for red in &r.scope.reductions {
        s.push_str(&format!(
            "<li>⚠️ protection reduced (ETH-4): {} from {} to {} (layer {})</li>",
            esc(&red.key),
            esc(&red.from),
            esc(&red.to),
            esc(&format!("{:?}", red.layer))
        ));
    }
    s.push_str("</ul>\n<h3>What was not checked</h3>\n<ul>");
    for n in &r.scope.not_checked {
        s.push_str(&format!("<li>{}</li>", esc(n)));
    }
    s.push_str("</ul>\n<h2>Tool disclosure (ETH-3)</h2>\n<ul>");
    for d in &r.disclosure {
        s.push_str(&format!("<li>{}</li>", esc(d)));
    }
    s.push_str("</ul>\n</body></html>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::ChangeItem;
    use crate::changes::Content;
    use crate::findings::CheckRun;
    use crate::guards::CHECK_IDS;
    use crate::paths::SafePath;
    use crate::policy::resolve;
    use crate::secrets::Severity;
    use crate::verdict::decide;

    fn sample(message: &str) -> (ChangeSet, Vec<CheckRun>) {
        let item = ChangeItem {
            path: SafePath::parse("src/a.py").unwrap(),
            change: ChangeKind::Modified,
            status: ItemStatus::Extracted,
            lines_added: 2,
            lines_removed: 1,
            old: Content::Text("a\n".into()),
            new: Content::Text("b\n".into()),
            added: Vec::new(),
            removed: Vec::new(),
        };
        let changes = ChangeSet {
            id: "cs-report".into(),
            source: ChangeSource::Patch {
                sha256: "ab".repeat(32),
            },
            items: vec![item],
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        };
        let runs = CHECK_IDS
            .iter()
            .map(|id| {
                let findings = if *id == "network" {
                    vec![Finding {
                        check: "network".into(),
                        rule_id: "network-call".into(),
                        severity: Severity::High,
                        path: Some(SafePath::parse("src/a.py").unwrap()),
                        line: Some(2),
                        message: message.into(),
                        evidence: Some("requests.post(url)".into()),
                        event: Some("network-reference".into()),
                    }]
                } else if *id == "syntax" {
                    vec![Finding {
                        check: "syntax".into(),
                        rule_id: "syntax-not-checked".into(),
                        severity: Severity::Low,
                        path: None,
                        line: None,
                        message: "syntax of the .py file was not checked".into(),
                        evidence: None,
                        event: None,
                    }]
                } else {
                    Vec::new()
                };
                CheckRun::completed(id, Some(1), findings)
            })
            .collect();
        (changes, runs)
    }

    fn report(message: &str) -> Report {
        let (changes, runs) = sample(message);
        let policy = resolve(&[], &[]);
        let verdict = decide(&changes, &runs, &policy, None);
        build(
            &changes,
            &runs,
            &verdict,
            &policy,
            &ReportOptions::default(),
        )
    }

    #[test]
    fn eth_1_and_log_5_every_format_states_scope_and_limits() {
        let r = report("opens a new connection");
        for format in [Format::Json, Format::Markdown, Format::Html] {
            let text = render(&r, format).unwrap();
            assert!(text.contains("not a guarantee of security"), "{format:?}");
            assert!(text.contains("tests or build were not run"), "{format:?}");
            assert!(
                text.contains(".py"),
                "{format:?}: what was not checked must come from the finding"
            );
            assert!(text.contains(&r.scope.policy_hash), "{format:?}");
            assert!(text.contains("network-call"), "{format:?}");
        }
        assert_eq!(r.scope.checks.len(), CHECK_IDS.len());
        assert!(
            r.workspace.is_none(),
            "the full path is not included unless the user chooses"
        );
        assert!(r.disclosure.iter().any(|d| d.contains("no data sent out")));
    }

    #[test]
    fn rel_3_every_report_format_states_the_release_status() {
        let r = report("opens a new connection");
        assert_eq!(r.release_status, crate::release::STATUS);
        for format in [Format::Json, Format::Markdown, Format::Html] {
            let text = render(&r, format).unwrap();
            assert!(text.contains(crate::release::STATUS), "{format:?}");
            assert!(text.contains(crate::release::LABEL[0]), "{format:?}");
        }
    }

    #[test]
    fn html_and_markdown_escape_everything_from_data() {
        let r = report("<script>alert(1)</script> | **x** [link](javascript:alert(1))");
        let html = render(&r, Format::Html).unwrap();
        assert!(!html.to_lowercase().contains("<script"), "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(
            html.contains("default-src 'none'"),
            "must have a CSP that forbids scripts"
        );
        let md = render(&r, Format::Markdown).unwrap();
        assert!(!md.contains("<script"), "{md}");
        assert!(!md.contains("[link]"), "links from data must be escaped");
    }

    #[test]
    fn arc_2_report_has_no_time_and_is_repeatable() {
        let a = render(&report("x"), Format::Json).unwrap();
        let b = render(&report("x"), Format::Json).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn formats_parse() {
        assert_eq!(Format::parse("MD"), Some(Format::Markdown));
        assert_eq!(Format::parse("html"), Some(Format::Html));
        assert_eq!(Format::parse("pdf"), None);
        assert_eq!(Format::Html.extension(), "html");
    }
}
