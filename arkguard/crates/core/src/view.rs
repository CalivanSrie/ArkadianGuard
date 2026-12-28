use crate::changes::{ChangeItem, ChangeKind, ChangeSet, Content, ItemStatus, diff_lines};
use crate::paths::SafePath;
use crate::secrets::{Category, ContentFinding, SecretRules, Tier};
use crate::text::{is_hidden_char, line_body, split_lines};
use crate::verdict::{Color, Reason, Verdict};
use serde::Serialize;
use similar::ChangeTag;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const CONTEXT_LINES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ViewLimits {
    pub lines_per_file: usize,
    pub lines_total: usize,
    pub chars_per_line: usize,
    pub chars_total: usize,
}

impl Default for ViewLimits {
    fn default() -> Self {
        ViewLimits {
            lines_per_file: 4_000,
            lines_total: 20_000,
            chars_per_line: 2_000,
            chars_total: 2_000_000,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffView {
    pub change_set_id: String,
    pub color: Color,
    pub files: Vec<FileDiff>,
    pub reasons: Vec<Reason>,
    pub notes: Vec<String>,
    pub limits: ViewLimits,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileDiff {
    pub path: SafePath,
    pub change: ChangeKind,
    pub status: ItemStatus,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub old: Side,
    pub new: Side,
    pub body: Body,
    pub reasons: Vec<Reason>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Side {
    Text { lines: usize },
    Absent,
    Binary { size: u64 },
    Unavailable { reason: String },
    Withheld { reason: String },
}

impl Side {
    fn of(content: &Content) -> Side {
        match content {
            Content::Absent => Side::Absent,
            Content::Text(text) => Side::Text {
                lines: split_lines(text).len(),
            },
            Content::Binary { size } => Side::Binary { size: *size },
            Content::Unavailable { reason } => Side::Unavailable {
                reason: reason.clone(),
            },
            Content::Withheld { reason } => Side::Withheld {
                reason: reason.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Body {
    Hunks { hunks: Vec<Hunk>, truncated: bool },
    NotShown { code: NotShown, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotShown {
    NoText,
    ScanTruncated,
    ViewLimit,
}

impl NotShown {
    fn body(self) -> Body {
        let message = match self {
            NotShown::NoText => {
                "neither side is text (binary · unreadable · or content not kept) — see the status of each side"
            }
            NotShown::ScanTruncated => {
                "more secret-like values than the scanner's cap, so this file's content is not shown (prevents secrets leaking on screen · DAT-2) — open the file in your own editor if you need to see it"
            }
            NotShown::ViewLimit => {
                "the total display limit was reached before this file — the limit only affects display, not what the checkers see"
            }
        };
        Body::NotShown {
            code: self,
            message: message.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Hunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<ViewLine>,
}

impl Hunk {
    fn new(old: Range<usize>, new: Range<usize>) -> Hunk {
        let start = |r: &Range<usize>| if r.is_empty() { r.start } else { r.start + 1 };
        Hunk {
            old_start: start(&old),
            old_lines: old.len(),
            new_start: start(&new),
            new_lines: new.len(),
            lines: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineTag {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Eol {
    Lf,
    Crlf,
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewLine {
    pub tag: LineTag,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub segments: Vec<Segment>,
    pub eol: Eol,
    pub truncated: bool,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Segment {
    Text {
        text: String,
    },
    Secret {
        rule_id: String,
        category: Category,
        prefix: String,
        chars: usize,
        continued: bool,
    },
    Hidden {
        code: String,
    },
}

fn shown_as_code(c: char) -> bool {
    c != '\t' && (c.is_control() || is_hidden_char(c) || matches!(c, '\u{2028}' | '\u{2029}'))
}

pub fn build(
    changes: &ChangeSet,
    verdict: &Verdict,
    secrets: &SecretRules,
    limits: ViewLimits,
) -> DiffView {
    let paths: BTreeSet<&SafePath> = changes.items.iter().map(|i| &i.path).collect();
    let mut file_reasons: BTreeMap<&SafePath, Vec<Reason>> = BTreeMap::new();
    let mut reasons = Vec::new();
    for r in &verdict.reasons {
        match r.path.as_ref().filter(|p| paths.contains(p)) {
            Some(p) => file_reasons.entry(p).or_default().push(r.clone()),
            None => reasons.push(r.clone()),
        }
    }
    let mut file_notes: BTreeMap<&SafePath, Vec<String>> = BTreeMap::new();
    let mut notes = Vec::new();
    for n in &changes.notes {
        match n.path.as_ref().filter(|p| paths.contains(p)) {
            Some(p) => file_notes.entry(p).or_default().push(n.text.clone()),
            None => notes.push(n.text.clone()),
        }
    }
    let status: BTreeMap<&SafePath, &ItemStatus> =
        verdict.items.iter().map(|i| (&i.path, &i.status)).collect();
    let mut budget = Budget {
        limits,
        lines: 0,
        chars: 0,
        hit: false,
    };
    let files = changes
        .items
        .iter()
        .map(|item| {
            let mut file = FileState::new(file_reasons.remove(&item.path).unwrap_or_default());
            let body = file.body(item, secrets, &mut budget);
            FileDiff {
                path: item.path.clone(),
                change: item.change.clone(),
                status: status
                    .get(&item.path)
                    .map_or_else(|| item.status.clone(), |s| (*s).clone()),
                lines_added: item.lines_added,
                lines_removed: item.lines_removed,
                old: Side::of(&item.old),
                new: Side::of(&item.new),
                body,
                reasons: file.unplaced(),
                notes: file_notes.remove(&item.path).unwrap_or_default(),
            }
        })
        .collect();
    DiffView {
        change_set_id: changes.id.clone(),
        color: verdict.color,
        files,
        reasons,
        notes,
        limits,
        truncated: budget.hit,
    }
}

struct Budget {
    limits: ViewLimits,
    lines: usize,
    chars: usize,
    hit: bool,
}

impl Budget {
    fn exhausted(&self) -> bool {
        self.lines >= self.limits.lines_total || self.chars >= self.limits.chars_total
    }
}

struct SideText<'a> {
    lines: Vec<&'a str>,
    starts: Vec<usize>,
    found: Vec<ContentFinding>,
    truncated: bool,
}

impl<'a> SideText<'a> {
    fn scan(text: &'a str, secrets: &SecretRules) -> Self {
        Self::scan_at(text, secrets, Tier::Strict)
    }

    fn scan_at(text: &'a str, secrets: &SecretRules, level: Tier) -> Self {
        let lines = split_lines(text);
        let mut starts = Vec::with_capacity(lines.len());
        let mut at = 0;
        for line in &lines {
            starts.push(at);
            at += line.len();
        }
        let scan = secrets.scan_level(text, level, &std::collections::HashSet::new());
        SideText {
            lines,
            starts,
            found: scan.findings,
            truncated: scan.truncated,
        }
    }

    fn line(&self, index: usize) -> Option<(&'a str, Vec<Hit<'_>>)> {
        let raw = *self.lines.get(index)?;
        let start = *self.starts.get(index)?;
        let end = start + line_body(raw).len();
        let first = self.found.partition_point(|f| f.end <= start);
        let hits = self.found[first..]
            .iter()
            .take_while(|f| f.start < end)
            .map(|f| Hit {
                start: f.start.max(start) - start,
                end: f.end.min(end) - start,
                finding: f,
                first: f.start >= start,
            })
            .filter(|h| h.start < h.end)
            .collect();
        Some((raw, hits))
    }
}

#[derive(Clone, Copy)]
struct Hit<'f> {
    start: usize,
    end: usize,
    finding: &'f ContentFinding,
    first: bool,
}

fn merge_hits<'f>(mut hits: Vec<Hit<'f>>) -> Vec<Hit<'f>> {
    hits.sort_by_key(|h| (h.start, h.end));
    let mut out: Vec<Hit<'f>> = Vec::with_capacity(hits.len());
    for h in hits {
        match out.last_mut() {
            Some(last) if h.start < last.end => last.end = last.end.max(h.end),
            _ => out.push(h),
        }
    }
    out
}

struct FileState {
    pending: Vec<Option<Reason>>,
    by_line: BTreeMap<usize, Vec<usize>>,
    lines: usize,
    truncated: bool,
}

impl FileState {
    fn new(reasons: Vec<Reason>) -> Self {
        let mut by_line: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, r) in reasons.iter().enumerate() {
            if let Some(line) = r.line {
                by_line.entry(line).or_default().push(i);
            }
        }
        FileState {
            pending: reasons.into_iter().map(Some).collect(),
            by_line,
            lines: 0,
            truncated: false,
        }
    }

    fn unplaced(self) -> Vec<Reason> {
        self.pending.into_iter().flatten().collect()
    }

    fn take_reasons(&mut self, line: usize) -> Vec<Reason> {
        self.by_line
            .remove(&line)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|i| self.pending.get_mut(i).and_then(Option::take))
            .collect()
    }

    fn body(&mut self, item: &ChangeItem, secrets: &SecretRules, budget: &mut Budget) -> Body {
        let (old, new) = (item.old.text(), item.new.text());
        if old.is_none() && new.is_none() {
            return NotShown::NoText.body();
        }
        if budget.exhausted() {
            budget.hit = true;
            return NotShown::ViewLimit.body();
        }
        let old = old.map(|t| SideText::scan(t, secrets));
        let new = new.map(|t| SideText::scan(t, secrets));
        if [&old, &new]
            .into_iter()
            .any(|s| s.as_ref().is_some_and(|s| s.truncated))
        {
            return NotShown::ScanTruncated.body();
        }
        let mut hunks = Vec::new();
        match (&old, &new) {
            (Some(o), Some(n)) => {
                let diff = diff_lines(&o.lines, &n.lines);
                'groups: for group in diff.grouped_ops(CONTEXT_LINES) {
                    let (Some(first), Some(last)) = (group.first(), group.last()) else {
                        continue;
                    };
                    let mut hunk = Hunk::new(
                        first.old_range().start..last.old_range().end,
                        first.new_range().start..last.new_range().end,
                    );
                    for op in &group {
                        for change in diff.iter_changes(op) {
                            let (tag, old_at, new_at) = match change.tag() {
                                ChangeTag::Equal => {
                                    (LineTag::Context, change.old_index(), change.new_index())
                                }
                                ChangeTag::Delete => (LineTag::Removed, change.old_index(), None),
                                ChangeTag::Insert => (LineTag::Added, None, change.new_index()),
                            };
                            let line = self.view_line(
                                tag,
                                old_at.map(|i| (o, i)),
                                new_at.map(|i| (n, i)),
                                budget,
                            );
                            match line {
                                Some(line) => hunk.lines.push(line),
                                None => {
                                    push_hunk(&mut hunks, hunk);
                                    break 'groups;
                                }
                            }
                        }
                    }
                    push_hunk(&mut hunks, hunk);
                }
            }
            (None, Some(n)) => {
                let mut hunk = Hunk::new(0..0, 0..n.lines.len());
                for i in 0..n.lines.len() {
                    match self.view_line(LineTag::Added, None, Some((n, i)), budget) {
                        Some(line) => hunk.lines.push(line),
                        None => break,
                    }
                }
                push_hunk(&mut hunks, hunk);
            }
            (Some(o), None) => {
                let mut hunk = Hunk::new(0..o.lines.len(), 0..0);
                for i in 0..o.lines.len() {
                    match self.view_line(LineTag::Removed, Some((o, i)), None, budget) {
                        Some(line) => hunk.lines.push(line),
                        None => break,
                    }
                }
                push_hunk(&mut hunks, hunk);
            }
            (None, None) => return NotShown::NoText.body(),
        }
        Body::Hunks {
            hunks,
            truncated: self.truncated,
        }
    }

    fn view_line(
        &mut self,
        tag: LineTag,
        old: Option<(&SideText<'_>, usize)>,
        new: Option<(&SideText<'_>, usize)>,
        budget: &mut Budget,
    ) -> Option<ViewLine> {
        let limits = budget.limits;
        if self.lines >= limits.lines_per_file || budget.exhausted() {
            self.truncated = true;
            budget.hit = true;
            return None;
        }
        let old_line = old.map(|(side, i)| side.line(i));
        let new_line = new.map(|(side, i)| side.line(i));
        let Some((raw, _)) = new_line
            .as_ref()
            .or(old_line.as_ref())
            .and_then(Option::as_ref)
        else {
            self.truncated = true;
            return None;
        };
        let raw: &str = raw;
        let mut hits = Vec::new();
        for (_, side_hits) in [&old_line, &new_line].into_iter().flatten().flatten() {
            hits.extend(side_hits.iter().copied());
        }
        let hits = merge_hits(hits);
        let (segments, chars, truncated) =
            split_segments(line_body(raw), &hits, limits.chars_per_line);
        self.lines += 1;
        budget.lines += 1;
        budget.chars += chars;
        budget.hit |= truncated;
        let new_number = new.map(|(_, i)| i + 1);
        let reasons = new_number.map_or_else(Vec::new, |n| self.take_reasons(n));
        Some(ViewLine {
            tag,
            old_line: old.map(|(_, i)| i + 1),
            new_line: new_number,
            segments,
            eol: if raw.ends_with("\r\n") {
                Eol::Crlf
            } else if raw.ends_with('\n') {
                Eol::Lf
            } else {
                Eol::None
            },
            truncated,
            reasons,
        })
    }
}

fn push_hunk(hunks: &mut Vec<Hunk>, hunk: Hunk) {
    if !hunk.lines.is_empty() {
        hunks.push(hunk);
    }
}

fn split_segments(body: &str, hits: &[Hit<'_>], max: usize) -> (Vec<Segment>, usize, bool) {
    let mut out = Segments {
        list: Vec::new(),
        run: String::new(),
        used: 0,
        max,
        cut: false,
    };
    let mut pos = 0;
    for hit in hits {
        if out.cut {
            break;
        }
        if let Some(plain) = body.get(pos..hit.start) {
            out.plain(plain);
        }
        let Some(value) = body.get(hit.start..hit.end) else {
            return (
                vec![Segment::Secret {
                    rule_id: hit.finding.rule_id.clone(),
                    category: hit.finding.category,
                    prefix: String::new(),
                    chars: body.chars().count(),
                    continued: !hit.first,
                }],
                1,
                false,
            );
        };
        let prefix = &hit.finding.masked.prefix;
        let show_prefix = hit.first
            && !prefix.is_empty()
            && value.starts_with(prefix.as_str())
            && !prefix.chars().any(shown_as_code);
        out.push(Segment::Secret {
            rule_id: hit.finding.rule_id.clone(),
            category: hit.finding.category,
            prefix: if show_prefix {
                prefix.clone()
            } else {
                String::new()
            },
            chars: value.chars().count(),
            continued: !hit.first,
        });
        pos = hit.end;
    }
    if !out.cut
        && let Some(rest) = body.get(pos..)
    {
        out.plain(rest);
    }
    out.flush();
    (out.list, out.used, out.cut)
}

struct Segments {
    list: Vec<Segment>,
    run: String,
    used: usize,
    max: usize,
    cut: bool,
}

impl Segments {
    fn flush(&mut self) {
        if !self.run.is_empty() {
            self.list.push(Segment::Text {
                text: std::mem::take(&mut self.run),
            });
        }
    }

    fn push(&mut self, segment: Segment) {
        if self.used >= self.max {
            self.cut = true;
            return;
        }
        self.flush();
        self.list.push(segment);
        self.used += 1;
    }

    fn plain(&mut self, text: &str) {
        for c in text.chars() {
            if self.used >= self.max {
                self.cut = true;
                return;
            }
            if shown_as_code(c) {
                self.push(Segment::Hidden {
                    code: format!("U+{:04X}", u32::from(c)),
                });
            } else {
                self.run.push(c);
                self.used += 1;
            }
        }
    }
}

pub fn plain_diff(
    source: crate::changes::ChangeSource,
    items: Vec<(
        SafePath,
        crate::changes::ChangeKind,
        crate::changes::Content,
        crate::changes::Content,
    )>,
    secrets: &SecretRules,
) -> DiffView {
    let set = crate::changes::from_contents(source, items, false);
    let verdict = Verdict {
        change_set_id: set.id.clone(),
        color: Color::Green,
        decision: crate::verdict::Decision::AllowWithAudit,
        summary: String::new(),
        reasons: Vec::new(),
        items: Vec::new(),
        checks: Vec::new(),
        info_findings: 0,
        policy_hash: String::new(),
        reductions: Vec::new(),
        notes: Vec::new(),
    };
    build(&set, &verdict, secrets, ViewLimits::default())
}

#[derive(Debug, Clone, Serialize)]
pub struct TextLine {
    pub segments: Vec<Segment>,
    pub eol: Eol,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TextLines {
    pub lines: Vec<TextLine>,
    pub total_lines: usize,
    pub secrets: usize,
    pub withheld: bool,
    pub truncated: bool,
}

pub fn file_lines(text: &str, secrets: &SecretRules, limits: ViewLimits) -> TextLines {
    file_lines_at(text, secrets, limits, Tier::Strict)
}

pub fn file_lines_at(
    text: &str,
    secrets: &SecretRules,
    limits: ViewLimits,
    level: Tier,
) -> TextLines {
    let side = SideText::scan_at(text, secrets, level);
    let total_lines = side.lines.len();
    if side.truncated {
        return TextLines {
            lines: Vec::new(),
            total_lines,
            secrets: side.found.len(),
            withheld: true,
            truncated: false,
        };
    }
    let mut lines = Vec::new();
    let mut used = 0;
    let mut truncated = false;
    for index in 0..total_lines {
        if lines.len() >= limits.lines_per_file || used >= limits.chars_total {
            truncated = true;
            break;
        }
        let Some((raw, hits)) = side.line(index) else {
            break;
        };
        let max = limits.chars_per_line.min(limits.chars_total - used);
        let (segments, count, cut) = split_segments(line_body(raw), &merge_hits(hits), max);
        used += count;
        let eol = if raw.ends_with("\r\n") {
            Eol::Crlf
        } else if raw.ends_with('\n') {
            Eol::Lf
        } else {
            Eol::None
        };
        lines.push(TextLine {
            segments,
            eol,
            truncated: cut,
        });
    }
    TextLines {
        lines,
        total_lines,
        secrets: side.found.len(),
        withheld: false,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::{self, ChainKind};
    use crate::ops::tests::{fixtures, patch_input, setup, snap};
    use crate::ops::{CheckInput, CheckSource, check, diff_view, evaluate, rules};
    use crate::secrets::MAX_FINDINGS_PER_TEXT;
    use LineTag::{Added as A, Context as C, Removed as R};
    use std::fs;

    fn text_input(patch: &str, scope: &[&str]) -> CheckInput {
        CheckInput {
            source: CheckSource::PatchText(patch.to_owned()),
            scope: scope.iter().map(|s| (*s).to_owned()).collect(),
            ack: None,
        }
    }

    fn file<'a>(view: &'a DiffView, path: &str) -> &'a FileDiff {
        view.files
            .iter()
            .find(|f| f.path.as_str() == path)
            .unwrap_or_else(|| panic!("{path} not in the diff"))
    }

    fn hunks(file: &FileDiff) -> &[Hunk] {
        match &file.body {
            Body::Hunks { hunks, .. } => hunks,
            other => panic!("content must be shown: {other:?}"),
        }
    }

    fn text(s: &str) -> Segment {
        Segment::Text { text: s.to_owned() }
    }

    fn hidden(code: &str) -> Segment {
        Segment::Hidden {
            code: code.to_owned(),
        }
    }

    #[test]
    fn dat_2_diff_view_masks_secrets_and_ties_reasons_to_lines() {
        let s = setup();
        let req = patch_input("03-secret.diff", &["src/**"]);
        let checked = check(&s.env, &s.root, &req).unwrap();
        let out = diff_view(&s.env, &s.root, &req).unwrap();
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
        assert_eq!(out.diff.change_set_id, checked.report.change_set.id);
        assert_eq!(out.diff.color, Color::Red);
        let f = file(&out.diff, "src/config.py");
        let h = hunks(f);
        assert_eq!(h.len(), 1);
        assert_eq!(
            (
                h[0].old_start,
                h[0].old_lines,
                h[0].new_start,
                h[0].new_lines
            ),
            (1, 3, 1, 4)
        );
        let tags: Vec<LineTag> = h[0].lines.iter().map(|l| l.tag).collect();
        assert_eq!(tags, [C, C, C, A]);
        let added = &h[0].lines[3];
        assert_eq!((added.old_line, added.new_line), (None, Some(4)));
        let patch = fs::read_to_string(fixtures().join("patches/03-secret.diff")).unwrap();
        let token = patch
            .split("ghp_")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert_eq!(
            added.segments,
            vec![
                text("GITHUB_TOKEN = \""),
                Segment::Secret {
                    rule_id: "github-token".to_owned(),
                    category: Category::Secret,
                    prefix: "ghp_".to_owned(),
                    chars: 4 + token.chars().count(),
                    continued: false,
                },
                text("\""),
            ]
        );
        assert!(
            added
                .reasons
                .iter()
                .any(|r| r.rule_id.as_deref() == Some("github-token") && r.color == Color::Red),
            "{:?}",
            added.reasons
        );
        assert!(
            f.reasons.iter().all(|r| r.line != Some(4)),
            "not repeated at file level"
        );
    }

    #[test]
    fn dat_2_context_lines_stay_masked_when_only_one_side_finds_the_secret() {
        let s = setup();
        let body = format!("MIIEv{}", "ARKGUARDFAKE".repeat(5));
        let body2 = format!("QUJD{}", "ARKGUARDFAKE".repeat(5));
        fs::write(
            s.ws.path().join("src/key.txt"),
            format!(
                "x = 1\n-----BEGIN PRIVATE KEY-----\n{body}\n{body2}\n-----END PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        let patch = format!(
            "--- a/src/key.txt\n+++ b/src/key.txt\n@@ -1,3 +1,3 @@\n x = 1\n------BEGIN PRIVATE KEY-----\n+# header removed\n {body}\n"
        );
        let out = diff_view(&s.env, &s.root, &text_input(&patch, &["src/**"])).unwrap();
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
        let lines = &hunks(file(&out.diff, "src/key.txt"))[0].lines;
        for n in [3, 4, 5] {
            let line = lines
                .iter()
                .find(|l| l.tag == C && l.new_line == Some(n))
                .unwrap();
            assert!(
                matches!(line.segments.as_slice(),
                    [Segment::Secret { rule_id, prefix, continued: true, .. }]
                        if rule_id == "private-key-block" && prefix.is_empty()),
                "line {n}: {:?}",
                line.segments
            );
        }
        let removed = lines.iter().find(|l| l.tag == R).unwrap();
        assert!(
            matches!(
                removed.segments.as_slice(),
                [Segment::Secret {
                    continued: false,
                    ..
                }]
            ),
            "{:?}",
            removed.segments
        );
    }

    #[test]
    fn dat_2_truncated_secret_scan_hides_the_whole_file() {
        let s = setup();
        let count = MAX_FINDINGS_PER_TEXT + 1;
        let mut patch = format!("--- /dev/null\n+++ b/src/tokens.py\n@@ -0,0 +1,{count} @@\n");
        for n in 0..count {
            patch.push_str(&format!("+T{n} = \"ghp_ARKGUARDFAKE{n:024}\"\n"));
        }
        let out = diff_view(&s.env, &s.root, &text_input(&patch, &["src/**"])).unwrap();
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "no file content at all");
        let f = file(&out.diff, "src/tokens.py");
        assert!(
            matches!(
                f.body,
                Body::NotShown {
                    code: NotShown::ScanTruncated,
                    ..
                }
            ),
            "{:?}",
            f.body
        );
    }

    #[test]
    fn io_4_hidden_and_control_chars_are_shown_as_codes() {
        let s = setup();
        let out = diff_view(&s.env, &s.root, &patch_input("07-trojan.diff", &["src/**"])).unwrap();
        let json = serde_json::to_string(&out).unwrap();
        assert!(
            !json.contains(['\u{202E}', '\u{2066}', '\u{2069}']),
            "{json}"
        );
        let line = hunks(file(&out.diff, "src/app.py"))[0]
            .lines
            .iter()
            .find(|l| l.tag == A)
            .unwrap();
        let codes: Vec<&str> = line
            .segments
            .iter()
            .filter_map(|s| match s {
                Segment::Hidden { code } => Some(code.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(codes, ["U+202E", "U+2066", "U+2069"]);
        assert!(
            line.reasons
                .iter()
                .any(|r| r.rule_id.as_deref() == Some("hidden-unicode"))
        );
        fs::write(s.ws.path().join("src/c.txt"), "a\n").unwrap();
        let patch =
            "--- a/src/c.txt\n+++ b/src/c.txt\n@@ -1 +1,2 @@\n a\n+x\u{1b}[31m\ry\u{2028}z\tq\n";
        let out = diff_view(&s.env, &s.root, &text_input(patch, &["src/**"])).unwrap();
        let line = &hunks(file(&out.diff, "src/c.txt"))[0].lines[1];
        assert_eq!(
            line.segments,
            vec![
                text("x"),
                hidden("U+001B"),
                text("[31m"),
                hidden("U+000D"),
                text("y"),
                hidden("U+2028"),
                text("z\tq"),
            ]
        );
    }

    #[test]
    fn io_4_hunks_number_lines_like_the_checks() {
        let s = setup();
        let out = diff_view(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        assert_eq!(out.diff.color, Color::Green);
        let f = file(&out.diff, "src/app.py");
        assert_eq!((f.lines_added, f.lines_removed), (1, 1));
        assert_eq!(f.old, Side::Text { lines: 12 });
        let h = hunks(f);
        assert_eq!(h.len(), 1);
        assert_eq!(
            (
                h[0].old_start,
                h[0].old_lines,
                h[0].new_start,
                h[0].new_lines
            ),
            (2, 7, 2, 7)
        );
        let rows: Vec<(LineTag, Option<usize>, Option<usize>)> = h[0]
            .lines
            .iter()
            .map(|l| (l.tag, l.old_line, l.new_line))
            .collect();
        assert_eq!(
            rows,
            [
                (C, Some(2), Some(2)),
                (C, Some(3), Some(3)),
                (C, Some(4), Some(4)),
                (R, Some(5), None),
                (A, None, Some(5)),
                (C, Some(6), Some(6)),
                (C, Some(7), Some(7)),
                (C, Some(8), Some(8)),
            ]
        );
        assert!(!out.diff.truncated && h[0].lines.iter().all(|l| !l.truncated));
    }

    #[test]
    fn ux_1_reasons_without_a_shown_line_stay_visible() {
        let s = setup();
        let out = diff_view(&s.env, &s.root, &patch_input("01-clean.diff", &["docs/**"])).unwrap();
        let f = file(&out.diff, "src/app.py");
        assert!(
            f.reasons
                .iter()
                .any(|r| r.check.as_deref() == Some("scope") && r.line.is_none()),
            "{:?}",
            f.reasons
        );
        let mut json = String::from("{\n  bad,\n");
        for n in 0..20 {
            json.push_str(&format!("  \"k{n}\": {n},\n"));
        }
        json.push_str("  \"last\": 1\n}\n");
        fs::write(s.ws.path().join("src/data.json"), &json).unwrap();
        let patch = "--- a/src/data.json\n+++ b/src/data.json\n@@ -20 +20 @@\n-  \"k17\": 17,\n+  \"k17\": 170,\n";
        let out = diff_view(&s.env, &s.root, &text_input(patch, &["src/**"])).unwrap();
        let f = file(&out.diff, "src/data.json");
        assert!(
            f.reasons
                .iter()
                .any(|r| r.rule_id.as_deref() == Some("parse-failed") && r.line == Some(2)),
            "{:?}",
            f.reasons
        );
        assert!(hunks(f)[0].lines.iter().all(|l| l.new_line != Some(2)));
        let out = diff_view(&s.env, &s.root, &text_input("not a patch", &["src/**"])).unwrap();
        assert!(out.diff.files.is_empty() && !out.diff.reasons.is_empty());
    }

    #[test]
    fn tst_2_view_limits_cut_lines_and_files_and_say_so() {
        let s = setup();
        let mut patch = String::new();
        for name in ["a", "b", "c"] {
            patch.push_str(&format!(
                "--- /dev/null\n+++ b/src/{name}.txt\n@@ -0,0 +1,4 @@\n"
            ));
            for n in 0..4 {
                patch.push_str(&format!("+{name}{n} 0123456789\n"));
            }
        }
        let mut warnings = Vec::new();
        let eval = evaluate(
            &s.env,
            &s.root,
            &text_input(&patch, &["src/**"]),
            &mut warnings,
        )
        .unwrap();
        let limits = ViewLimits {
            lines_per_file: 3,
            lines_total: 5,
            chars_per_line: 6,
            chars_total: 1_000,
        };
        let view = build(
            &eval.changes,
            &eval.verdict,
            rules().unwrap().secrets,
            limits,
        );
        assert!(view.truncated);
        let shown = |path: &str| match &file(&view, path).body {
            Body::Hunks { hunks, truncated } => (
                hunks.iter().map(|h| h.lines.len()).sum::<usize>(),
                *truncated,
            ),
            other => panic!("{other:?}"),
        };
        assert_eq!(shown("src/a.txt"), (3, true));
        assert_eq!(shown("src/b.txt"), (2, true));
        assert!(matches!(
            file(&view, "src/c.txt").body,
            Body::NotShown {
                code: NotShown::ViewLimit,
                ..
            }
        ));
        let first = &hunks(file(&view, "src/a.txt"))[0].lines[0];
        assert!(first.truncated);
        assert_eq!(first.segments, vec![text("a0 012")]);
    }

    #[test]
    fn io_4_snapshot_diff_shows_eol_binary_and_withheld_sides() {
        let s = setup();
        let token = format!("ghp_{}", "ARKGUARDFAKE".repeat(3));
        fs::write(s.ws.path().join("src/eol.txt"), "a\nb\n").unwrap();
        fs::write(
            s.ws.path().join("src/deploy.py"),
            format!("TOKEN = \"{token}\"\n"),
        )
        .unwrap();
        let id = snap(&s, "before edit").snapshot.id;
        fs::write(s.ws.path().join("src/eol.txt"), "a\r\nb").unwrap();
        fs::write(
            s.ws.path().join("src/deploy.py"),
            format!("TOKEN = \"{token}\"\nx = 1\n"),
        )
        .unwrap();
        fs::write(s.ws.path().join("src/blob.bin"), [0u8, 1, 2]).unwrap();
        let req = CheckInput {
            source: CheckSource::SinceSnapshot(id),
            scope: vec!["src/**".to_owned()],
            ack: None,
        };
        let out = diff_view(&s.env, &s.root, &req).unwrap();
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
        let eol: Vec<(LineTag, Eol)> = hunks(file(&out.diff, "src/eol.txt"))[0]
            .lines
            .iter()
            .map(|l| (l.tag, l.eol))
            .collect();
        assert_eq!(
            eol,
            [(R, Eol::Lf), (R, Eol::Lf), (A, Eol::Crlf), (A, Eol::None)]
        );
        let secret = file(&out.diff, "src/deploy.py");
        assert!(
            matches!(secret.old, Side::Withheld { .. }),
            "{:?}",
            secret.old
        );
        let lines = &hunks(secret)[0].lines;
        assert!(lines.len() == 2 && lines.iter().all(|l| l.tag == A));
        assert!(
            lines[0]
                .segments
                .iter()
                .any(|s| matches!(s, Segment::Secret { rule_id, .. } if rule_id == "github-token"))
        );
        assert!(
            !secret.notes.is_empty(),
            "must say the old content is not visible"
        );
        let blob = file(&out.diff, "src/blob.bin");
        assert_eq!(blob.new, Side::Binary { size: 3 });
        assert!(matches!(
            blob.body,
            Body::NotShown {
                code: NotShown::NoText,
                ..
            }
        ));
    }

    #[test]
    fn arc_4_diff_view_is_read_only() {
        let s = setup();
        let req = patch_input("01-clean.diff", &["src/**"]);
        diff_view(&s.env, &s.root, &req).unwrap();
        let before = logs::verify(&s.env.dirs, ChainKind::Audit).unwrap().entries;
        let app = fs::read(s.ws.path().join("src/app.py")).unwrap();
        diff_view(&s.env, &s.root, &req).unwrap();
        assert_eq!(
            logs::verify(&s.env.dirs, ChainKind::Audit).unwrap().entries,
            before
        );
        assert_eq!(fs::read(s.ws.path().join("src/app.py")).unwrap(), app);
    }
}
