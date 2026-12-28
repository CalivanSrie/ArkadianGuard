use crate::redact::{BlankedText, Hidden, own_placeholders};
use crate::text::LineIndex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

const BUILTIN_RULES: &str = include_str!("../rules/secrets.toml");
pub const MAX_FINDINGS_PER_TEXT: usize = 500;
const MAX_KEEP_PREFIX: usize = 16;
const MAX_ROUNDS: usize = 16;
const MIN_ROUNDS: usize = 3;
const MAX_REPEATED_BYTES: usize = 12 * 1024 * 1024;
const EMAIL_RULE: &str = "email-address";
const LONGEST_PLAIN_WORD: usize = 12;
const ASSIGNED_RULE: &str = "assigned-secret";
const NAMED_VALUES: [&str; 3] = [
    ASSIGNED_RULE,
    crate::labels::KEY_VALUE_RULE,
    crate::labels::LABEL_RULE,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Secret,
    Pii,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Validator {
    Luhn,
    ThaiNationalId,
    MixedAlnum,
    NotPlaceholder,
    UrlPassword,
    HeaderValue,
    NotExampleEmail,
    TokenLike,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    version: u32,
    secret_dirs: Vec<String>,
    dependency_dirs: Vec<String>,
    #[serde(rename = "name", default)]
    names: Vec<RawNameRule>,
    #[serde(rename = "content", default)]
    contents: Vec<RawContentRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNameRule {
    id: String,
    severity: Severity,
    pattern: String,
    #[serde(default)]
    exclude: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    #[default]
    Strict,
    Data,
    Loose,
    Report,
}

const DATA_EXTENSIONS: &[&str] = &[
    "txt",
    "text",
    "log",
    "md",
    "markdown",
    "rst",
    "adoc",
    "ini",
    "cfg",
    "conf",
    "config",
    "cnf",
    "properties",
    "env",
    "yaml",
    "yml",
    "toml",
    "json",
    "jsonc",
    "json5",
    "tfvars",
    "csv",
    "tsv",
];

impl Tier {
    pub fn for_file(name: &str) -> Tier {
        let base = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .trim_end_matches([' ', '.'])
            .to_ascii_lowercase();
        let extension = base.rsplit_once('.').map(|(_, extension)| extension);
        if base.starts_with(".env.") || extension.is_some_and(|e| DATA_EXTENSIONS.contains(&e)) {
            Tier::Data
        } else {
            Tier::Strict
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContentRule {
    id: String,
    category: Category,
    severity: Severity,
    pattern: String,
    #[serde(default)]
    keep_prefix: usize,
    #[serde(default)]
    validator: Option<Validator>,
    #[serde(default)]
    tier: Tier,
}

#[derive(Debug)]
pub struct NameRule {
    pub id: String,
    pub severity: Severity,
    pattern: Regex,
    exclude: Option<Regex>,
}

#[derive(Debug)]
pub struct ContentRule {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    regex: Regex,
    keep_prefix: usize,
    validator: Option<Validator>,
    pub tier: Tier,
}

#[derive(Debug)]
pub struct SecretRules {
    pub version: u32,
    secret_dirs: Vec<String>,
    dependency_dirs: Vec<String>,
    names: Vec<NameRule>,
    contents: Vec<ContentRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesError {
    Parse { detail: String },
    Invalid { rule: String, detail: String },
}

impl fmt::Display for RulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RulesError::Parse { detail } => write!(f, "cannot read the rule file: {detail}"),
            RulesError::Invalid { rule, detail } => write!(f, "rule {rule} is invalid: {detail}"),
        }
    }
}

impl std::error::Error for RulesError {}

fn invalid(rule: &str, detail: impl Into<String>) -> RulesError {
    RulesError::Invalid {
        rule: rule.to_owned(),
        detail: detail.into(),
    }
}

fn rounds_for(bytes: usize) -> usize {
    (MAX_REPEATED_BYTES / bytes.max(1)).clamp(MIN_ROUNDS, MAX_ROUNDS)
}

fn compile(rule: &str, pattern: &str) -> Result<Regex, RulesError> {
    Regex::new(pattern).map_err(|e| invalid(rule, e.to_string()))
}

fn check_id(id: &str, seen: &mut HashSet<String>) -> Result<(), RulesError> {
    let kebab = !id.is_empty()
        && !id.starts_with('-')
        && !id.ends_with('-')
        && !id.contains("--")
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !kebab {
        return Err(invalid(id, "id must be kebab-case"));
    }
    if !seen.insert(id.to_owned()) {
        return Err(invalid(id, "duplicate id"));
    }
    Ok(())
}

impl SecretRules {
    pub fn builtin() -> Result<&'static SecretRules, &'static RulesError> {
        static BUILTIN: OnceLock<Result<SecretRules, RulesError>> = OnceLock::new();
        BUILTIN
            .get_or_init(|| SecretRules::from_toml(BUILTIN_RULES))
            .as_ref()
    }

    pub fn from_toml(source: &str) -> Result<Self, RulesError> {
        let raw: RawRules = toml::from_str(source).map_err(|e| RulesError::Parse {
            detail: e.to_string(),
        })?;
        if raw.version == 0 {
            return Err(invalid("version", "must start at 1"));
        }
        let mut seen = HashSet::new();
        let mut names = Vec::with_capacity(raw.names.len());
        for rule in raw.names {
            check_id(&rule.id, &mut seen)?;
            let pattern = compile(&rule.id, &format!("(?i){}", rule.pattern))?;
            let exclude = rule
                .exclude
                .map(|e| compile(&rule.id, &format!("(?i){e}")))
                .transpose()?;
            names.push(NameRule {
                id: rule.id,
                severity: rule.severity,
                pattern,
                exclude,
            });
        }
        let mut contents = Vec::with_capacity(raw.contents.len());
        for rule in raw.contents {
            check_id(&rule.id, &mut seen)?;
            if rule.keep_prefix > MAX_KEEP_PREFIX {
                return Err(invalid(&rule.id, "keep_prefix is too large"));
            }
            let regex = compile(&rule.id, &rule.pattern)?;
            if regex.captures_len() > 2 {
                return Err(invalid(
                    &rule.id,
                    "at most 1 capture group (group 1 = the secret part)",
                ));
            }
            contents.push(ContentRule {
                id: rule.id,
                category: rule.category,
                severity: rule.severity,
                regex,
                keep_prefix: rule.keep_prefix,
                validator: rule.validator,
                tier: rule.tier,
            });
        }
        let lower = |v: Vec<String>| v.into_iter().map(|s| s.to_lowercase()).collect();
        Ok(SecretRules {
            version: raw.version,
            secret_dirs: lower(raw.secret_dirs),
            dependency_dirs: lower(raw.dependency_dirs),
            names,
            contents,
        })
    }

    pub fn secret_dirs(&self) -> &[String] {
        &self.secret_dirs
    }

    pub fn dependency_dirs(&self) -> &[String] {
        &self.dependency_dirs
    }

    pub fn name_rules(&self) -> &[NameRule] {
        &self.names
    }

    pub fn content_rules(&self) -> &[ContentRule] {
        &self.contents
    }

    pub fn classify_name(&self, file_name: &str) -> Option<&NameRule> {
        self.names.iter().find(|rule| {
            rule.pattern.is_match(file_name)
                && !rule.exclude.as_ref().is_some_and(|e| e.is_match(file_name))
        })
    }

    pub fn scan_text(&self, text: &str) -> TextScan {
        self.scan_level(text, Tier::Strict, &HashSet::new())
    }

    pub fn scan_prose(&self, text: &str) -> TextScan {
        self.scan_level(text, Tier::Loose, &HashSet::new())
    }

    pub fn scan_report(&self, text: &str) -> TextScan {
        self.scan_level(text, Tier::Report, &HashSet::new())
    }

    pub fn scan_level(&self, text: &str, level: Tier, off: &HashSet<String>) -> TextScan {
        let mut first = self.scan_as_written(text, level, off, &[]);
        if first.truncated {
            return first;
        }
        let Some(more) = self.found_in_other_readings(text, level, off, &first.findings) else {
            first.truncated = true;
            return first;
        };
        if more.is_empty() {
            return first;
        }
        let mut scan = self.scan_as_written(text, level, off, &more);
        let index = LineIndex::new(text);
        for mut finding in more.into_iter().chain(first.findings) {
            (finding.line, finding.column) = index.locate(text, finding.start);
            merge_finding(text, &mut scan.findings, finding);
        }
        scan.truncated |= scan.findings.len() > MAX_FINDINGS_PER_TEXT;
        sort_findings(&mut scan.findings);
        scan
    }

    fn found_in_other_readings(
        &self,
        text: &str,
        level: Tier,
        off: &HashSet<String>,
        known: &[ContentFinding],
    ) -> Option<Vec<ContentFinding>> {
        let mut new = NewFindings {
            text,
            known,
            own: own_placeholders(text, |rule| self.placeholder_category(rule)),
            more: Vec::new(),
        };
        let plain = crate::readings::without_unseen_parts(text);
        let seen = plain.as_ref().map_or(text, |r| &r.text);
        let in_text = |(start, end): (usize, usize)| match &plain {
            Some(plain) => plain.range_in_text(start, end),
            None => (start, end),
        };
        let joined = crate::readings::with_cut_lines_joined(seen);
        for reading in [joined.as_ref(), plain.as_ref()].into_iter().flatten() {
            let there = self.scan_as_written(&reading.text, level, off, &[]);
            if there.truncated {
                return None;
            }
            let once = plain.as_ref().is_some_and(|p| std::ptr::eq(p, reading));
            for mut f in there.findings {
                let place = reading.range_in_text(f.start, f.end);
                (f.start, f.end) = if once { place } else { in_text(place) };
                (f.start, f.end) = whole_letters(text, f.start, f.end);
                new.add(f)?;
            }
        }
        if let Some(reading) = crate::readings::with_full_lines_joined(seen) {
            for rule in self.secret_rules(level).filter(|r| r.id != ASSIGNED_RULE) {
                for (s, e) in rule.valid_places(&reading.text) {
                    let (start, end) = in_text(reading.range_in_text(s, e));
                    let f = rule.finding(&reading.text[s..e], whole_letters(text, start, end));
                    let mut lines = text[f.start..f.end].lines();
                    let on_one_line = lines.next().is_some_and(|line| rule.finds_in(line));
                    if lines.next().is_some() && !on_one_line {
                        new.add(f)?;
                    }
                }
            }
        }
        if let Some(reading) = crate::readings::with_escapes_read(text) {
            self.find_beside_escapes(&reading, level, &mut new)?;
        }
        Some(new.more)
    }

    fn secret_rules(&self, level: Tier) -> impl Iterator<Item = &ContentRule> {
        self.contents
            .iter()
            .filter(move |r| r.category == Category::Secret && r.tier <= level)
    }

    fn find_beside_escapes(
        &self,
        reading: &crate::readings::Reading,
        level: Tier,
        new: &mut NewFindings<'_>,
    ) -> Option<()> {
        let mut own = own_placeholders(&reading.text, |rule| self.placeholder_category(rule));
        let view = BlankedText::new(&reading.text, &mut own);
        let there = view.text.as_ref();
        let mut add = |rule_id: &str, severity: Severity, keep_prefix: usize, s, e| {
            let named = NAMED_VALUES.contains(&rule_id);
            let sure = rule_id != crate::labels::LABEL_RULE;
            let close = match named {
                true => crate::labels::end_of_quoted(there, s, e, sure),
                false => e,
            };
            let e = if view.holds_blank(s, close) { e } else { close };
            if s >= e || view.holds_blank(s, e) {
                return Some(());
            }
            let first = view.place_in_text(s);
            let (start, end) = reading.range_in_text(first, first + (e - s));
            let (start, end) = whole_letters(new.text, start, end);
            new.add(ContentFinding {
                rule_id: rule_id.to_owned(),
                category: Category::Secret,
                severity,
                line: 0,
                column: 0,
                start,
                end,
                masked: Masked::of(&there[s..e], keep_prefix),
            })
        };
        for rule in self.secret_rules(level) {
            for (s, e) in rule.valid_places(there) {
                let value = &there[s..e];
                let a_word = value.chars().all(char::is_alphabetic)
                    && value.chars().count() < LONGEST_PLAIN_WORD;
                if !(a_word && rule.id == ASSIGNED_RULE) {
                    add(&rule.id, rule.severity, rule.keep_prefix, s, e)?;
                }
            }
        }
        let prose = level >= Tier::Loose;
        let mut named = if level >= Tier::Data {
            let mut named = crate::labels::key_values(there, prose);
            named.extend(crate::labels::data_values(there));
            named
        } else {
            crate::labels::setting_values(there)
        };
        if prose {
            named.extend(crate::labels::loose_rules(there));
        }
        for f in named {
            add(f.rule, Severity::Medium, 0, f.start, f.end)?;
        }
        Some(())
    }

    fn scan_as_written(
        &self,
        text: &str,
        level: Tier,
        off: &HashSet<String>,
        known: &[ContentFinding],
    ) -> TextScan {
        let index = LineIndex::new(text);
        let mut hidden = own_placeholders(text, |rule| self.placeholder_category(rule));
        hidden.extend(
            known
                .iter()
                .map(|f| Hidden::new(f.start, f.end, &f.rule_id, f.category)),
        );
        let mut findings = Vec::new();
        let mut truncated = true;
        for _ in 0..rounds_for(text.len()) {
            let known = findings.len();
            let view = BlankedText::new(text, &mut hidden);
            let over_cap = self.scan_round(text, &index, &view, level, off, &mut findings);
            if over_cap || findings.len() == known {
                truncated = over_cap;
                break;
            }
            hidden.extend(
                findings[known..]
                    .iter()
                    .map(|f| Hidden::new(f.start, f.end, &f.rule_id, f.category)),
            );
        }
        sort_findings(&mut findings);
        TextScan {
            findings,
            truncated,
        }
    }

    fn placeholder_category(&self, rule: &str) -> Option<Category> {
        if [crate::labels::KEY_VALUE_RULE, crate::labels::LABEL_RULE].contains(&rule) {
            return Some(Category::Secret);
        }
        let content = self.contents.iter().find(|content| content.id == rule)?;
        Some(content.category)
    }

    fn scan_round(
        &self,
        whole_text: &str,
        index: &LineIndex,
        view: &BlankedText<'_>,
        level: Tier,
        off: &HashSet<String>,
        findings: &mut Vec<ContentFinding>,
    ) -> bool {
        let prose = level >= Tier::Loose;
        let text = view.text.as_ref();
        let mut claimed: Vec<(usize, usize)> = Vec::new();
        let mut truncated = false;
        let usable = |r: &&ContentRule| {
            r.tier <= level && (r.category == Category::Secret || !off.contains(&r.id))
        };
        let numbers = std::cell::OnceCell::new();
        let add = |named: Named<'_>,
                   (start, value_start, end): (usize, usize, usize),
                   claimed: &mut Vec<(usize, usize)>,
                   findings: &mut Vec<ContentFinding>| {
            let beside_blanks = view.holds_blank(start, end);
            let close = if NAMED_VALUES.contains(&named.rule_id) {
                let sure = named.rule_id != crate::labels::LABEL_RULE;
                crate::labels::end_of_quoted(text, start, end, sure)
            } else {
                end
            };
            let free = close > end
                && !view.holds_blank(start, close)
                && !claimed.iter().any(|&(s, e)| s < close && end < e);
            let end = if free { close } else { end };
            let parts = if beside_blanks {
                view.values_beside_blanks(start, value_start, end)
            } else {
                vec![(start, end)]
            };
            for part in parts {
                let labeled = [crate::labels::KEY_VALUE_RULE, crate::labels::LABEL_RULE]
                    .contains(&named.rule_id);
                let numbers = numbers.get_or_init(|| self.whole_numbers(text));
                let (start, end) = with_whole_numbers(text, part, numbers, labeled, claimed);
                if findings.len() >= MAX_FINDINGS_PER_TEXT {
                    return false;
                }
                claimed.push((start, end));
                let place = view.place_in_text(start);
                let (line, column) = index.locate(whole_text, place);
                let keep_prefix = if beside_blanks { 0 } else { named.keep_prefix };
                findings.push(ContentFinding {
                    rule_id: named.rule_id.to_owned(),
                    category: named.category,
                    severity: named.severity,
                    line,
                    column,
                    start: place,
                    end: place + (end - start),
                    masked: Masked::of(&text[start..end], keep_prefix),
                });
            }
            true
        };
        let run_rules = |identifiers: bool,
                         claimed: &mut Vec<(usize, usize)>,
                         findings: &mut Vec<ContentFinding>,
                         truncated: &mut bool| {
            'rules: for rule in self
                .contents
                .iter()
                .filter(usable)
                .filter(|r| (r.category != Category::Secret) == identifiers)
            {
                let mut pos = 0;
                while pos <= text.len() {
                    let Some(caps) = rule.regex.captures_at(text, pos) else {
                        break;
                    };
                    let Some(whole) = caps.get(0) else { break };
                    let secret = caps.get(1).unwrap_or(whole);
                    let start = secret.start();
                    let mut end = secret.end();
                    if identifiers {
                        let first = claimed
                            .iter()
                            .filter(|&&(s, e)| s < end && start < e)
                            .map(|&(s, _)| s)
                            .min();
                        if let Some(first) = first.filter(|&s| s > start) {
                            end = first;
                        }
                    }
                    let overlaps = claimed.iter().any(|&(s, e)| s < end && start < e);
                    let valid = rule
                        .validator
                        .is_none_or(|v| v.accepts(secret.as_str(), whole.as_str()));
                    if start == end || overlaps || !valid {
                        pos = resume_after(text, &whole);
                        continue;
                    }
                    let value_start = match rule.validator {
                        Some(Validator::UrlPassword) => text[start..end]
                            .find(':')
                            .map_or(start, |colon| start + colon + 1),
                        _ => start,
                    };
                    let named = Named {
                        rule_id: &rule.id,
                        category: rule.category,
                        severity: rule.severity,
                        keep_prefix: rule.keep_prefix,
                    };
                    if !add(named, (start, value_start, end), claimed, findings) {
                        *truncated = true;
                        break 'rules;
                    }
                    pos = resume_after(text, &whole);
                }
            }
        };
        let add_labeled = |mut code: Vec<crate::labels::Found>,
                           claimed: &mut Vec<(usize, usize)>,
                           findings: &mut Vec<ContentFinding>| {
            let named_values = |f: &crate::labels::Found| f.rule == crate::labels::KEY_VALUE_RULE;
            let mut longest = std::collections::HashMap::new();
            for f in code.iter().filter(|f| named_values(f)) {
                let end = longest.entry(f.start).or_insert(f.end);
                *end = f.end.max(*end);
            }
            for f in &mut code {
                if named_values(f) {
                    f.end = longest[&f.start];
                }
            }
            for f in code {
                let parts = parts_not_claimed((f.start, f.end), claimed);
                let whole = parts == [(f.start, f.end)];
                let from = view.place_in_text(f.start);
                let to = view.place_in_text(f.end - usize::from(f.end > f.start));
                let holds_a_token = || {
                    findings
                        .iter()
                        .filter(|t| t.start <= to && from < t.end)
                        .any(|t| !NAMED_VALUES.contains(&t.rule_id.as_str()))
                };
                if !whole && (!named_values(&f) || holds_a_token()) {
                    continue;
                }
                for (start, end) in parts {
                    if !whole && !text[start..end].contains(char::is_alphanumeric) {
                        continue;
                    }
                    let named = Named {
                        rule_id: f.rule,
                        category: Category::Secret,
                        severity: Severity::Medium,
                        keep_prefix: 0,
                    };
                    if !add(named, (start, start, end), claimed, findings) {
                        return false;
                    }
                }
            }
            true
        };
        run_rules(false, &mut claimed, findings, &mut truncated);
        if !truncated {
            let mut code = crate::labels::key_values(text, prose);
            if level >= Tier::Data {
                code.extend(crate::labels::data_values(text));
            }
            if prose {
                code.extend(crate::labels::loose_rules(text));
            }
            for pass in 0..2 {
                if pass == 1 {
                    if !prose {
                        break;
                    }
                    code = crate::labels::labeled_lines(text, &claimed);
                }
                truncated |= !add_labeled(std::mem::take(&mut code), &mut claimed, findings);
            }
        }
        if !truncated {
            let typed_on = view
                .typed_on_after_blanks(prose)
                .into_iter()
                .map(|(start, end)| crate::labels::Found {
                    start,
                    end,
                    rule: crate::labels::KEY_VALUE_RULE,
                })
                .collect();
            truncated = !add_labeled(typed_on, &mut claimed, findings);
        }
        if !truncated {
            run_rules(true, &mut claimed, findings, &mut truncated);
        }
        truncated
    }

    fn whole_numbers(&self, text: &str) -> Vec<Vec<(usize, usize)>> {
        self.contents
            .iter()
            .filter(|rule| rule.category == Category::Pii && rule.id != EMAIL_RULE)
            .map(|rule| rule.valid_places(text))
            .collect()
    }

    pub fn secret_rule_ids(&self, text: &str) -> Vec<String> {
        let plain = crate::readings::without_unseen_parts(text);
        let seen = plain.as_ref().map_or(text, |r| &r.text);
        let joined = crate::readings::with_cut_lines_joined(seen);
        let spaced = crate::readings::with_escapes_read(text);
        let whole = || {
            std::iter::once(text)
                .chain(plain.iter().map(|r| r.text.as_str()))
                .chain(joined.iter().map(|r| r.text.as_str()))
        };
        let texts = || whole().chain(spaced.iter().map(|r| r.text.as_str()));
        let mut ids: Vec<String> = self
            .contents
            .iter()
            .filter(|rule| {
                rule.category == Category::Secret
                    && rule.tier == Tier::Strict
                    && texts().any(|text| rule.finds_in(text))
            })
            .map(|rule| rule.id.clone())
            .collect();
        let named = whole().any(|text| !crate::labels::key_values(text, false).is_empty());
        let set = || {
            spaced
                .as_ref()
                .is_some_and(|r| !crate::labels::setting_values(&r.text).is_empty())
        };
        if named || set() {
            ids.push(crate::labels::KEY_VALUE_RULE.to_owned());
        }
        ids
    }
}

fn parts_not_claimed(
    (start, end): (usize, usize),
    claimed: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut taken: Vec<(usize, usize)> = claimed
        .iter()
        .copied()
        .filter(|&(s, e)| s < end && start < e)
        .collect();
    taken.sort_unstable();
    let mut parts = Vec::new();
    let mut from = start;
    for (s, e) in taken {
        if from < s {
            parts.push((from, s));
        }
        from = from.max(e);
    }
    if from < end {
        parts.push((from, end));
    }
    parts
}

struct NewFindings<'a> {
    text: &'a str,
    known: &'a [ContentFinding],
    own: Vec<Hidden>,
    more: Vec<ContentFinding>,
}

impl NewFindings<'_> {
    fn add(&mut self, new: ContentFinding) -> Option<()> {
        let known = self
            .known
            .iter()
            .any(|f| f.start <= new.start && new.end <= f.end);
        let next = self.own.partition_point(|o| o.end <= new.start);
        let over_own = self.own.get(next).is_some_and(|o| o.start < new.end);
        if !known && !over_own {
            merge_finding(self.text, &mut self.more, new);
        }
        (self.more.len() <= MAX_FINDINGS_PER_TEXT).then_some(())
    }
}

fn whole_letters(text: &str, start: usize, end: usize) -> (usize, usize) {
    (
        text.floor_char_boundary(start),
        text.ceil_char_boundary(end),
    )
}

fn sort_findings(findings: &mut [ContentFinding]) {
    findings.sort_by(|a, b| (a.start, &a.rule_id).cmp(&(b.start, &b.rule_id)));
}

fn merge_finding(text: &str, findings: &mut Vec<ContentFinding>, mut new: ContentFinding) {
    if findings
        .iter()
        .any(|f| f.start <= new.start && new.end <= f.end)
    {
        return;
    }
    let (start, end) = (new.start, new.end);
    findings.retain(|f| {
        let apart = f.end <= new.start || new.end <= f.start;
        if !apart {
            new.start = new.start.min(f.start);
            new.end = new.end.max(f.end);
            if f.severity > new.severity {
                (new.rule_id, new.severity) = (f.rule_id.clone(), f.severity);
                new.category = f.category;
            }
        }
        apart
    });
    if (new.start, new.end) != (start, end) {
        new.masked = Masked::of(text.get(new.start..new.end).unwrap_or_default(), 0);
    }
    findings.push(new);
}

#[derive(Clone, Copy)]
struct Named<'a> {
    rule_id: &'a str,
    category: Category,
    severity: Severity,
    keep_prefix: usize,
}

fn with_whole_numbers(
    text: &str,
    part: (usize, usize),
    numbers: &[Vec<(usize, usize)>],
    labeled: bool,
    claimed: &[(usize, usize)],
) -> (usize, usize) {
    let around = |(mut start, mut end): (usize, usize)| {
        for _ in 0..=numbers.len() {
            for places in numbers {
                let first = places.partition_point(|&(_, e)| e <= start);
                for &(s, e) in &places[first..] {
                    if s >= end {
                        break;
                    }
                    (start, end) = (start.min(s), end.max(e));
                }
            }
        }
        (start, end)
    };
    let (mut start, mut end) = around(part);
    if labeled {
        let groups_end = crate::labels::end_of_digit_groups(text, start, end);
        (start, end) = around((start, groups_end));
    }
    for &(s, e) in claimed {
        if s >= part.1 {
            end = end.min(s);
        } else if e <= part.0 {
            start = start.max(e);
        }
    }
    (start, end)
}

impl ContentRule {
    fn finding(&self, value: &str, (start, end): (usize, usize)) -> ContentFinding {
        ContentFinding {
            rule_id: self.id.clone(),
            category: self.category,
            severity: self.severity,
            line: 0,
            column: 0,
            start,
            end,
            masked: Masked::of(value, self.keep_prefix),
        }
    }

    fn valid_places(&self, text: &str) -> Vec<(usize, usize)> {
        let mut places = Vec::new();
        let mut pos = 0;
        while pos <= text.len() {
            let Some(caps) = self.regex.captures_at(text, pos) else {
                break;
            };
            let Some(whole) = caps.get(0) else { break };
            let number = caps.get(1).unwrap_or(whole);
            if self
                .validator
                .is_none_or(|v| v.accepts(number.as_str(), whole.as_str()))
            {
                places.push((number.start(), number.end()));
            }
            pos = resume_after(text, &whole);
        }
        places
    }

    fn finds_in(&self, text: &str) -> bool {
        let mut pos = 0;
        while pos <= text.len() {
            let Some(caps) = self.regex.captures_at(text, pos) else {
                return false;
            };
            let Some(whole) = caps.get(0) else {
                return false;
            };
            let secret = caps.get(1).unwrap_or(whole);
            if secret.start() < secret.end()
                && self
                    .validator
                    .is_none_or(|v| v.accepts(secret.as_str(), whole.as_str()))
            {
                return true;
            }
            pos = resume_after(text, &whole);
        }
        false
    }
}

fn resume_after(text: &str, m: &regex::Match<'_>) -> usize {
    m.end().max(next_char_boundary(text, m.start()))
}

fn next_char_boundary(text: &str, at: usize) -> usize {
    text.get(at..)
        .and_then(|rest| rest.chars().next())
        .map_or(text.len() + 1, |c| at + c.len_utf8())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Masked {
    pub prefix: String,
    pub chars: usize,
}

impl Masked {
    fn of(value: &str, keep_prefix: usize) -> Self {
        let chars = value.chars().count();
        let prefix = if keep_prefix > 0 && chars > keep_prefix * 2 {
            value.chars().take(keep_prefix).collect()
        } else {
            String::new()
        };
        Masked { prefix, chars }
    }
}

#[derive(Debug)]
pub struct Scanner<'a> {
    pub rules: &'a SecretRules,
    pub level: Tier,
    pub off: HashSet<String>,
}

impl<'a> Scanner<'a> {
    pub fn code(rules: &'a SecretRules) -> Self {
        Scanner {
            rules,
            level: Tier::Strict,
            off: HashSet::new(),
        }
    }

    pub fn scan(&self, text: &str) -> TextScan {
        self.rules.scan_level(text, self.level, &self.off)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentFinding {
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub line: usize,
    pub column: usize,
    pub start: usize,
    pub end: usize,
    pub masked: Masked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextScan {
    pub findings: Vec<ContentFinding>,
    pub truncated: bool,
}

impl Validator {
    fn accepts(self, value: &str, whole: &str) -> bool {
        match self {
            Validator::Luhn => luhn_valid(value),
            Validator::ThaiNationalId => thai_national_id_valid(value),
            Validator::MixedAlnum => {
                value.chars().any(|c| c.is_ascii_uppercase())
                    && value.chars().any(|c| c.is_ascii_lowercase())
                    && value.chars().any(|c| c.is_ascii_digit())
            }
            Validator::NotPlaceholder => !looks_like_placeholder(value),
            Validator::UrlPassword => {
                let password = value.split_once(':').map_or(value, |(_, p)| p);
                let web = ["http://", "https://"].iter().any(|s| {
                    whole
                        .get(..s.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(s))
                });
                let port_and_query = web
                    && password.split_once('?').is_some_and(|(port, query)| {
                        query.contains('=')
                            && !port.starts_with('0')
                            && port.bytes().all(|b| b.is_ascii_digit())
                            && port.parse::<u16>().is_ok()
                    });
                !port_and_query
                    && !["${", "{{", "<", ">", "%(", "$("]
                        .iter()
                        .any(|t| password.contains(t))
            }
            Validator::HeaderValue => {
                !looks_like_placeholder(value)
                    && (value.chars().any(|c| c.is_ascii_digit())
                        || value.contains(['+', '/', '='])
                        || (value.chars().any(|c| c.is_ascii_uppercase())
                            && value.chars().any(|c| c.is_ascii_lowercase())))
            }
            Validator::NotExampleEmail => !is_example_email(value),
            Validator::TokenLike => {
                !looks_like_placeholder(value)
                    && (value.chars().any(|c| c.is_ascii_digit())
                        || value.contains(['+', '='])
                        || (value.chars().count() >= 20
                            && value.chars().any(|c| c.is_ascii_uppercase())
                            && value.chars().any(|c| c.is_ascii_lowercase())))
            }
        }
    }
}

fn digits(value: &str) -> Vec<u32> {
    value.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn_valid(value: &str) -> bool {
    let d = digits(value);
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 { y - 9 } else { y }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn thai_national_id_valid(value: &str) -> bool {
    let d = digits(value);
    if d.len() != 13 || d[0] == 0 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let sum: u32 = d[..12]
        .iter()
        .zip((2..=13).rev())
        .map(|(&x, w)| x * w)
        .sum();
    (11 - sum % 11) % 10 == d[12]
}

pub(crate) fn looks_like_placeholder(value: &str) -> bool {
    const EXACT: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "changeme",
        "change_me",
        "change-me",
        "example",
        "placeholder",
        "dummy",
        "sample",
        "none",
        "null",
        "undefined",
        "todo",
        "redacted",
    ];
    const CONTAINS: &[&str] = &[
        "${",
        "{{",
        "%(",
        "$(",
        "process.env",
        "os.environ",
        "getenv",
        "env(",
        "your_",
        "your-",
        "yourpassword",
        "example",
        "changeme",
        "placeholder",
        "[[arkguard:",
    ];
    let lower = value.to_lowercase();
    let first = lower.chars().next();
    let in_angles = lower.starts_with('<') && lower.ends_with('>');
    EXACT.contains(&lower.as_str())
        || in_angles
        || CONTAINS.iter().any(|c| lower.contains(c))
        || lower.chars().all(|c| Some(c) == first)
        || lower
            .chars()
            .all(|c| matches!(c, '*' | 'x' | '.' | '-' | '_'))
}

fn is_image_scale_name(domain: &str) -> bool {
    let Some((name, extension)) = domain.rsplit_once('.') else {
        return false;
    };
    let Some(scale) = name.strip_suffix('x') else {
        return false;
    };
    let digits =
        |part: &str| (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    matches!(
        extension,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "avif"
    ) && scale.split_once('.').map_or_else(
        || digits(scale),
        |(whole, part)| digits(whole) && digits(part),
    )
}

fn is_example_email(value: &str) -> bool {
    let domain = value.rsplit('@').next().unwrap_or("").to_lowercase();
    is_image_scale_name(&domain)
        || matches!(
            domain.as_str(),
            "example.com" | "example.org" | "example.net" | "localhost"
        )
        || [
            ".example",
            ".test",
            ".invalid",
            ".localhost",
            ".example.com",
        ]
        .iter()
        .any(|suffix| domain.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> &'static SecretRules {
        SecretRules::builtin().expect("the built-in rules must load")
    }

    fn rule_ids(text: &str) -> Vec<String> {
        rules()
            .scan_report(text)
            .findings
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    const CONTENT_CASES: &[(&str, &str, &str)] = &[
        (
            "private-key-block",
            "-----BEGIN RSA PRIVATE KEY-----\nARKGUARDFAKE\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
        ),
        (
            "license-key",
            "--key ARKG1.eyJmb3JtYXQiOjIsImxpY2Vuc2U.LS0tLS1CRUdJTiBTU0ggU0lH",
            "ARKG1 is the prefix · file.ARKG1.txt",
        ),
        (
            "private-key-unterminated",
            "x\n-----BEGIN OPENSSH PRIVATE KEY-----\nARKGUARDFAKE",
            "-----BEGIN CERTIFICATE-----\nabc",
        ),
        (
            "aws-access-key-id",
            "key = AKIAARKGUARDFAKE0001",
            "AKIA1234",
        ),
        (
            "github-token",
            "token ghp_ARKGUARDFAKE000000000000000000000000",
            "ghp_tooShort",
        ),
        (
            "github-fine-grained-token",
            "github_pat_11ARKGUARDFAKE000000000000_abcdefghij",
            "github_pat_short",
        ),
        ("gitlab-token", "glpat-ARKGUARDFAKE00000000", "glpat-short"),
        (
            "slack-token",
            "xoxb-ARKGUARDFAKE-0001",
            "xoxq-ARKGUARDFAKE-0001",
        ),
        (
            "slack-webhook",
            "https://hooks.slack.com/services/TARKGUARD/BFAKE0001/ARKGUARDFAKE00000000",
            "https://hooks.slack.com/services/lower/b/c",
        ),
        (
            "discord-webhook",
            "https://discord.com/api/webhooks/123456789012345678/ARKGUARDFAKE_000000000000",
            "https://discord.com/api/webhooks/notdigits/ARKGUARDFAKE_000000000000",
        ),
        (
            "telegram-bot-token",
            "bot 123456789:ARKGUARDFAKE_0000000000000000000000",
            "12:ARKGUARDFAKE",
        ),
        (
            "stripe-key",
            "sk_live_ARKGUARDFAKE0000",
            "sk_prod_ARKGUARDFAKE0000",
        ),
        (
            "google-api-key",
            "AIzaARKGUARDFAKE00000000000000000000000",
            "AIzaShort",
        ),
        (
            "anthropic-api-key",
            "sk-ant-api03-ARKGUARDFAKE00000000000000",
            "sk-ant-",
        ),
        (
            "openai-style-api-key",
            "sk-proj-ARKGUARDfake0000000000",
            "class=\"sk-loading-spinner-container-wide\"",
        ),
        (
            "huggingface-token",
            "hf_ARKGUARDFAKE0000000000000000000000",
            "hf_short",
        ),
        (
            "npm-token",
            "npm_ARKGUARDFAKE000000000000000000000000",
            "npm_short",
        ),
        (
            "pypi-token",
            "pypi-AgEIcHlwaS5vcmcARKGUARDFAKE00000000000000000000000000000000000000",
            "pypi-short",
        ),
        (
            "sendgrid-key",
            "SG.ARKGUARDFAKE0000000000.ARKGUARDFAKE0000000000000000000000000000000",
            "SG.short.short",
        ),
        (
            "azure-storage-key",
            "AccountKey=ARKGUARDFAKE0000000000000000000000000000==",
            "AccountKey=short",
        ),
        (
            "url-credentials",
            "postgres://admin:ARKGUARDFAKE123@db.internal:5432/app",
            "postgres://admin:${DB_PASSWORD}@db.internal:5432/app",
        ),
        (
            "authorization-header",
            "Authorization: Bearer ARKGUARDFAKE0123456789",
            "Basic authentication is required",
        ),
        (
            "authorization-value",
            "Authorization: Basic abcd/efgh/ijkl/mnop",
            "Authorization: Basic authentication",
        ),
        (
            "bank-account",
            "account no: 123-456-7890",
            "account no: 12345",
        ),
        (
            "jwt",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJBUktHVUFSRCJ9.ARKGUARDFAKEsignature0",
            "eyJhbGci.short",
        ),
        (
            "assigned-secret",
            "password = \"ARKGUARDFAKE-pass1\"",
            "password = \"changeme\"",
        ),
        (
            "thai-national-id",
            "\u{0E40}\u{0E25}\u{0E02}\u{0E1A}\u{0E31}\u{0E15}\u{0E23} 1-1001-00001-00-6",
            "\u{0E40}\u{0E25}\u{0E02}\u{0E1A}\u{0E31}\u{0E15}\u{0E23} 1-1001-00001-00-7",
        ),
        (
            "payment-card",
            "card 4111 1111 1111 1111",
            "card 4111 1111 1111 1112",
        ),
        (
            "email-address",
            "\u{0E15}\u{0E34}\u{0E14}\u{0E15}\u{0E48}\u{0E2D} somchai.fake@arkguard-fake.co.th",
            "someone@example.com",
        ),
        ("ip-address", "connect to 10.1.2.3 failed", "version 1.2.3"),
        (
            "home-directory",
            "at C:\\Users\\fakeuser\\app\\main.rs",
            "at C:\\Program Files\\app",
        ),
        ("hostname", "on DESKTOP-ARK0FAKE", "on DESKTOP-1"),
        (
            "ipv6-address",
            "peer fe80::1ff:fe23:4567:890a closed",
            "at 12:34:56 on std::fs",
        ),
        ("ipv6-short", "listening on [::1]:8080", "use std::fs"),
        (
            "computer-name",
            "COMPUTERNAME=WORKSTATION7",
            "computer name unknown",
        ),
        ("username-label", "username: fakeuser01", "username"),
        (
            "thai-phone-number",
            "\u{0E42}\u{0E17}\u{0E23} 081-234-5678",
            "0812345678901",
        ),
    ];

    #[test]
    fn red_6_the_level_of_a_file_follows_its_name() {
        for name in [
            "notes.txt",
            "I:\\work\\app\\Notes.TXT",
            "docs/README.md",
            "config/app.yaml",
            "settings.json",
            "app.properties",
            ".env.local",
            "C:/x/.env",
            "notes.txt. ",
        ] {
            assert_eq!(Tier::for_file(name), Tier::Data, "{name}");
        }
        for name in [
            "app.py",
            "src/main.rs",
            "txt",
            "a.txt/b.js",
            "Makefile",
            "x.txt.sh",
            "",
        ] {
            assert_eq!(Tier::for_file(name), Tier::Strict, "{name}");
        }
    }

    #[test]
    fn red_2_only_a_web_address_can_have_a_port_before_its_query() {
        let found = |text: &str| !rules().scan_text(text).findings.is_empty();
        for hidden in [
            "postgres://u:443?x=1@host/app",
            "postgres://admin:1234?k=hunter2secret@db/app",
            "redis://:6379?a=b@cache/0",
            "https://u:+443?x=1@host/",
            "https://u:00443?x=1@host/",
            "https://u:65536?x=1@host/",
            "https://u:443?nothing@host/",
        ] {
            assert!(found(hidden), "{hidden}");
        }
        for stays in ["http://host:3000?email=a@b.c", "HTTPS://host:8443?x=1@y"] {
            let ids: Vec<_> = rules().scan_text(stays).findings;
            assert!(
                ids.iter().all(|f| f.rule_id != "url-credentials"),
                "{stays}"
            );
        }
    }

    #[test]
    fn builtin_rules_load() {
        let r = rules();
        assert!(r.version >= 1);
        assert!(r.secret_dirs().contains(&".git".to_owned()));
        assert!(r.dependency_dirs().contains(&"node_modules".to_owned()));
    }

    #[test]
    fn tst_1_every_content_rule_has_positive_and_negative_case() {
        for rule in rules().content_rules() {
            assert!(
                CONTENT_CASES.iter().any(|(id, _, _)| *id == rule.id),
                "rule {} has no test yet (TST-1)",
                rule.id
            );
        }
    }

    #[test]
    fn dat_1_content_rules_find_positive_and_skip_negative() {
        for (id, positive, negative) in CONTENT_CASES {
            assert!(
                rule_ids(positive).iter().any(|r| r == id),
                "{id} must match in {positive:?} but got {:?}",
                rule_ids(positive)
            );
            assert!(
                !rule_ids(negative).iter().any(|r| r == id),
                "{id} must not match in {negative:?}"
            );
        }
    }

    #[test]
    fn red_2_a_token_is_found_beside_colours_escapes_and_letters_of_any_language() {
        let tail = |n: usize| "ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..n].to_owned();
        let tokens = [
            format!("ghp_{}", tail(36)),
            format!("github_pat_{}", tail(40)),
            format!("glpat-{}", tail(20)),
            format!("xoxb-{}", tail(30)),
            "AKIAARKGUARDFAKE0001".to_owned(),
            format!("eyJhbGciOi{0}.eyJ{0}.{0}Zq9", tail(20)),
            format!("sk-svcacct-{}aZ1", tail(40)),
            format!("sk-admin-{}aZ1", tail(40)),
            format!("pypi-AgEIcHlwaS5vcmc{}{}", tail(40), tail(40)),
        ];
        let around = [
            ("a\u{e01}", ""),
            ("\u{e01}a\u{e02}", ""),
            ("3D", ""),
            ("\u{1b}[32m", "\u{1b}[0m"),
            ("\u{1b}[1;38;5;186m", "\u{1b}[m"),
            ("\u{1b}[01;31m\u{1b}[K", "\u{1b}[m\u{1b}[K"),
            ("a\\n", "\\nb"),
            ("a\\t", "\\tb"),
            ("\\x22", "\\x22"),
            ("\\u0022", "\\u0022"),
            ("\\033[32m", "\\033[0m"),
            ("\\e[32m", "\\e[0m"),
            ("\\u001b[32m", "\\u001b[39m"),
            ("token%3D", "%26x"),
            ("%22", "%22"),
            (
                "\u{e23}\u{e2b}\u{e31}\u{e2a}",
                "\u{e04}\u{e23}\u{e31}\u{e1a}",
            ),
            ("\u{e17}\u{e35}\u{e48}", "\u{e17}\u{e35}\u{e48}"),
            ("\u{5bc6}\u{94a5}", "\u{3002}"),
            ("my_", ""),
            ("x", ""),
            ("x", "_old"),
        ];
        for token in &tokens {
            for (before, after) in around {
                for level in [Tier::Strict, Tier::Data, Tier::Loose, Tier::Report] {
                    let text = format!("one\n  {before}{token}{after}\ntwo\n");
                    let scan = rules().scan_level(&text, level, &HashSet::new());
                    let hidden = scan
                        .findings
                        .iter()
                        .any(|f| text[f.start..f.end].contains(token.as_str()) && f.line == 2);
                    assert!(hidden, "{level:?} {text:?} {:?}", scan.findings);
                    let ids = rules().secret_rule_ids(&text);
                    assert!(!ids.is_empty(), "{text:?}");
                }
            }
            let split = format!("a \u{1b}[31m{}\u{1b}[0m{} b", &token[..6], &token[6..]);
            let scan = rules().scan_text(&split);
            assert_eq!(scan.findings.len(), 1, "{split:?}");
            let f = &scan.findings[0];
            assert!(split[f.start..f.end].ends_with(&token[6..]), "{split:?}");
            assert!(split[f.start..f.end].starts_with(&token[..6]), "{split:?}");
        }
        let short = format!("sk-{}aZ1", tail(40));
        for before in ["a\u{e01}", "\u{e01}a\u{e02}", "\u{1b}[32m", "\\n", "a%3D"] {
            let left = left_of(&format!("one\n{before}{short}\ntwo\n"), Tier::Strict);
            assert_eq!(left, format!("one\n{before}#\ntwo\n"));
        }
        let coloured = "\u{1b}[34mpassword\u{1b}[0m=\u{1b}[32mhunter2x9\u{1b}[0m";
        let scan = rules().scan_prose(coloured);
        assert!(
            scan.findings
                .iter()
                .any(|f| coloured[f.start..f.end].contains("hunter2x9")),
            "{:?}",
            scan.findings
        );
    }

    #[test]
    fn red_2_a_token_with_unseen_characters_inside_is_found() {
        let tail = |n: usize| "ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..n].to_owned();
        let tokens = [
            format!("ghp_{}", tail(36)),
            format!("glpat-{}", tail(20)),
            "AKIAARKGUARDFAKE0001".to_owned(),
        ];
        for token in &tokens {
            let every = |before: &str, after: &str| -> String {
                token
                    .chars()
                    .map(|c| format!("{before}{c}{after}"))
                    .collect()
            };
            let mut cases = vec![
                every("", "\0"),
                every("\0", ""),
                every("_\u{8}", ""),
                token.chars().map(|c| format!("{c}\u{8}{c}")).collect(),
            ];
            for mark in [
                "\u{200b}",
                "\u{ad}",
                "\u{2060}",
                "\u{feff}",
                "\u{200e}",
                "\u{202c}",
                "\u{fe0f}",
                "\u{34f}",
                "\u{3164}",
                "\u{180b}",
                "\u{e0041}",
                "\u{200b}\u{200c}\u{fe0f}",
                "\\u200b",
                "\\u00AD",
                "\\uFEFF",
                "\\u001b[0m\\u001b[1m",
                "\\x1b[0m",
            ] {
                for at in [3, token.len() / 2] {
                    cases.push(format!("{}{mark}{}", &token[..at], &token[at..]));
                }
            }
            for made in cases {
                for level in [Tier::Strict, Tier::Data, Tier::Loose, Tier::Report] {
                    let text = format!("one\nx {made} y\ntwo\n");
                    let scan = rules().scan_level(&text, level, &HashSet::new());
                    let from = 6 + made.len() / 10;
                    let to = 6 + made.len() - made.len() / 10;
                    let hidden = scan
                        .findings
                        .iter()
                        .any(|f| f.start <= from && to <= f.end && f.line == 2);
                    assert!(hidden, "{level:?} {text:?} {:?}", scan.findings);
                    assert!(!rules().secret_rule_ids(&text).is_empty(), "{text:?}");
                }
            }
        }
    }

    fn as_powershell_lists_it(name: &str, value: &str, width: usize) -> String {
        let room = width - name.len() - 3;
        let letters: Vec<char> = value.chars().collect();
        let mut out = format!("\r\nid{} : 7\r\n", " ".repeat(name.len() - 2));
        for (i, part) in letters.chunks(room).enumerate() {
            let head = if i == 0 {
                format!("{name} : ")
            } else {
                " ".repeat(name.len() + 3)
            };
            out.push_str(&head);
            out.extend(part);
            out.push_str("\r\n");
        }
        out + &format!("last{} : ok\r\n", " ".repeat(name.len() - 4))
    }

    #[test]
    fn red_2_a_token_that_powershell_cuts_into_lines_is_hidden() {
        let token = format!(
            "ghp_{}",
            &"ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..36]
        );
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}",
            "eyJBUktHVUFSREZBS0U".repeat(12),
            "ARKGUARDFAKEsig0".repeat(3)
        );
        let mut cases = Vec::new();
        for width in [79, 119] {
            for before in width - 60..width - 12 {
                let value = format!("{} {token}, then more", "w".repeat(before - 1));
                cases.push((
                    as_powershell_lists_it("detail", &value, width),
                    token.clone(),
                ));
            }
            for name in ["header", "access_token"] {
                cases.push((as_powershell_lists_it(name, &jwt, width), jwt.clone()));
                let coloured = as_powershell_lists_it(name, &jwt, width).replace(
                    &format!("{name} : "),
                    &format!("\u{1b}[32;1m{name} : \u{1b}[0m"),
                );
                cases.push((coloured, jwt.clone()));
            }
        }
        cases.push((
            format!(
                "    + CategoryInfo          : NotSpecified: (:) [], RuntimeException\r\n    + FullyQualifiedErrorId : could not reach the server with a long word https://user:{} \r\n   {}@github.example.com/x\r\n \r\n",
                &token[..2],
                &token[2..]
            ),
            token.clone(),
        ));
        for (text, secret) in &cases {
            for level in [Tier::Strict, Tier::Data, Tier::Loose, Tier::Report] {
                let scan = rules().scan_level(text, level, &HashSet::new());
                let mut left = text.clone();
                for f in scan.findings.iter().rev() {
                    left.replace_range(f.start..f.end, "#");
                }
                let left: String = left.split_whitespace().collect();
                let tail = &secret[secret.len() - 12..];
                assert!(!left.contains(tail), "{level:?} {text} {left}");
                assert!(left.contains("last:ok") || left.contains("+Cat"), "{left}");
            }
        }
    }

    #[test]
    fn red_2_aligned_lines_that_were_not_cut_are_read_as_written() {
        let token = format!(
            "ghp_{}",
            &"ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..36]
        );
        for text in [
            format!("GITHUB_TOKEN : {token} of the bot\n               next\n"),
            format!("GITHUB_TOKEN : {token}\nnext\n"),
            format!("GITHUB_TOKEN : {token}\n                 next\n"),
            format!("a : {token}\n  b\n"),
            "--password-file : read the password from a file with this name\n                  and never print it\n".to_owned(),
            "    let first: String = make_the_first_one_of_them(alpha,\n               beta);\n".to_owned(),
        ] {
            for level in [Tier::Strict, Tier::Loose] {
                let plain = rules().scan_as_written(&text, level, &HashSet::new(), &[]);
                let scan = rules().scan_level(&text, level, &HashSet::new());
                let places = |s: &TextScan| -> Vec<(usize, usize)> {
                    s.findings.iter().map(|f| (f.start, f.end)).collect()
                };
                assert_eq!(places(&scan), places(&plain), "{level:?} {text}");
            }
        }
    }

    fn left_of(text: &str, level: Tier) -> String {
        let scan = rules().scan_level(text, level, &HashSet::new());
        let mut left = text.to_owned();
        for f in scan.findings.iter().rev() {
            left.replace_range(f.start..f.end, "#");
        }
        left
    }

    #[test]
    fn red_2_a_quoted_value_is_hidden_to_the_quote_that_closes_it() {
        let all = [Tier::Strict, Tier::Data, Tier::Loose];
        let cases: [(&str, &str, &[Tier]); 9] = [
            (
                r#"{"password": "Hunter2x\"Zq9Vb4Kw", "port": 1}"#,
                r##"{"password": "#", "port": 1}"##,
                &all,
            ),
            (
                r#"{"password": "Hunter2x\\\"Zq9 Vb4Kw"}"#,
                r##"{"password": "#"}"##,
                &all,
            ),
            (
                r#"declare -x DB_PASSWORD="Hunter2x\"Zq9Vb4Kw""#,
                r##"declare -x DB_PASSWORD="#""##,
                &all,
            ),
            (
                "password: 'Hunter2x''Zq9Vb4Kw'\nport: 1",
                "password: '#'\nport: 1",
                &all[1..],
            ),
            (
                r#"{"password": "Hunter2x Zq9Vb4Kw", "port": 1}"#,
                r##"{"password": "#", "port": 1}"##,
                &all[1..],
            ),
            (
                r#"{"password": "Hunter2x<Zq9Vb4Kw", "port": 1}"#,
                r##"{"password": "#", "port": 1}"##,
                &all,
            ),
            (
                r#"{"password": "Hunter2x>Zq9Vb4Kw"}"#,
                r##"{"password": "#"}"##,
                &all,
            ),
            (
                r#"password = "C:\Hunter2x\" # the end"#,
                r##"password = "#" # the end"##,
                &all,
            ),
            (
                r#"a("password=\"Hunter2x9\"", "next")"#,
                r##"a("password=\"#\"", "next")"##,
                &all[1..2],
            ),
        ];
        for (text, left, levels) in cases {
            for level in levels {
                assert_eq!(left_of(text, *level), left, "{level:?} {text}");
            }
        }
        for text in [
            r#"{"password": "Enter your password", "port": "1"}"#,
            r#"{"password": "Must have 8 characters or more"}"#,
            r#"{"password": "<your password 1>"}"#,
        ] {
            assert_eq!(left_of(text, Tier::Data), text);
        }
        assert_eq!(
            left_of(
                r#"{"password": "Enter your password", "x": 1}"#,
                Tier::Loose
            ),
            r##"{"password": "# your password", "x": 1}"##
        );
    }

    const LEVELS: [Tier; 4] = [Tier::Strict, Tier::Data, Tier::Loose, Tier::Report];

    #[test]
    fn red_2_a_space_of_any_kind_after_a_name_does_not_stop_the_scan() {
        for space in [
            "\u{a0}", "\u{3000}", "\u{2003}", "\r", "\u{b}", "\u{85}", " \u{a0}",
        ] {
            for value in ["a", "\u{e23}\u{e2b}\u{e31}\u{e2a}", ">", "Hunter2x9"] {
                for name in ["password:", "Password: ", "password=", "API_TOKEN="] {
                    let text = format!("one\n{name}{space}{value}\ntwo\n");
                    for level in LEVELS {
                        let left = left_of(&text, level);
                        assert!(left.starts_with("one\n"), "{level:?} {text:?} {left:?}");
                        if value == "Hunter2x9" {
                            let may_stay = level < Tier::Data || space == "\r";
                            assert!(!left.contains(value) || may_stay, "{left:?}");
                            assert!(left.ends_with("\ntwo\n"), "{level:?} {text:?} {left:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn red_2_a_space_of_any_kind_before_the_colon_is_a_space() {
        for space in ["\u{a0}", "\u{3000}", "\u{2003}", "\t\u{a0} "] {
            for name in [
                "password",
                "- **Password**",
                "api_key",
                "\"password\"",
                "`secret`",
            ] {
                for sep in [":", " =", ": "] {
                    let text = format!("one\n{name}{space}{sep}Hunter2x9\ntwo\n");
                    for level in [Tier::Data, Tier::Loose, Tier::Report] {
                        let left = left_of(&text, level);
                        assert!(!left.contains("Hunter2x9"), "{level:?} {text:?} {left:?}");
                    }
                }
            }
        }
        let text = "password\u{a0}\" : api_key\u{a0}\\u001b[0m\u{2003}\u{3000}\u{1b}:=\napi_key";
        for level in LEVELS {
            assert!(left_of(text, level).starts_with("password"));
        }
    }

    #[test]
    fn red_2_two_values_whose_quotes_cross_are_both_hidden() {
        for text in [
            "export A='x' DB_PASSWORD='Hunter2x\\' API_TOKEN=\"it's Zq9Vb4Kw1x\"",
            "API_TOKEN: \"Hunter2x\\\"; DB_PASSWORD='Zq9V\"b4Kw1x'",
            "api_key: \"x1 y2 'password': 'Hunter2x\"\"'",
        ] {
            for level in LEVELS {
                let left = left_of(text, level);
                for part in ["Hunter2x", "Zq9V", "b4Kw1x", "x1 y2"] {
                    assert!(!left.contains(part), "{level:?} {text} {left}");
                }
            }
        }
        let text = "$token=\"Hunter2x\\\"; $password=\"Zq9V`\"b4Kw1x\"";
        let left = left_of(text, Tier::Loose);
        assert!(!left.contains("Zq9V") && !left.contains("b4Kw1x"), "{left}");
        let text = "password:\\\"abc123x token=\\\"Zq9Vb4Kw1x\"";
        for level in [Tier::Data, Tier::Loose] {
            let left = left_of(text, level);
            assert!(!left.contains("Zq9Vb4Kw1x"), "{level:?} {left}");
        }
    }

    #[test]
    fn red_2_names_and_values_in_a_log_with_written_escapes_are_found() {
        for text in [
            r#"{"log":"start\ntoken=Zq9Vb4Kw1x\nend"}"#,
            r#"{"log":"start\nsecret=Zq9Vb4Kw1x\nend"}"#,
            r#"{"log":"start\r\napi_key: Zq9Vb4Kw1x\r\nend"}"#,
            r#"{"log":"start\n\tpwd=Zq9Vb4Kw1x\nend"}"#,
            r#"{"body":"{\u0022password\u0022:\u0022Zq9Vb4Kw1x\u0022}"}"#,
            r#"{"url":"/x?a=1\u0026token=Zq9Vb4Kw1x"}"#,
            "body=user%3Dx%26password%3DZq9Vb4Kw1x%26z%3D1",
            r"\x22api_key\x22: \x22Zq9Vb4Kw1x\x22",
        ] {
            for level in [Tier::Data, Tier::Loose, Tier::Report] {
                let left = left_of(text, level);
                assert!(!left.contains("Zq9Vb4Kw1x"), "{level:?} {text} {left}");
            }
        }
        let text = r#"{"log":"start\ntoken=Zq9Vb4Kw1x\nend"}"#;
        let left = left_of(text, Tier::Data);
        assert!(left.starts_with(r##"{"log":"start\ntoken=#"##), "{left}");
        assert!(left.ends_with(r#""}"#), "{left}");
        let text = r#"{"body":"{\u0022password\u0022:\u0022Zq9Vb4Kw1x\u0022}"}"#;
        assert_eq!(
            left_of(text, Tier::Strict),
            r##"{"body":"{\u0022password\u0022:\u0022#\u0022}"}"##
        );
    }

    #[test]
    fn red_2_a_long_word_that_windows_powershell_cut_is_whole() {
        let tail = "ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz";
        let token = format!("ghp_{}", &tail[..36]);
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}Zq9",
            "eyJBUktHVUFSREZBS0U".repeat(8),
            "ARKGUARDFAKEsig0".repeat(2)
        );
        let cut = |text: &str, width: usize| -> String {
            let letters: Vec<char> = text.chars().collect();
            let lines: Vec<String> = letters.chunks(width).map(|c| c.iter().collect()).collect();
            lines.join("\r\n")
        };
        let mut cases = Vec::new();
        for width in [79, 80, 119, 120] {
            for secret in [&token, &jwt] {
                for before in [30, 50, 70] {
                    let said = format!("{} {secret} end", "w".repeat(before + width - 79));
                    let text = format!("{}\r\nAt line:1 char:239\r\n", cut(&said, width));
                    cases.push((text, secret.clone()));
                }
            }
        }
        let id = format!("    + FullyQualifiedErrorId : word word {jwt} end");
        cases.push((
            format!(
                "short\r\n{}  \r\n  {}    \r\n{}\r\n \r\n",
                &id[..118],
                &id[118..232],
                &id[232..]
            ),
            jwt.clone(),
        ));
        let long = format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}Zq9",
            "eyJBUktHVUFSREZBS0U".repeat(20),
            "ARKGUARDFAKEsig0".repeat(2)
        );
        let id = format!("    + FullyQualifiedErrorId : word {long} end");
        cases.push((
            format!(
                "short\r\n{}  \r\n  {}    \r\n{}    \r\n{}    \r\n{}\r\n \r\n",
                &id[..118],
                &id[118..232],
                &id[232..346],
                &id[346..460],
                &id[460..]
            ),
            long.clone(),
        ));
        for (text, secret) in &cases {
            for level in LEVELS {
                let left: String = left_of(text, level).split_whitespace().collect();
                assert!(
                    !left.contains(&secret[secret.len() - 14..]),
                    "{level:?} {text} {left}"
                );
            }
        }
        let key = format!("sk-ant-api03-{}", tail.repeat(2));
        let text = format!("ANTHROPIC_API_KEY={key}\nPORT=80\nLANG=C\n");
        assert_eq!(
            left_of(&text, Tier::Strict),
            "ANTHROPIC_API_KEY=#\nPORT=80\nLANG=C\n",
            "a token that ends with its line is not joined to the next line"
        );
    }

    #[test]
    fn red_2_every_way_to_write_a_quote_inside_quotes_is_known() {
        let long = format!(
            "{{\"password\": \"{}\\\"{}\"}}",
            "Hunter2x".repeat(40),
            "Zq9Vb4Kw".repeat(6)
        );
        for text in [
            "DB_PASSWORD='Hunter2x'\\''Zq9Vb4Kw'\n",
            "$DB_PASSWORD = 'Hunter2x''Zq9Vb4Kw\\'\n",
            "$DB_PASSWORD = \"Hunter2x`\"Zq9Vb4Kw\"\n",
            r#"{"log":"{\"password\":\"Hunter2x\\\"Zq9Vb4Kw\"}"}"#,
            &long,
        ] {
            for level in LEVELS {
                let left = left_of(text, level);
                assert!(!left.contains("Zq9Vb4Kw"), "{level:?} {text} {left}");
                assert!(!left.contains("Hunter2x"), "{level:?} {text} {left}");
            }
        }
        for level in [Tier::Strict, Tier::Data] {
            assert_eq!(
                left_of(r#"{"password": "Hunter<2x>Zq9Vb4Kw"}"#, level),
                r##"{"password": "#"}"##
            );
            for text in [
                r#"{"password": "<password>"}"#,
                r#"{"password": "<your-password-1>"}"#,
            ] {
                assert_eq!(left_of(text, level), text);
            }
        }
    }

    #[test]
    fn red_2_what_follows_a_written_quote_or_a_crossing_value_is_hidden_too() {
        let token = format!(
            "ghp_{}",
            &"ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..36]
        );
        for text in [
            format!("{token}%22Zq9Vb4Kw"),
            "Bearer ARKGUARDFAKE0123456789ab\\u0027Zq9Vb4Kw".to_owned(),
        ] {
            for level in LEVELS {
                let left = left_of(&text, level);
                assert!(!left.contains("Zq9Vb4Kw"), "{level:?} {text} {left}");
            }
        }
        for (text, level, part) in [
            (
                r#"{"log":"api_key=Hunter2x\u0022Zq9(Vb4Kw"}"#,
                Tier::Data,
                "Vb4Kw",
            ),
            (
                r#"API_TOKEN: 'Hunter2x\', "token" : Zq9V'b4Kw1x"#,
                Tier::Loose,
                "b4Kw1x",
            ),
            (
                ", \u{e23}\u{e2b}\u{e31}\u{e2a}\u{e1c}\u{e48}\u{e32}\u{e19}=\"Qa1Z<xcvb,/'password'=\"Wb2Y'plok\\\\a\"password\"=\"Ec3H-nmju</a>",
                Tier::Data,
                "plok",
            ),
            (
                r#"{"log":"{\"password\":\"correcthorsebattery\"}"}"#,
                Tier::Strict,
                "horse",
            ),
            (
                r#"{"log":"{\"client_secret\":\"AbCdEfGhIjKlMnOpQrStUvWx\"}"}"#,
                Tier::Data,
                "KlMnOp",
            ),
        ] {
            let left = left_of(text, level);
            assert!(!left.contains(part), "{level:?} {text} {left}");
        }
        let nested = r#"{"m":"{\"password\":\"required\"}"}"#;
        assert_eq!(left_of(nested, Tier::Data), nested);
    }

    #[test]
    fn tst_2_quoted_values_on_one_long_line_are_closed_in_linear_time() {
        let piece = "\\\"password\\\":\\\"[[ARKGUARD:github-token:1]]\\\",";
        let text = piece.repeat(150_000 / piece.len());
        let started = std::time::Instant::now();
        let scan = rules().scan_level(&text, Tier::Data, &HashSet::new());
        assert!(!scan.truncated);
        assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
    }

    #[test]
    fn tst_2_odd_texts_never_stop_the_scan_or_give_a_wrong_place() {
        const PIECES: &[&str] = &[
            "\u{1b}[32m",
            "\u{1b}[0m",
            "\u{1b}]8;;https://x/\u{7}",
            "\u{1b}",
            "\\u001b[0m",
            "\\n",
            "\\r\\n",
            "\\\"",
            "\\",
            "\\\\",
            "\\\\\\\"",
            "\"",
            "'",
            "''",
            "'\\''",
            "`",
            "`\"",
            "\0",
            "\u{8}",
            "\u{200b}",
            "\u{ad}",
            "\u{fe0f}",
            "\u{feff}",
            "\u{a0}",
            "\u{3000}",
            "\u{85}",
            "\r",
            "\u{b}",
            "\u{e01}\u{e33}",
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{5bc6}",
            "\u{e9}",
            " ",
            "\t",
            "\n",
            "\r\n",
            "\n       ",
            " : ",
            ": ",
            "=",
            ":=",
            ";",
            ",",
            "<",
            ">",
            "</b>",
            "%22",
            "%3D",
            "%26",
            "\\u0022",
            "\\u0026",
            "{",
            "}",
            "(",
            ")",
            "password",
            "PASSWORD",
            "api_key",
            "token",
            "note",
            "DB_PASSWORD='",
            "API_TOKEN=\"",
            "secret: ",
            "\u{e23}\u{e2b}\u{e31}\u{e2a}\u{e1c}\u{e48}\u{e32}\u{e19}",
            "    + FullyQualifiedErrorId : ",
            "Authorization: Bearer ",
            "postgres://admin:",
            "@db.example.com/x",
            "Hunter2x9",
            "ghp_",
            "AKIA",
            "eyJ",
            "ARKGUARDFAKE0001",
            "ARKGUARDFAKE0123456789abcdefghijklmn",
            "[[ARKGUARD:github-token:1]]",
            "[[ARKGUARD:",
            "]]",
            "x",
            "7",
            "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww",
        ];
        let mut seed = 0x51_2026_1228_u64;
        let mut pick = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed >> 40).unwrap() % n
        };
        for _ in 0..1_500 {
            let count = 1 + pick(20);
            let text: String = (0..count).map(|_| PIECES[pick(PIECES.len())]).collect();
            for level in LEVELS {
                let scan = rules().scan_level(&text, level, &HashSet::new());
                let _ = rules().secret_rule_ids(&text);
                let mut end = 0;
                for f in &scan.findings {
                    assert!(text.get(f.start..f.end).is_some_and(|v| !v.is_empty()));
                    assert!(end <= f.start, "{level:?} {text:?} {:?}", scan.findings);
                    end = f.end;
                }
            }
        }
    }

    #[test]
    fn tst_2_many_secrets_beside_escapes_stop_the_scan_early() {
        let token = format!(
            "\\nghp_{} ",
            &"ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..36]
        );
        for piece in ["\\tPWD=ab1 ", token.as_str()] {
            let text = piece.repeat(1_000_000 / piece.len());
            let started = std::time::Instant::now();
            let scan = rules().scan_level(&text, Tier::Strict, &HashSet::new());
            assert!(scan.truncated, "{piece}: {}", scan.findings.len());
            assert!(started.elapsed().as_secs() < 8, "{:?}", started.elapsed());
        }
    }

    #[test]
    fn red_2_a_colour_or_a_written_line_break_after_a_secret_is_no_second_secret() {
        let token = format!(
            "ghp_{}",
            &"ARKGUARDFAKE0123456789abcdefghijklmnopqrstuvwxyz"[..36]
        );
        for after in [
            "\u{1b}[0m",
            "\u{1b}[m\u{1b}[K",
            "\u{1b}[0m:",
            "\\u001b[0m",
            "\\x1b[39m",
            "\\n",
            "\\r\\n",
            "\u{1b}[0m\\n",
        ] {
            for level in [Tier::Strict, Tier::Data] {
                for before in ["x ", "\u{1b}[32m"] {
                    let text = format!("{before}{token}{after} y");
                    assert_eq!(left_of(&text, level), format!("{before}#{after} y"));
                }
            }
        }
        for after in ["\u{1b}[0mZq9Vb4Kw", "\\nZq9Vb4Kw", "\u{1b}[31"] {
            let left = left_of(&format!("x {token}{after} y"), Tier::Strict);
            assert!(["x # y", "x ## y"].contains(&left.as_str()), "{left:?}");
        }
    }

    #[test]
    fn red_6_a_value_on_its_own_line_is_hidden_with_every_mark_inside() {
        for mark in [";", ",", "\"", "'", "|", "&", "=", ":", "#"] {
            for (before, after) in [
                ("db:\n  password: ", "\n  port: 1\n"),
                ("name     : x\r\npassword : ", "\r\nport     : 1\r\n"),
                ("[db]\npassword = ", "\nport = 1\n"),
            ] {
                let text = format!("{before}Hunter2x{mark}Zq9Vb4Kw{after}");
                let left = left_of(&text, Tier::Data);
                assert_eq!(left, format!("{before}#{after}"), "{text}");
            }
        }
        for mark in [";", ",", "\"", "'"] {
            for name in ["API_TOKEN=", "DB_PASSWORD=", "api_key: "] {
                let text = format!("a=1\n{name}Hunter2x{mark}Zq9Vb4Kw\nb=2\n");
                let left = left_of(&text, Tier::Data);
                assert_eq!(left, format!("a=1\n{name}#\nb=2\n"), "{text}");
            }
        }
        for text in [
            "password: string, token: string\n",
            "password: a, b, c and d\n",
            "- password: the login, not the pin\n",
        ] {
            assert_eq!(left_of(text, Tier::Data), text);
        }
    }

    #[test]
    fn red_2_a_setting_after_a_written_line_break_is_hidden_in_code_too() {
        for text in [
            "{\"log\": \"start\\nDB_PASSWORD=Hunter2x9Qz\\nend\"}",
            "{\"log\": \"start\\tAPI_TOKEN=Hunter2x9Qz\\r\\nend\"}",
            "{\"log\": \"\\u001b[32mexport DB_PASSWORD=Hunter2x9Qz\\u001b[0m\"}",
            "x\\u0022DB_PASSWORD=Hunter2x9Qz\\u0022",
        ] {
            for level in [Tier::Strict, Tier::Data, Tier::Loose] {
                let scan = rules().scan_level(text, level, &HashSet::new());
                let at = text.find("Hunter2x9Qz").unwrap();
                let hidden = scan
                    .findings
                    .iter()
                    .any(|f| f.start <= at && at + "Hunter2x9Qz".len() <= f.end);
                assert!(hidden, "{level:?} {text} {scan:?}");
            }
        }
        for text in [
            "println!(\"\\nTOKEN={}\", token);",
            "print(\"usage:\\nAPI_KEY=<your key> tool\\n\")",
            "\"\\n  password: string;\\n  token: String,\"",
            "let s = \"a\\nSECRET=$SECRET\";",
        ] {
            let scan = rules().scan_text(text);
            assert!(scan.findings.is_empty(), "{text} {scan:?}");
        }
    }

    #[test]
    fn red_2_ordinary_text_with_escapes_and_other_languages_is_left_alone() {
        for text in [
            "C:\\new\\temp\\app\\npm_modules\\x",
            "let s = \"a\\nb\\tc\";",
            "https://example.com/?q=%E0%B8%81%20abc",
            "\u{e44}\u{e1f}\u{e25}\u{e4c}abc123\u{e44}\u{e14}\u{e49}",
            "\u{1b}[32mok\u{1b}[0m 12 passed",
            "EURASIAN market",
            "npm_config_registry=https://registry.npmjs.org",
        ] {
            for level in [Tier::Strict, Tier::Data, Tier::Loose] {
                let scan = rules().scan_level(text, level, &HashSet::new());
                assert!(scan.findings.is_empty(), "{level:?} {text:?} {scan:?}");
            }
        }
    }

    #[test]
    fn dat_1_findings_never_contain_the_secret() {
        let all: Vec<&str> = CONTENT_CASES.iter().map(|(_, p, _)| *p).collect();
        let text = all.join("\n");
        let scan = rules().scan_report(&text);
        assert!(scan.findings.len() >= CONTENT_CASES.len());
        let json = serde_json::to_string(&scan).unwrap();
        for leaked in [
            "ARKGUARDFAKE",
            "ARKGUARDfake",
            "4111 1111 1111 1111",
            "1-1001-00001-00-6",
            "somchai.fake",
            "234-5678",
        ] {
            assert!(
                !json.contains(leaked),
                "result contains a secret {leaked:?}: {json}"
            );
        }
    }

    #[test]
    fn dat_2_mask_keeps_only_public_prefix() {
        let scan = rules().scan_text("AKIAARKGUARDFAKE0001");
        let f = &scan.findings[0];
        assert_eq!(f.masked.prefix, "AKIA");
        assert_eq!(f.masked.chars, 20);
        assert_eq!(Masked::of("abcdef", 4).prefix, "");
    }

    #[test]
    fn specific_rule_wins_over_generic_overlap() {
        let ids = rule_ids("sk-ant-api03-ARKGUARDFAKE00000000000000");
        assert_eq!(ids, vec!["anthropic-api-key".to_owned()]);
        let ids = rule_ids(
            "-----BEGIN EC PRIVATE KEY-----\nA\n-----END EC PRIVATE KEY-----\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nB",
        );
        assert_eq!(ids, vec!["private-key-block", "private-key-unterminated"]);
    }

    #[test]
    fn unterminated_key_does_not_swallow_following_secrets() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nMIIEARKGUARDFAKE+/=\nkey = AKIAARKGUARDFAKE0001";
        let scan = rules().scan_text(text);
        let ids: Vec<&str> = scan.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["private-key-unterminated", "aws-access-key-id"]);
        let key = &scan.findings[0];
        assert!(text[key.start..key.end].contains("MIIEARKGUARDFAKE"));
        assert!(!text[key.start..key.end].contains("key ="));
    }

    #[test]
    fn findings_report_line_and_column() {
        let scan =
            rules().scan_text("first line\n  token=ghp_ARKGUARDFAKE000000000000000000000000");
        let f = &scan.findings[0];
        assert_eq!((f.line, f.column), (2, 9));
    }

    #[test]
    fn tst_2_large_or_noisy_input_is_bounded() {
        let huge = "a".repeat(1 << 20);
        assert!(rules().scan_text(&huge).findings.is_empty());
        let noisy: String = (0..(MAX_FINDINGS_PER_TEXT + 50))
            .map(|i| format!("user{i}@arkguard-fake.co.th\n"))
            .collect();
        let scan = rules().scan_text(&noisy);
        assert_eq!(scan.findings.len(), MAX_FINDINGS_PER_TEXT);
        assert!(scan.truncated);
    }

    #[test]
    fn tst_2_a_chain_at_the_end_of_a_large_text_stays_within_the_round_budget() {
        for small in [0, 1, 4 * 1024, MAX_REPEATED_BYTES / MAX_ROUNDS] {
            assert_eq!(rounds_for(small), MAX_ROUNDS, "{small}");
        }
        for large in [1 << 20, 3 << 20, 4 << 20, 64 << 20, usize::MAX] {
            let rounds = rounds_for(large);
            assert!((MIN_ROUNDS..MAX_ROUNDS).contains(&rounds), "{large}");
            assert!(
                rounds == MIN_ROUNDS || rounds * large <= MAX_REPEATED_BYTES,
                "{large}"
            );
        }
        let chain = format!(
            "https://a:bcd@{}",
            "a:bcd@\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}/,".repeat(30)
        );
        let one_rule = SecretRules::from_toml(
            "version = 1\nsecret_dirs = []\ndependency_dirs = []\n\
             [[content]]\nid = \"url-credentials\"\ncategory = \"secret\"\nseverity = \"high\"\n\
             pattern = '''[a-z]+://([^\\s:/@]*:[^\\s/]{3,})@'''\n",
        )
        .unwrap();
        let plain = "\n".repeat(4 << 20);
        let started = std::time::Instant::now();
        let found = one_rule.scan_text(&format!("{plain}{chain}"));
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(90), "{elapsed:?}");
        assert!(found.truncated);
        assert!(
            found.findings.len() < MAX_ROUNDS,
            "{}",
            found.findings.len()
        );
        let found = one_rule.scan_text(&format!("{plain}PASSWORD=hunter2\n"));
        assert!(!found.truncated);
        assert_eq!(found.findings.len(), 1);
    }

    #[test]
    fn dat_1_a_large_text_with_one_secret_in_a_query_is_not_withheld() {
        let one_rule = SecretRules::from_toml(
            "version = 1\nsecret_dirs = []\ndependency_dirs = []\n\
             [[content]]\nid = \"github-token\"\ncategory = \"secret\"\nseverity = \"high\"\n\
             pattern = '''ghp_[A-Za-z0-9]{36}'''\n",
        )
        .unwrap();
        let plain = "\n".repeat(7 << 20);
        let line = "GET /cb?token=ghp_ARKGUARDFAKE000000000000000000000000&state=1 302\n";
        let found = one_rule.scan_prose(&format!("{plain}{line}"));
        assert!(!found.truncated);
        assert!(!found.findings.is_empty());
    }

    #[test]
    fn tst_2_rejected_long_matches_scan_in_linear_time() {
        let lowercase_keys = "sk-".repeat(400_000);
        let placeholder_urls = format!("a{}://u:${{x}}@", "-a".repeat(300_000));
        let started = std::time::Instant::now();
        assert!(rules().secret_rule_ids(&lowercase_keys).is_empty());
        assert!(rules().scan_text(&lowercase_keys).findings.is_empty());
        assert!(rules().secret_rule_ids(&placeholder_urls).is_empty());
        assert!(rules().scan_text(&placeholder_urls).findings.is_empty());
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(20), "{elapsed:?}");
        let mixed = format!("{lowercase_keys} token sk-proj-ARKGUARDfake0123456789abcdEF");
        assert_eq!(rules().secret_rule_ids(&mixed), ["openai-style-api-key"]);
    }

    #[test]
    fn sbx_7_secret_rule_ids_are_not_hidden_by_cap_or_rule_order() {
        let mut text = "AKIAARKGUARDFAKE0001\n".repeat(MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("token = ghp_ARKGUARDFAKE000000000000000000000000\n");
        assert!(rules().scan_text(&text).truncated);
        assert_eq!(
            rules().secret_rule_ids(&text),
            ["aws-access-key-id", "github-token"]
        );

        let pii_first = SecretRules::from_toml(
            "version = 1\nsecret_dirs = []\ndependency_dirs = []\n\
             [[content]]\nid = \"pii-first\"\ncategory = \"pii\"\nseverity = \"low\"\npattern = '(\\S+)'\n\
             [[content]]\nid = \"secret-later\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = 'ghp_[A-Za-z0-9]{36}'\n",
        )
        .unwrap();
        let token = "ghp_ARKGUARDFAKE000000000000000000000000";
        assert!(
            pii_first
                .scan_text(token)
                .findings
                .iter()
                .all(|f| f.category == Category::Secret)
        );
        assert_eq!(pii_first.secret_rule_ids(token), ["secret-later"]);

        assert!(
            rules()
                .secret_rule_ids("\u{0E15}\u{0E34}\u{0E14}\u{0E15}\u{0E48}\u{0E2D} somchai.fake@arkguard-fake.co.th")
                .is_empty()
        );
        assert!(
            rules()
                .secret_rule_ids("password = \"${DB_PASSWORD}\"")
                .is_empty()
        );
        assert!(rules().secret_rule_ids("").is_empty());
    }

    #[test]
    fn dat_1_sensitive_file_names() {
        let yes = [
            (".env", "env-file"),
            (".env.local", "env-file"),
            ("prod.env", "env-file"),
            ("id_rsa", "ssh-private-key"),
            ("id_ed25519", "ssh-private-key"),
            ("server.PEM", "key-or-certificate"),
            ("data.sqlite3", "database-file"),
            ("backup.bak", "database-file"),
            ("schema.sql", "sql-file"),
            ("vault.kdbx", "password-store"),
            ("terraform.tfstate.backup", "infra-state"),
            ("prod.tfvars", "infra-state"),
            ("credentials.json", "cloud-credentials"),
            ("my-service-account.json", "cloud-credentials"),
            ("local.settings.json", "cloud-credentials"),
            ("secrets.yaml", "secrets-file"),
            (".npmrc", "token-config"),
            (".git-credentials", "token-config"),
            (".pgpass", "token-store"),
            (".my.cnf", "token-store"),
            (".vault-token", "token-store"),
            ("credentials", "token-store"),
            ("credentials.toml", "token-store"),
            (".bash_history", "personal-history"),
            (".python_history", "personal-history"),
            ("ConsoleHost_history.txt", "personal-history"),
            (".viminfo", "personal-history"),
            ("wp-config.php", "app-config-with-secrets"),
            ("oauth_creds.json", "ai-tool-login"),
            ("Google_Accounts.json", "ai-tool-login"),
            ("mcp-oauth-tokens.json", "ai-tool-login"),
            ("mcp-oauth-tokens-v2.json", "ai-tool-login"),
            (".credentials.json", "cloud-credentials"),
            ("gemini-credentials.json", "cloud-credentials"),
        ];
        for (name, id) in yes {
            assert_eq!(
                rules().classify_name(name).map(|r| r.id.as_str()),
                Some(id),
                "{name}"
            );
        }
        for name in [
            ".env.example",
            ".env.sample",
            "id_rsa.pub",
            "main.rs",
            "environment.ts",
            "keyboard.js",
            "README.md",
            "secret_santa.md",
            "my.cnf",
            "credentials.md",
            "hosts.yml",
            "auth.json",
            "history.md",
            "bash_history.md",
            "oauth_creds.md",
            "oauth_creds.json.example",
            "my_oauth_creds.json",
            "google_accounts.ts",
            "mcp-oauth-tokens-v3.json",
        ] {
            assert!(rules().classify_name(name).is_none(), "{name}");
        }
        for rule in rules().name_rules() {
            assert!(
                yes.iter().any(|(_, id)| *id == rule.id),
                "file name rule {} has no test yet (TST-1)",
                rule.id
            );
        }
    }

    #[test]
    fn red_1_machine_rules_do_not_cut_a_secret_short() {
        let rules = SecretRules::builtin().unwrap();
        for (text, secret) in [
            ("TOKEN=abcd::1Secret99", "abcd::1Secret99"),
            (
                "API_KEY=dead:beef::1a2b3c4d5e6f7a8b",
                "dead:beef::1a2b3c4d5e6f7a8b",
            ),
            ("PASSWORD=Hunter2/home/alex", "Hunter2/home/alex"),
            ("PASSWORD=Hunter2C:\\users\\alex", "Hunter2C:\\users\\alex"),
            (
                "PASSWORD=Hunter2-alex@corp.com-Tail99",
                "Hunter2-alex@corp.com-Tail99",
            ),
            ("SECRET=xx.alex@corp.com.yy9", "xx.alex@corp.com.yy9"),
        ] {
            let scan = rules.scan_report(text);
            assert!(
                scan.findings
                    .iter()
                    .any(|f| &text[f.start..f.end] == secret),
                "{text}"
            );
        }
        assert!(
            rules
                .scan_report("GET /api/users/42/posts")
                .findings
                .is_empty()
        );
        let text = "open /home/alex/app/.env?token=abc123xyz";
        let hidden: Vec<&str> = rules
            .scan_report(text)
            .findings
            .iter()
            .map(|f| &text[f.start..f.end])
            .collect();
        assert!(
            hidden.iter().any(|h| h.starts_with("/home/alex")),
            "{hidden:?}"
        );
    }

    #[test]
    fn red_3_report_hides_every_spelling_of_a_home_folder() {
        let rules = SecretRules::builtin().unwrap();
        for text in [
            "at C:\\USERS\\fakeuser\\app",
            "at c:\\users\\fakeuser\\app",
            "\"path\": \"C:\\\\Users\\\\fakeuser\\\\app\"",
        ] {
            let scan = rules.scan_report(text);
            assert!(
                scan.findings.iter().any(|f| f.rule_id == "home-directory"),
                "{text}"
            );
        }
    }

    #[test]
    fn red_2_authorization_header_is_not_english() {
        let rules = SecretRules::builtin().unwrap();
        let has = |text: &str| {
            rules
                .secret_rule_ids(text)
                .iter()
                .any(|id| id == "authorization-header" || id == "authorization-value")
        };
        for text in [
            "Authorization: Bearer abcDEF123456ghiJKL",
            "authorization: bearer abcdef1234567890",
            "\"Authorization\": \"Basic dXNlcjpwYXNzd29yZA==\"",
            "curl -H 'AUTHORIZATION: BASIC dXNlcjpwYXNzd29yZA=='",
            "Authorization: Bearer ab/cd/ef/gh/ij/kl",
            "Authorization: Basic dXNlcjpwYXNz",
            ".header(\"authorization\", \"bearer abc123def456ghi\")",
            "{\"headers\":{\"authorization\":[\"bearer abc123def456ghi\"]}}",
            "headers = {\"authorization\": f\"bearer abc123def456ghi\"}",
            "auth: bearer abcdefghijklmnop1",
            "Bearer abcdef1234567890",
            "BEARER abcdef1234567890",
            "the bearer abcdef1234567890 goes here",
            "basic dXNlcjpwYXNzd29yZA==",
        ] {
            assert!(has(text), "{text}");
        }
        for text in [
            "// basic encode/decode roundtrip",
            "// Basic encode/decode roundtrip",
            "Basic authentication is required",
        ] {
            assert!(!has(text), "{text}");
        }
    }

    #[test]
    fn red_2_url_credentials_judge_the_password_only() {
        let rules = SecretRules::builtin().unwrap();
        for url in [
            "postgres://${PGUSER}:S3cretPass91@db.internal/app",
            "postgres://example:S3cretPass91@db.internal/app",
            "postgres://{{user}}:S3cretPass91@db.internal/app",
            "https://deploy:S3cretPass91@git.internal/x.git",
            "mysql://root:password@10.0.0.5/db",
            "postgres://admin:dummy@prod/app",
            "redis://:S3cretPass91@redis:6379",
            "postgres://u:pa@ss123@db/app",
            "postgres://admin:S3cr3t#Pass@db.internal/app",
            "mysql://root:Pass#1234@db.internal/app",
            "redis://:Abc?def123@cache.internal/0",
            "postgres://u:1234#x9@db.internal/app",
        ] {
            let ids = rules.secret_rule_ids(url);
            assert!(ids.iter().any(|id| id == "url-credentials"), "{url}");
        }
        for url in [
            "postgres://user:${PGPASSWORD}@db.internal/app",
            "postgres://user:<password>@db.internal/app",
            "postgres://user:{{ password }}@db.internal/app",
            "http://localhost:3000?email=a@b.com",
            "https://api.example.com:8443?user=bob@x.com",
        ] {
            let ids = rules.secret_rule_ids(url);
            assert!(!ids.iter().any(|id| id == "url-credentials"), "{url}");
        }
    }

    #[test]
    fn validators_both_ways() {
        assert!(luhn_valid("4111 1111 1111 1111"));
        assert!(!luhn_valid("4111 1111 1111 1112"));
        assert!(!luhn_valid("4111"));
        assert!(thai_national_id_valid("1100100001006"));
        assert!(!thai_national_id_valid("1100100001007"));
        assert!(!thai_national_id_valid("1111111111111"));
        assert!(looks_like_placeholder("${DB_PASSWORD}"));
        assert!(looks_like_placeholder("********"));
        assert!(looks_like_placeholder("aaaaaaa"));
        assert!(!looks_like_placeholder("Tr0ub4dor&3"));
        assert!(is_example_email("a@example.com"));
        assert!(is_example_email("a@svc.test"));
        assert!(!is_example_email("a@arkguard-fake.co.th"));
        for name in [
            "128x128@2x.png",
            "a/b/icon@3x.PNG",
            "x@1.5x.webp",
            "logo@2X.svg",
            "bg@10x.jpeg",
        ] {
            assert!(is_example_email(name), "{name}");
        }
        for real in [
            "jane@2x.com",
            "jane@2x.co",
            "jane@x.png",
            "jane@a2x.png",
            "jane@2x.png.com",
            "jane@mail.2x.png",
            "jane@2x.zip",
            "jane@100x.png",
            "jane@2xx.png",
            "jane@corp-2x.jpg",
        ] {
            assert!(!is_example_email(real), "{real}");
        }
        let near = "icons/128x128@2x.png by jane.doe+x@2x.com, logo@2x.png-bob@corp-mail.com \u{00B7} a@3x.jpg";
        let found: Vec<&str> = rules()
            .scan_report(near)
            .findings
            .iter()
            .filter(|f| f.rule_id == EMAIL_RULE)
            .map(|f| &near[f.start..f.end])
            .collect();
        assert_eq!(found, ["jane.doe+x@2x.com", "-bob@corp-mail.com"]);
    }

    #[test]
    fn pol_3_bad_rule_files_are_rejected() {
        let base = "version = 1\nsecret_dirs = []\ndependency_dirs = []\n";
        let unknown_key = format!("{base}typo = 1\n");
        assert!(matches!(
            SecretRules::from_toml(&unknown_key),
            Err(RulesError::Parse { .. })
        ));
        let bad_regex = format!(
            "{base}[[content]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = '('\n"
        );
        assert!(matches!(
            SecretRules::from_toml(&bad_regex),
            Err(RulesError::Invalid { .. })
        ));
        let dup = format!(
            "{base}[[name]]\nid = \"a\"\nseverity = \"low\"\npattern = 'x'\n[[name]]\nid = \"a\"\nseverity = \"low\"\npattern = 'y'\n"
        );
        assert!(matches!(
            SecretRules::from_toml(&dup),
            Err(RulesError::Invalid { .. })
        ));
        let bad_id =
            format!("{base}[[name]]\nid = \"Bad_ID\"\nseverity = \"low\"\npattern = 'x'\n");
        assert!(SecretRules::from_toml(&bad_id).is_err());
        let two_groups = format!(
            "{base}[[content]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = '(a)(b)'\n"
        );
        assert!(SecretRules::from_toml(&two_groups).is_err());
        let zero = "version = 0\nsecret_dirs = []\ndependency_dirs = []\n";
        assert!(SecretRules::from_toml(zero).is_err());
    }
}
