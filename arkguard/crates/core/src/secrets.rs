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
        let index = LineIndex::new(text);
        let mut hidden = own_placeholders(text, |rule| self.placeholder_category(rule));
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
        findings.sort_by(|a, b| (a.start, &a.rule_id).cmp(&(b.start, &b.rule_id)));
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
        let add_labeled = |code: Vec<crate::labels::Found>,
                           claimed: &mut Vec<(usize, usize)>,
                           findings: &mut Vec<ContentFinding>| {
            for f in code {
                if f.start >= f.end || claimed.iter().any(|&(s, e)| s < f.end && f.start < e) {
                    continue;
                }
                let named = Named {
                    rule_id: f.rule,
                    category: Category::Secret,
                    severity: Severity::Medium,
                    keep_prefix: 0,
                };
                if !add(named, (f.start, f.start, f.end), claimed, findings) {
                    return false;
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
        let mut ids: Vec<String> = self
            .contents
            .iter()
            .filter(|rule| {
                rule.category == Category::Secret
                    && rule.tier == Tier::Strict
                    && rule.finds_in(text)
            })
            .map(|rule| rule.id.clone())
            .collect();
        if !crate::labels::key_values(text, false).is_empty() {
            ids.push(crate::labels::KEY_VALUE_RULE.to_owned());
        }
        ids
    }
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
        "<",
        ">",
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
    EXACT.contains(&lower.as_str())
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
