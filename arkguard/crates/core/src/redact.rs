use crate::labels::{UrlPlace, continues_value, second_of_a_login_pair, value_typed_on};
use crate::secrets::{Category, ContentFinding, TextScan};
use regex::Regex;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const PLACEHOLDER_PATTERN: &str = r"\[\[ARKGUARD:([a-z0-9]+(?:-[a-z0-9]+)*):([0-9]+)\]\]";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placeholder {
    pub token: String,
    pub rule_id: String,
    pub line: usize,
}

#[derive(Debug, Default)]
pub struct Numbering {
    by_value: HashMap<(String, String), u32>,
    next: HashMap<String, u32>,
    taken: HashSet<(String, u32)>,
}

impl Numbering {
    fn number_for(&mut self, rule_id: &str, value: &str) -> u32 {
        let key = (
            rule_id.to_owned(),
            crate::digest::sha256_hex(value.as_bytes()),
        );
        if let Some(&n) = self.by_value.get(&key) {
            return n;
        }
        let counter = self.next.entry(rule_id.to_owned()).or_insert(0);
        loop {
            *counter = counter.saturating_add(1);
            if *counter == u32::MAX || !self.taken.contains(&(rule_id.to_owned(), *counter)) {
                break;
            }
        }
        let n = *counter;
        self.by_value.insert(key, n);
        n
    }

    fn reserve_existing(&mut self, text: &str) {
        let Some(re) = placeholder_regex() else {
            return;
        };
        for c in re.captures_iter(text) {
            if let (Some(rule), Some(Ok(n))) =
                (c.get(1), c.get(2).map(|n| n.as_str().parse::<u32>()))
            {
                self.taken.insert((rule.as_str().to_owned(), n));
            }
        }
    }
}

fn placeholder_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PLACEHOLDER_PATTERN).ok())
        .as_ref()
}

const MAX_OWN_NUMBER_DIGITS: usize = 3;
const BLANK: &str = "[[0:0]]";

fn is_own_number(number: &str) -> bool {
    number.len() <= MAX_OWN_NUMBER_DIGITS && !number.starts_with('0')
}

fn holds_no_value(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\''
                | '`'
                | '.'
                | ','
                | ';'
                | ':'
                | '('
                | ')'
                | '<'
                | '>'
                | '{'
                | '}'
                | '['
                | ']'
                | '/'
                | '|'
        )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hidden {
    pub(crate) start: usize,
    pub(crate) end: usize,
    is_secret: bool,
    names_a_login: bool,
}

impl Hidden {
    pub(crate) fn new(start: usize, end: usize, rule_id: &str, category: Category) -> Self {
        Hidden {
            start,
            end,
            is_secret: category == Category::Secret,
            names_a_login: rule_id.ends_with("credentials"),
        }
    }
}

pub(crate) fn own_placeholders(
    text: &str,
    category_of: impl Fn(&str) -> Option<Category>,
) -> Vec<Hidden> {
    let Some(re) = placeholder_regex() else {
        return Vec::new();
    };
    re.captures_iter(text)
        .filter_map(|c| {
            let (whole, rule, number) = (c.get(0)?, c.get(1)?.as_str(), c.get(2)?.as_str());
            let category = category_of(rule).filter(|_| is_own_number(number))?;
            Some(Hidden::new(whole.start(), whole.end(), rule, category))
        })
        .collect()
}

#[derive(Debug)]
struct Blank {
    start: usize,
    end: usize,
    end_in_text: usize,
    is_secret: bool,
    names_a_login: bool,
}

#[derive(Debug)]
pub(crate) struct BlankedText<'t> {
    pub(crate) text: Cow<'t, str>,
    blanks: Vec<Blank>,
}

impl<'t> BlankedText<'t> {
    pub(crate) fn new(text: &'t str, hidden: &mut [Hidden]) -> Self {
        if hidden.is_empty() {
            return BlankedText {
                text: Cow::Borrowed(text),
                blanks: Vec::new(),
            };
        }
        hidden.sort_by_key(|h| h.start);
        let mut out = String::with_capacity(text.len());
        let mut blanks = Vec::with_capacity(hidden.len());
        let mut pos = 0;
        for h in hidden.iter() {
            out.push_str(&text[pos..h.start]);
            let start = out.len();
            out.push_str(BLANK);
            blanks.push(Blank {
                start,
                end: out.len(),
                end_in_text: h.end,
                is_secret: h.is_secret,
                names_a_login: h.names_a_login,
            });
            pos = h.end;
        }
        out.push_str(&text[pos..]);
        BlankedText {
            text: Cow::Owned(out),
            blanks,
        }
    }

    pub(crate) fn place_in_text(&self, at: usize) -> usize {
        match self.blanks.partition_point(|b| b.end <= at).checked_sub(1) {
            Some(before) => self.blanks[before].end_in_text + (at - self.blanks[before].end),
            None => at,
        }
    }

    fn blanks_in(&self, start: usize, end: usize) -> &[Blank] {
        let rest = &self.blanks[self.blanks.partition_point(|b| b.end <= start)..];
        &rest[..rest.partition_point(|b| b.start < end)]
    }

    pub(crate) fn holds_blank(&self, start: usize, end: usize) -> bool {
        !self.blanks_in(start, end).is_empty()
    }

    pub(crate) fn values_beside_blanks(
        &self,
        start: usize,
        value_start: usize,
        end: usize,
    ) -> Vec<(usize, usize)> {
        let blanks = self.blanks_in(start, end);
        let inside_a_blank = blanks
            .iter()
            .any(|b| b.start < value_start && value_start < b.end);
        let value_start = if inside_a_blank { start } else { value_start };
        let mut parts = Vec::new();
        let mut value_left = false;
        let mut pos = start;
        let gaps = blanks.iter().map(|b| (b.start, b.end)).chain([(end, end)]);
        for (gap_end, next) in gaps {
            if gap_end > pos {
                let gap = &self.text[pos..gap_end];
                let edge = |c: char| c.is_whitespace() || matches!(c, '"' | '\'');
                let from = pos + (gap.len() - gap.trim_start_matches(edge).len());
                let to = pos + gap.trim_end_matches(edge).len();
                if from < to && !self.text[from..to].chars().all(holds_no_value) {
                    value_left |= to > value_start
                        && !self.text[from.max(value_start)..to]
                            .chars()
                            .all(holds_no_value);
                    parts.push((from, to));
                }
            }
            pos = pos.max(next);
        }
        if value_left { parts } else { Vec::new() }
    }

    pub(crate) fn typed_on_after_blanks(&self, prose: bool) -> Vec<(usize, usize)> {
        let mut typed_on = Vec::new();
        let mut place = UrlPlace::Outside;
        let mut after_a_secret = false;
        let mut pos = 0;
        for (i, blank) in self.blanks.iter().enumerate() {
            let gap = &self.text[pos..blank.start];
            place = place.after(gap);
            if place == UrlPlace::Host && blank.is_secret {
                place = UrlPlace::AfterLogin;
            }
            after_a_secret = blank.is_secret || (after_a_secret && continues_value(gap));
            pos = blank.end;
            let end = self.blanks.get(i + 1).map_or(self.text.len(), |b| b.start);
            let before = &self.text[..blank.start];
            if let Some(length) =
                value_typed_on(after_a_secret, before, place, &self.text[pos..end])
            {
                typed_on.push((pos, pos + length));
            }
            if prose
                && blank.names_a_login
                && let Some((start, end)) = second_of_a_login_pair(&self.text[pos..end])
            {
                typed_on.push((pos + start, pos + end));
            }
        }
        typed_on
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Redacted {
    pub text: String,
    pub placeholders: Vec<Placeholder>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderValue {
    pub token: String,
    pub value: String,
}

pub fn redact(text: &str, findings: &[ContentFinding], numbering: &mut Numbering) -> Redacted {
    replace_findings(text, findings, numbering, None)
}

fn replace_findings(
    text: &str,
    findings: &[ContentFinding],
    numbering: &mut Numbering,
    mut values: Option<&mut Vec<PlaceholderValue>>,
) -> Redacted {
    numbering.reserve_existing(text);
    let mut sorted: Vec<&ContentFinding> = findings
        .iter()
        .filter(|f| f.start < f.end && text.get(f.start..f.end).is_some())
        .collect();
    sorted.sort_by_key(|f| (f.start, f.end));
    let mut out = String::with_capacity(text.len());
    let mut placeholders = Vec::new();
    let mut pos = 0;
    for f in sorted {
        if f.start < pos {
            continue;
        }
        let Some(value) = text.get(f.start..f.end) else {
            continue;
        };
        out.push_str(&text[pos..f.start]);
        let token = format!(
            "[[ARKGUARD:{}:{}]]",
            f.rule_id,
            numbering.number_for(&f.rule_id, value)
        );
        out.push_str(&token);
        if let Some(kept) = values.as_deref_mut()
            && !kept.iter().any(|k| k.token == token)
        {
            kept.push(PlaceholderValue {
                token: token.clone(),
                value: value.to_owned(),
            });
        }
        placeholders.push(Placeholder {
            token,
            rule_id: f.rule_id.clone(),
            line: f.line,
        });
        pos = f.end;
    }
    out.push_str(&text[pos..]);
    Redacted {
        text: out,
        placeholders,
    }
}

pub const WITHHELD_OVER_CAP: &str = "(left out — more secrets than the scanner's cap)";

pub fn redact_scan(text: &str, scan: &TextScan, numbering: &mut Numbering) -> Redacted {
    if scan.truncated {
        return Redacted {
            text: WITHHELD_OVER_CAP.to_owned(),
            placeholders: Vec::new(),
        };
    }
    redact(text, &scan.findings, numbering)
}

pub fn redact_keeping_values(
    text: &str,
    scan: &TextScan,
    numbering: &mut Numbering,
) -> (Redacted, Vec<PlaceholderValue>) {
    if scan.truncated {
        return (redact_scan(text, scan, numbering), Vec::new());
    }
    let mut values = Vec::new();
    let redacted = replace_findings(text, &scan.findings, numbering, Some(&mut values));
    (redacted, values)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Restored {
    pub text: String,
    pub restored: usize,
    pub unknown: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreError {
    NotAPlaceholder { index: usize },
    SameTokenTwice { token: String },
    TooLarge { bytes: usize, max: usize },
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RestoreError::NotAPlaceholder { index } => write!(
                f,
                "value {} is not for a placeholder of the form [[ARKGUARD:<rule>:<n>]] — nothing was put back",
                index + 1
            ),
            RestoreError::SameTokenTwice { token } => {
                write!(f, "{token} is given more than once — nothing was put back")
            }
            RestoreError::TooLarge { bytes, max } => write!(
                f,
                "the text with the values put back would be {bytes} bytes, over the limit of {max} — nothing was put back"
            ),
        }
    }
}

pub fn restore(
    text: &str,
    values: &[PlaceholderValue],
    max_bytes: usize,
) -> Result<Restored, RestoreError> {
    let mut by_token: HashMap<&str, &str> = HashMap::with_capacity(values.len());
    for (index, v) in values.iter().enumerate() {
        let whole = find_placeholders(&v.token)
            .first()
            .is_some_and(|f| f.start == 0 && f.end == v.token.len());
        if !whole {
            return Err(RestoreError::NotAPlaceholder { index });
        }
        if by_token
            .insert(v.token.as_str(), v.value.as_str())
            .is_some()
        {
            return Err(RestoreError::SameTokenTwice {
                token: v.token.clone(),
            });
        }
    }
    let found = find_placeholders(text);
    let mut bytes = text.len();
    for f in &found {
        if let Some(value) = by_token.get(&text[f.start..f.end]) {
            bytes = bytes - (f.end - f.start) + value.len();
            if bytes > max_bytes {
                return Err(RestoreError::TooLarge {
                    bytes,
                    max: max_bytes,
                });
            }
        }
    }
    if bytes > max_bytes {
        return Err(RestoreError::TooLarge {
            bytes,
            max: max_bytes,
        });
    }
    let mut out = String::with_capacity(bytes);
    let mut restored = 0;
    let mut unknown: Vec<String> = Vec::new();
    let mut seen_unknown: HashSet<&str> = HashSet::new();
    let mut pos = 0;
    for f in &found {
        let token = &text[f.start..f.end];
        out.push_str(&text[pos..f.start]);
        match by_token.get(token) {
            Some(value) => {
                out.push_str(value);
                restored += 1;
            }
            None => {
                out.push_str(token);
                if seen_unknown.insert(token) {
                    unknown.push(token.to_owned());
                }
            }
        }
        pos = f.end;
    }
    out.push_str(&text[pos..]);
    Ok(Restored {
        text: out,
        restored,
        unknown,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundPlaceholder {
    pub start: usize,
    pub end: usize,
    pub rule_id: String,
}

pub fn find_placeholders(text: &str) -> Vec<FoundPlaceholder> {
    let Some(re) = placeholder_regex() else {
        return Vec::new();
    };
    re.captures_iter(text)
        .filter_map(|c| {
            let whole = c.get(0)?;
            Some(FoundPlaceholder {
                start: whole.start(),
                end: whole.end(),
                rule_id: c.get(1)?.as_str().to_owned(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretRules;

    fn redact_text(text: &str, numbering: &mut Numbering) -> Redacted {
        let scan = SecretRules::builtin().unwrap().scan_text(text);
        redact(text, &scan.findings, numbering)
    }

    #[test]
    fn placeholder_pattern_compiles() {
        assert!(Regex::new(PLACEHOLDER_PATTERN).is_ok());
    }

    #[test]
    fn dat_1_redact_replaces_secrets_and_keeps_other_text() {
        let text = "a = 'AKIAARKGUARDFAKE0001'\nb = 'AKIAARKGUARDFAKE0002'\nc = 'AKIAARKGUARDFAKE0001'\nok";
        let mut n = Numbering::default();
        let r = redact_text(text, &mut n);
        assert_eq!(
            r.text,
            "a = '[[ARKGUARD:aws-access-key-id:1]]'\nb = '[[ARKGUARD:aws-access-key-id:2]]'\nc = '[[ARKGUARD:aws-access-key-id:1]]'\nok"
        );
        assert_eq!(r.placeholders.len(), 3);
        assert_eq!(r.placeholders[1].line, 2);
        let json = serde_json::to_string(&r.placeholders).unwrap();
        assert!(!json.contains("ARKGUARDFAKE"));
    }

    #[test]
    fn numbering_is_shared_across_files_of_one_bundle() {
        let mut n = Numbering::default();
        let a = redact_text("x = 'AKIAARKGUARDFAKE0009'", &mut n);
        let b = redact_text("y = 'AKIAARKGUARDFAKE0009'", &mut n);
        assert_eq!(a.placeholders[0].token, b.placeholders[0].token);
    }

    #[test]
    fn text_without_secrets_is_unchanged() {
        let mut n = Numbering::default();
        let text = "\u{0E2A}\u{0E27}\u{0E31}\u{0E2A}\u{0E14}\u{0E35}\nprint('hello')\n";
        assert_eq!(redact_text(text, &mut n).text, text);
    }

    #[test]
    fn finds_our_placeholders_in_ai_output() {
        let out = "key = \"[[ARKGUARD:github-token:3]]\" and [[ARKGUARD:bad id:1]] and [[ARKGUARD:jwt:x]]";
        let found = find_placeholders(out);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "github-token");
        assert_eq!(
            &out[found[0].start..found[0].end],
            "[[ARKGUARD:github-token:3]]"
        );
    }

    #[test]
    fn dat_1_redact_scan_withholds_text_past_the_finding_cap() {
        let mut text = "AKIAARKGUARDFAKE0001\n".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("late ghp_ARKGUARDFAKE000000000000000000000000\n");
        let scan = SecretRules::builtin().unwrap().scan_text(&text);
        assert!(scan.truncated);
        let r = redact_scan(&text, &scan, &mut Numbering::default());
        assert_eq!(r.text, WITHHELD_OVER_CAP);
        assert!(!r.text.contains("ARKGUARDFAKE"));
        let small = "k = 'AKIAARKGUARDFAKE0001'";
        let scan = SecretRules::builtin().unwrap().scan_text(small);
        assert_eq!(
            redact_scan(small, &scan, &mut Numbering::default()).text,
            "k = '[[ARKGUARD:aws-access-key-id:1]]'"
        );
    }

    #[test]
    fn dat_1_numbering_keys_on_the_full_value() {
        let mut n = Numbering::default();
        assert_eq!(n.number_for("r", "one"), 1);
        assert_eq!(n.number_for("r", "two"), 2);
        assert_eq!(n.number_for("r", "one"), 1);
        assert_eq!(n.by_value.keys().filter(|(_, k)| k.len() == 64).count(), 2);
    }

    #[test]
    fn redacted_text_has_no_new_findings() {
        let text = "t = 'ghp_ARKGUARDFAKE000000000000000000000000'\nmail = 'somchai.fake@arkguard-fake.co.th'";
        let mut n = Numbering::default();
        let r = redact_text(text, &mut n);
        let again = SecretRules::builtin().unwrap().scan_text(&r.text);
        assert!(again.findings.is_empty(), "{:?}", again.findings);
    }

    #[test]
    fn arc_6_values_follow_the_placeholders_and_restore_puts_back_only_known_ones() {
        let rules = SecretRules::builtin().unwrap();
        let text =
            "a = 'AKIAARKGUARDFAKE0001'\nb = 'AKIAARKGUARDFAKE0001'\nc = 'AKIAARKGUARDFAKE0002'";
        let scan = rules.scan_text(text);
        let (r, values) = redact_keeping_values(text, &scan, &mut Numbering::default());
        assert_eq!(r, redact(text, &scan.findings, &mut Numbering::default()));
        assert_eq!(values.len(), 2, "one value per token: {values:?}");
        assert!(values.iter().all(|v| r.text.contains(&v.token)));
        let back = restore(&r.text, &values, usize::MAX).unwrap();
        assert_eq!(back.text, text);
        assert_eq!(back.restored, 3);
        assert!(back.unknown.is_empty());
        let answer = format!(
            "use {} and [[ARKGUARD:aws-access-key-id:9]] and [[ARKGUARD:Bad:1]]",
            values[0].token
        );
        let partial = restore(&answer, &values, usize::MAX).unwrap();
        assert_eq!(
            partial.text,
            "use AKIAARKGUARDFAKE0001 and [[ARKGUARD:aws-access-key-id:9]] and [[ARKGUARD:Bad:1]]"
        );
        assert_eq!(partial.restored, 1);
        assert_eq!(partial.unknown, ["[[ARKGUARD:aws-access-key-id:9]]"]);
    }

    #[test]
    fn arc_6_no_values_are_kept_when_the_scan_hit_its_cap() {
        let rules = SecretRules::builtin().unwrap();
        let text = "k = 'AKIAARKGUARDFAKE0001'";
        let mut scan = rules.scan_text(text);
        scan.truncated = true;
        let (r, values) = redact_keeping_values(text, &scan, &mut Numbering::default());
        assert_eq!(r.text, WITHHELD_OVER_CAP);
        assert!(values.is_empty());
    }

    #[test]
    fn arc_6_placeholder_text_already_in_the_input_never_shares_a_token() {
        let rules = SecretRules::builtin().unwrap();
        let text = "pw [[ARKGUARD:aws-access-key-id:1]] AKIAARKGUARDFAKE0001";
        let scan = rules.scan_text(text);
        let (r, values) = redact_keeping_values(text, &scan, &mut Numbering::default());
        assert_eq!(
            r.text,
            "pw [[ARKGUARD:aws-access-key-id:1]] [[ARKGUARD:aws-access-key-id:2]]"
        );
        assert_eq!(restore(&r.text, &values, usize::MAX).unwrap().text, text);
    }

    #[test]
    fn arc_6_restore_refuses_bad_values_and_output_over_the_limit_whole() {
        let v = |token: &str, value: &str| PlaceholderValue {
            token: token.to_owned(),
            value: value.to_owned(),
        };
        let text = "a [[ARKGUARD:x:1]] b [[ARKGUARD:x:1]]";
        assert_eq!(
            restore(text, &[v("AKIAARKGUARDFAKE0001", "s")], usize::MAX),
            Err(RestoreError::NotAPlaceholder { index: 0 })
        );
        let not_whole = restore(text, &[v("[[ARKGUARD:x:1]] ", "s")], usize::MAX);
        assert_eq!(not_whole, Err(RestoreError::NotAPlaceholder { index: 0 }));
        assert!(!format!("{}", not_whole.unwrap_err()).contains("ARKGUARD:x"));
        assert_eq!(
            restore(
                text,
                &[v("[[ARKGUARD:x:1]]", "a"), v("[[ARKGUARD:x:1]]", "b")],
                usize::MAX
            ),
            Err(RestoreError::SameTokenTwice {
                token: "[[ARKGUARD:x:1]]".to_owned()
            })
        );
        let long = "v".repeat(100);
        assert_eq!(
            restore(text, &[v("[[ARKGUARD:x:1]]", &long)], 150),
            Err(RestoreError::TooLarge {
                bytes: text.len() - 32 + 200,
                max: 150
            })
        );
        assert_eq!(
            restore(text, &[v("[[ARKGUARD:x:1]]", &long)], 300)
                .unwrap()
                .restored,
            2
        );
    }

    #[test]
    fn arc_6_restore_is_linear_in_the_number_of_tokens() {
        let mut text = String::new();
        let mut values = Vec::new();
        for n in 0..60_000 {
            text.push_str(&format!("[[ARKGUARD:x:{n}]] [[ARKGUARD:y:{n}]] "));
            values.push(PlaceholderValue {
                token: format!("[[ARKGUARD:x:{n}]]"),
                value: "v".to_owned(),
            });
        }
        let out = restore(&text, &values, usize::MAX).unwrap();
        assert_eq!(out.restored, 60_000);
        assert_eq!(out.unknown.len(), 60_000);
    }
}
