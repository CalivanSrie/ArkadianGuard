use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const KEY_VALUE_RULE: &str = "secret-assignment";
pub const LABEL_RULE: &str = "secret-label";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub start: usize,
    pub end: usize,
    pub rule: &'static str,
}

const THAI: &str = "\u{0E00}-\u{0E7F}";
const IS_TH: &str = "\u{0E04}\u{0E37}\u{0E2D}|\u{0E40}\u{0E1B}\u{0E47}\u{0E19}";
const KEY_WORDS: &str = "password|passwd|pwd|pass|passphrase|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|service_role|otp|pin";

fn re(cell: &'static OnceLock<Regex>, pattern: impl FnOnce() -> String) -> &'static Regex {
    cell.get_or_init(|| Regex::new(&pattern()).unwrap_or_else(|e| panic!("labels.rs pattern: {e}")))
}

fn split_camel(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    let mut lower = false;
    for c in key.chars() {
        if lower && c.is_ascii_uppercase() {
            out.push('_');
        }
        lower = c.is_ascii_lowercase();
        out.push(c);
    }
    out
}

fn secret_name(key: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    static NOT: OnceLock<Regex> = OnceLock::new();
    static CAMEL: OnceLock<Regex> = OnceLock::new();
    let name = re(&R, || {
        r"(?i)(?:^|[_.\-])(?:secret|pass(?:word|wd)?|pwd|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|credentials?)(?:$|[_.\-])".to_owned()
    });
    let not = re(&NOT, || {
        r"(?i)[_.\-](?:count|type|len|length|ttl|expiry|expires|expires_in|url|uri|path|file|name|id|limit|max|min|size|policy|rotation|hint)$".to_owned()
    });
    let camel = re(&CAMEL, || {
        r"(?i)(?:^|[_.\-])(?:secret|password|passwd|pwd|token|api_key|access_key|private_key|secret_key|credentials?)$".to_owned()
    });
    !not.is_match(key) && (name.is_match(key) || camel.is_match(&split_camel(key)))
}

fn only_describes(key: &str, value: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let name = re(&R, || {
        r"(?i)[_.\-](?:header|backend|prefix|field|env|var|provider|store|algorithm|algo|mode|kind|format|scheme|version)$"
            .to_owned()
    });
    name.is_match(key)
        && value
            .split('-')
            .all(|part| part.chars().all(char::is_alphabetic))
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

const NUMBER_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128", "f32", "f64",
];

const REFERENCES: &[&str] = &["&str", "&mut", "&self", "&String", "&Path"];

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn looks_like_code(value: &str) -> bool {
    if value.contains(['(', ')', '[', ']', '{', '}', '<', '>']) || value.starts_with(['$', '%']) {
        return true;
    }
    if value.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let no_digit = |s: &str| !s.chars().any(|c| c.is_ascii_digit());
    if NUMBER_TYPES.contains(&value.strip_prefix('&').unwrap_or(value))
        || REFERENCES.contains(&value)
    {
        return true;
    }
    if value.contains("::") && value.split("::").all(|p| is_identifier(p) && no_digit(p)) {
        return true;
    }
    if value.contains('.') && no_digit(value) && value.split('.').all(is_identifier) {
        return true;
    }
    if let Some(path) = value.strip_suffix(['!', '?'])
        && matches!(
            path.split('.').next(),
            Some("self" | "this" | "process" | "os" | "std" | "env")
        )
        && no_digit(path)
        && path.contains('.')
        && path.split('.').all(is_identifier)
    {
        return true;
    }
    is_identifier(value) && no_digit(value)
}

const MAX_KEY_CHARS: usize = 80;
const MAX_VALUE_CHARS: usize = 256;
const MAX_VALUE_CUTS: usize = 16;
const MAX_QUOTED_BYTES: usize = 4096;

fn is_gap_in_a_line(c: char) -> bool {
    c.is_whitespace() && !matches!(c, '\n' | '\r')
}

fn ends_value(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlPlace {
    Outside,
    Login,
    Password,
    Host,
    AfterLogin,
}

impl UrlPlace {
    pub(crate) fn after(self, gap: &str) -> UrlPlace {
        let ends_url = |c: char| ends_value(c) || matches!(c, '<' | '>' | '(' | ')' | '|' | '`');
        let (place, gap) = match gap.rfind(ends_url) {
            Some(at) => (UrlPlace::Outside, &gap[at..]),
            None => (self, gap),
        };
        let (place, gap) = match gap.rsplit_once("://") {
            Some((scheme, rest)) if scheme.ends_with(|c: char| c.is_ascii_alphanumeric()) => {
                (UrlPlace::Login, rest)
            }
            _ => (place, gap),
        };
        let host = gap.strip_prefix('@').unwrap_or(gap);
        let may_be_in_host = place == UrlPlace::Host || gap.len() > host.len();
        if place == UrlPlace::Outside || place == UrlPlace::AfterLogin {
            place
        } else if may_be_in_host
            && is_host_and_path(&format!("h{host}h"))
            && !host.contains(['/', '?', ':'])
        {
            UrlPlace::Host
        } else if place == UrlPlace::Host || gap.contains(['/', '?', '#', '@']) {
            UrlPlace::AfterLogin
        } else if gap.contains(':') {
            UrlPlace::Password
        } else {
            place
        }
    }
}

pub(crate) fn continues_value(gap: &str) -> bool {
    !gap.contains(ends_value)
}

const TAG_NAMES: &[&str] = &[
    "a", "b", "code", "div", "em", "h1", "h2", "h3", "h4", "h5", "h6", "i", "li", "p", "pre",
    "span", "strong", "td", "th", "tr",
];
const FOLDER_NAMES: &[&str] = &["app", "bin", "docs", "lib", "repo", "src", "tests", "tmp"];
const OPAQUE_CHARS: usize = 20;

fn is_closing_mark(c: char) -> bool {
    matches!(
        c,
        ')' | ']'
            | '}'
            | '>'
            | '|'
            | '`'
            | '*'
            | '_'
            | '.'
            | ':'
            | '!'
            | '?'
            | '\\'
            | '\u{2026}'
            | '\u{2014}'
            | '\u{2019}'
            | '\u{201D}'
    )
}

fn without_closing_marks<'t>(run: &'t str, before: &str) -> &'t str {
    let mut rest = run;
    loop {
        rest = rest.trim_start_matches(is_closing_mark);
        let Some((name, after)) = rest.strip_prefix("</").and_then(|t| t.split_once('>')) else {
            return rest;
        };
        let opened_before = before
            .strip_suffix('>')
            .and_then(|b| b.strip_suffix(name))
            .is_some_and(|b| b.ends_with('<'));
        if !opened_before && !TAG_NAMES.contains(&name) {
            return rest;
        }
        rest = after;
    }
}

fn is_letter_of_another_script(c: char) -> bool {
    let thai = ('\u{0E01}'..='\u{0E4E}').contains(&c);
    let full_width = ('\u{FF00}'..='\u{FFEF}').contains(&c);
    thai || (!c.is_ascii() && !full_width && c.is_alphabetic())
}

fn is_opaque(piece: &str) -> bool {
    piece.len() >= OPAQUE_CHARS
        && piece.chars().any(|c| c.is_ascii_digit())
        && piece.chars().any(|c| c.is_ascii_alphabetic())
}

fn is_path_and_query(tail: &str) -> bool {
    let plain = |piece: &str| {
        !is_opaque(piece)
            && piece
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~' | '%'))
    };
    let (path, query) = tail.split_at(tail.find(['?', '&']).unwrap_or(tail.len()));
    (path.is_empty() || path.starts_with('/'))
        && path.split('/').all(plain)
        && query.split(['?', '&']).skip(1).all(|pair| {
            pair.split_once('=').is_some_and(|(name, value)| {
                let names_a_secret =
                    secret_name(name) || matches!(label_kind(name), Some(Kind::Exact));
                !name.is_empty() && !names_a_secret && plain(name) && plain(value)
            })
        })
}

fn is_host_and_path(address: &str) -> bool {
    let (host, path) = address.split_at(address.find(['/', '?']).unwrap_or(address.len()));
    let (name, port) = host.split_once(':').unwrap_or((host, "0"));
    let named = name.split('.').all(|label| {
        !label.is_empty()
            && !is_opaque(label)
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    });
    named
        && (1..=5).contains(&port.len())
        && port.chars().all(|c| c.is_ascii_digit())
        && is_path_and_query(path)
}

fn is_harmless_tail(run: &str, before: &str, place: UrlPlace) -> bool {
    let tail = without_closing_marks(run, before).trim_end_matches(is_closing_mark);
    if tail.chars().all(is_letter_of_another_script) {
        return true;
    }
    let address = run.trim_end_matches(is_closing_mark);
    match address.chars().next() {
        Some('@') if matches!(place, UrlPlace::Login | UrlPlace::Password) => {
            address == "@" || is_host_and_path(&address[1..])
        }
        Some('.' | ':') if place == UrlPlace::Host => is_host_and_path(&format!("h{address}")),
        Some('/' | '?' | '&') if place == UrlPlace::Password => false,
        Some('/' | '?' | '&') if place != UrlPlace::Outside => is_path_and_query(address),
        Some('/') => address[1..]
            .split('/')
            .all(|name| FOLDER_NAMES.contains(&name)),
        _ => false,
    }
}

pub(crate) fn value_typed_on(
    after_a_secret: bool,
    before: &str,
    place: UrlPlace,
    rest: &str,
) -> Option<usize> {
    let run = &rest[..rest.find(ends_value).unwrap_or(rest.len())];
    let typed_on = if after_a_secret {
        let shown = crate::readings::after_colours(run);
        !shown.is_empty() && !is_harmless_tail(shown, before, place)
    } else {
        run.starts_with(|c: char| c.is_ascii_alphanumeric())
            && run.chars().any(|c| c.is_ascii_digit())
    };
    typed_on.then_some(run.len())
}

const MIN_GROUP_DIGITS: usize = 3;
const MIN_CARD_DIGITS: usize = 12;
const MAX_NUMBER_DIGITS: usize = 34;
const MAX_GROUP_GAP: usize = 3;

fn is_group_gap(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t'
            | '-'
            | '\u{00A0}'
            | '\u{2002}'..='\u{200B}'
            | '\u{2010}'..='\u{2015}'
            | '\u{202F}'
            | '\u{2212}'
    )
}

pub(crate) fn end_of_digit_groups(text: &str, start: usize, end: usize) -> usize {
    let value = &text[start..end];
    let digits_in = |s: &str| s.chars().filter(char::is_ascii_digit).count();
    let is_number = value
        .chars()
        .all(|c| c.is_ascii_digit() || is_group_gap(c) || matches!(c, '.' | '+' | '(' | ')'));
    let mut total = digits_in(value);
    let ends_in_group = value.ends_with(|c: char| c.is_ascii_digit() || c == ')');
    if !is_number || !ends_in_group || total < MIN_GROUP_DIGITS {
        return end;
    }
    let value_end = end;
    let last_group = value.trim_end_matches(')');
    let last_digits = last_group.len()
        - last_group
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .len();
    let mut belongs = false;
    let mut end = end;
    loop {
        let rest = &text[end..];
        let gap: usize = if rest.starts_with('.') {
            1
        } else {
            rest.chars()
                .take(MAX_GROUP_GAP)
                .take_while(|&c| is_group_gap(c))
                .map(char::len_utf8)
                .sum()
        };
        let group = &rest[gap..];
        let digits = group
            .bytes()
            .take(MAX_NUMBER_DIGITS + 1)
            .take_while(u8::is_ascii_digit)
            .count();
        total += digits;
        let long_enough = digits >= MIN_GROUP_DIGITS || (digits > 0 && total >= MIN_CARD_DIGITS);
        let ends_here =
            !group[digits..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        let same_length = end == value_end && digits == last_digits;
        belongs |= gap > 0 && (same_length || total >= MIN_CARD_DIGITS);
        if gap == 0 || !long_enough || !ends_here || total > MAX_NUMBER_DIGITS {
            return if belongs { end } else { value_end };
        }
        end += gap + digits;
    }
}

pub(crate) fn second_of_a_login_pair(rest: &str) -> Option<(usize, usize)> {
    let separator = rest.find(|c: char| c.is_whitespace() || matches!(c, '/' | '|'))?;
    let after_first = rest[separator..].trim_start();
    let second = after_first.strip_prefix(['/', '|'])?;
    let value = second.trim_start();
    if after_first.len() == rest.len() - separator && value.len() == second.len() {
        return None;
    }
    let length = value.find(ends_value).unwrap_or(value.len());
    let start = rest.len() - value.len();
    value[..length]
        .contains(|c: char| !is_closing_mark(c))
        .then_some((start, start + length))
}

fn reads_as_call(value: &str) -> bool {
    let call = value.strip_suffix(['?', '!']).unwrap_or(value);
    let Some((name, args)) = call.strip_suffix(')').and_then(|c| c.split_once('(')) else {
        return false;
    };
    let path = name.replace("::", ".");
    if path.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    let plain_args = args
        .split('.')
        .all(|a| is_identifier(a) && !a.chars().any(|c| c.is_ascii_digit()));
    path.split('.').all(is_identifier) && (args.is_empty() || (path.contains('.') && plain_args))
}

fn has_code_lines(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && !line.contains("{{")
            && !line.contains("${")
            && (line.ends_with(['{', ';']) || matches!(line, "}" | "})" | "});" | "}," | "};"))
    })
}

fn yaml_line(
    text: &str,
    key_start: usize,
    at: usize,
    sep: &str,
    start: usize,
    value: &str,
) -> bool {
    let line_head = text[..key_start].trim_end_matches([' ', '\t']);
    let line_head = line_head.strip_suffix('-').unwrap_or(line_head);
    let line_head = line_head.trim_end_matches([' ', '\t']);
    let rest = text[start + value.len()..].trim_start_matches([' ', '\t']);
    sep == ":"
        && text[at + 1..].starts_with([' ', '\t'])
        && (line_head.is_empty() || line_head.ends_with('\n'))
        && !text[key_start..start].contains('\n')
        && (rest.is_empty() || rest.starts_with(['\r', '\n']))
        && !value.starts_with(['/', '~', '.'])
        && !value.ends_with('%')
        && !value.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !crate::secrets::looks_like_placeholder(value)
}

fn key_before(head: &str) -> Option<&str> {
    let head = head.trim_end();
    let start = head.rfind(|c: char| !is_key_char(c)).map_or(0, |at| {
        at + head[at..].chars().next().map_or(1, char::len_utf8)
    });
    let key = &head[start..];
    (2..=MAX_KEY_CHARS).contains(&key.len()).then_some(key)
}

fn names_a_setting(key: &str) -> bool {
    key.chars().any(|c| c.is_ascii_uppercase()) && !key.chars().any(|c| c.is_ascii_lowercase())
}

pub(crate) fn setting_values(text: &str) -> Vec<Found> {
    let mut found = key_values(text, false);
    found.retain(|f| {
        let head = text[..f.start]
            .trim_end_matches(['"', '\''])
            .trim_end()
            .trim_end_matches([':', '=']);
        key_before(head).is_some_and(names_a_setting)
    });
    found
}

pub fn key_values(text: &str, loose: bool) -> Vec<Found> {
    let mut found = Vec::new();
    let mut resume = 0;
    let mut code_lines = None;
    for (at, sep) in text.match_indices([':', '=', '\u{FF1A}']) {
        if at < resume || (sep == ":" && text[at + 1..].starts_with('=')) {
            continue;
        }
        let head = &text[..at];
        let head = match sep {
            "=" => head.strip_suffix(':').unwrap_or(head),
            _ => head,
        };
        let Some(k) = key_before(head).filter(|k| secret_name(k)) else {
            continue;
        };
        let after = text[at + sep.len()..].trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''));
        let after = quote.map_or(after, |q| &after[q.len_utf8()..]);
        let quoted = quote.is_some();
        let start = text.len() - after.len();
        let mut chars = 0;
        let mut read = 0;
        for c in after.chars().take(MAX_VALUE_CHARS) {
            if ends_value(c) {
                break;
            }
            chars += 1;
            read += c.len_utf8();
        }
        let closed = quote.and_then(|q| {
            after
                .char_indices()
                .take(MAX_VALUE_CHARS)
                .find(|&(_, c)| c == q || c == '\n')
                .filter(|&(_, c)| c == q)
                .map(|(at, _)| &after[..at])
        });
        let setting = names_a_setting(k);
        if chars < 6
            && let Some(whole) = closed
            && whole.chars().count() >= 6
            && (loose || setting || whole.chars().any(|c| c.is_ascii_digit()))
        {
            read = whole.len();
            chars = whole.chars().count();
        }
        if chars < 3 {
            continue;
        }
        let v = &after[..read];
        if !loose && only_describes(k, v) {
            continue;
        }
        let key_start = head.trim_end().len() - k.len();
        let npmrc = k.starts_with('_') && text[..key_start].ends_with("/:");
        let yaml = yaml_line(text, key_start, at, sep, start, v)
            && !*code_lines.get_or_insert_with(|| has_code_lines(text));
        let config = k.contains(['.', '-']) || npmrc || yaml;
        let template = v.starts_with(['$', '%', '{', '<']) || v.contains("${") || v.contains("{{");
        let camel =
            k.chars().any(|c| c.is_ascii_lowercase()) && k.chars().any(|c| c.is_ascii_uppercase());
        let mut words = closed.unwrap_or_default().split_whitespace();
        let is_word = |w: Option<&str>| w.is_some_and(|w| w.chars().all(char::is_alphabetic));
        let sentence = camel && is_word(words.next()) && is_word(words.next());
        let strict = (quoted && chars >= 6 && !template && !sentence)
            || (setting && !looks_like_code(v))
            || (config && !looks_like_code(v) && v.chars().any(|c| !c.is_ascii_alphabetic()));
        if (loose && !reads_as_call(v)) || strict {
            let tail = match quote {
                Some(q) => after[read..].find([q, '\n']),
                None => after[read..].find(ends_value),
            };
            let end = tail.map_or(text.len(), |tail| start + read + tail);
            found.push(Found {
                start,
                end,
                rule: KEY_VALUE_RULE,
            });
            let last = text[..end].chars().next_back().map_or(0, char::len_utf8);
            let ends_in_sep = text[..end].ends_with([':', '=', '\u{FF1A}']);
            resume = if ends_in_sep { end - last } else { end };
        }
    }
    found
}

const PLAIN_WORDS: &[&str] = &[
    "disabled",
    "empty",
    "enabled",
    "encrypted",
    "false",
    "hidden",
    "masked",
    "missing",
    "nil",
    "no",
    "none",
    "null",
    "off",
    "on",
    "optional",
    "prompt",
    "required",
    "string",
    "true",
    "unset",
    "yes",
];

const THAI_PASSWORD_NAMES: &[&str] = &[
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E25}\u{0E31}\u{0E1A}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E14}",
];

fn password_name(key: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, || {
        r"(?i)(?:passwords?|passwd|passphrase|passcode|(?:^|[_.\-])(?:pwd|pass|pw|pin))[0-9]{0,3}$"
            .to_owned()
    })
    .is_match(&split_camel(key))
}

fn pin_name(key: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, || r"(?i)(?:^|[_.\-])pin[0-9]{0,3}$".to_owned()).is_match(&split_camel(key))
}

fn is_template(value: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    ["${", "{{", "$(", "<%", "%("]
        .iter()
        .any(|sign| value.contains(sign))
        || re(&R, || {
            r"^(?:\$[A-Z_][A-Z0-9_]*|\$env:\w+|%\w+%|<[^<>]*>|\*+|[xX]+|![A-Za-z]\w*)$".to_owned()
        })
        .is_match(value)
}

fn is_measure(value: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, || {
        r"(?i)^[~^<>=v]*[0-9]+(?:[./:x\-][0-9x*]+)*(?:s|ms|sec|m|min|h|d|w|kb|mb|gb|px|%|x)?$"
            .to_owned()
    })
    .is_match(value)
}

fn is_place(value: &str) -> bool {
    value.contains("://")
        || value.starts_with(['~', '.']) && value.contains(['/', '\\'])
        || (value.chars().filter(|c| matches!(c, '/' | '\\')).count() >= 2
            && !value.split(['/', '\\']).any(|part| {
                part.chars().any(|c| c.is_ascii_digit())
                    && part.chars().any(|c| c.is_ascii_uppercase())
                    && part.chars().any(|c| c.is_ascii_lowercase())
            }))
}

fn is_call_or_index(value: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    reads_as_call(value)
        || re(&R, || r"^[A-Za-z_][\w.:]*[(\[].*[)\]][?!;]*$".to_owned()).is_match(value)
}

fn closing_quote(line: &str, quote: char) -> Option<usize> {
    let find = |escapes: &[char]| {
        let mut at = 0;
        while let Some(c) = line[at..].chars().next() {
            let rest = &line[at..];
            let next = at + c.len_utf8();
            if c == '\'' && quote == '\'' && rest.starts_with(r"'\''") {
                at += r"'\''".len();
            } else if c == '\'' && quote == '\'' && rest.starts_with("''") {
                at += "''".len();
            } else if escapes.contains(&c) {
                at = next + line[next..].chars().next().map_or(0, char::len_utf8);
            } else if c == quote {
                return Some(at);
            } else {
                at = next;
            }
        }
        None
    };
    match quote {
        '\'' => find(&['\\']).or_else(|| find(&[])),
        _ => find(&['\\', '`']).or_else(|| find(&['\\'])),
    }
}

fn closing_escaped_quote(line: &str, quote: char) -> Option<usize> {
    let mut slashes = 0;
    for (at, c) in line.char_indices() {
        if c == quote && slashes <= 1 {
            return Some(at - slashes);
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
    }
    None
}

pub(crate) fn end_of_quoted(text: &str, start: usize, end: usize, sure: bool) -> usize {
    let mut before = text[..start].chars().rev();
    let Some(quote) = before.next().filter(|c| matches!(c, '"' | '\'')) else {
        return end;
    };
    let near = &text[start..];
    let near = &near[..near.floor_char_boundary(MAX_QUOTED_BYTES)];
    let line = near.split(['\n', '\r']).next().unwrap_or_default();
    let close = if before.next() == Some('\\') {
        closing_escaped_quote(line, quote)
    } else {
        closing_quote(line, quote)
    };
    let Some(close) = close.map(|at| start + at) else {
        return end;
    };
    if close <= end {
        return end;
    }
    let one_word = !text[end..close].contains(char::is_whitespace);
    let digits = text[start..close].bytes().any(|b| b.is_ascii_digit());
    if one_word || (sure && digits) {
        close
    } else {
        end
    }
}

fn starts_its_line(text: &str, key_start: usize) -> bool {
    let is_gap = |c: char| matches!(c, ' ' | '\t' | '*' | '`' | '"' | '\'' | '\u{FEFF}');
    let head = text[..key_start].trim_end_matches(is_gap);
    let head = ["export", "set", "-", "+", "#", ";", "//"]
        .iter()
        .find_map(|word| head.strip_suffix(word))
        .unwrap_or(head)
        .trim_end_matches([' ', '\t']);
    head.is_empty() || head.ends_with('\n')
}

fn only_word_of_the_line(value: &str) -> usize {
    let line = value.lines().next().unwrap_or_default();
    let word = line.split_whitespace().next().unwrap_or_default();
    let Some(rest) = line.strip_prefix(word).map(str::trim_start) else {
        return 0;
    };
    if rest.is_empty() || rest.starts_with(['#', ';']) {
        word.trim_end_matches([',', ';', '`']).len()
    } else {
        0
    }
}

fn is_a_passphrase(value: &str) -> bool {
    value.split_whitespace().count() <= 4
        && value.split_whitespace().any(|word| {
            word.len() >= 6
                && word.bytes().any(|b| b.is_ascii_digit())
                && word.bytes().any(|b| b.is_ascii_alphabetic())
        })
}

fn alone_on_its_line(text: &str, key_start: usize, end: usize) -> bool {
    let tail = text[end..].trim_start_matches(['`', '*', ';', '\r']);
    let spaced = tail.trim_start_matches([' ', '\t', '\r']);
    starts_its_line(text, key_start)
        && (spaced.is_empty()
            || spaced.starts_with('\n')
            || (spaced.len() < tail.len() && spaced.starts_with(['#', ';'])))
}

struct DataValue<'t> {
    key: &'t str,
    equals: bool,
    alone: bool,
    json: bool,
    quoted: bool,
    value: &'t str,
}

fn is_literal(found: &DataValue<'_>) -> bool {
    let value = found.value;
    let digits = value.bytes().any(|b| b.is_ascii_digit());
    if !(digits || found.quoted || found.alone) {
        return false;
    }
    let letters = value.chars().any(char::is_alphabetic);
    let plain = value.chars().all(char::is_alphanumeric);
    let password = password_name(found.key);
    if value.chars().count() < 3
        || !value.chars().any(char::is_alphanumeric)
        || is_template(value)
        || is_place(value)
        || is_call_or_index(value)
        || crate::secrets::looks_like_placeholder(value)
        || (!found.equals && !found.quoted && value.starts_with(['&', '*']))
        || (!found.quoted && value.contains(['<', '>']))
        || (value.contains(char::is_whitespace)
            && !(password && found.quoted && is_a_passphrase(value)))
    {
        return false;
    }
    if !letters && value.chars().all(|c| c.is_ascii_digit()) {
        return password && value.len() >= 4 && (found.alone || found.json);
    }
    if is_measure(value) || only_describes(found.key, value) || (letters && pin_name(found.key)) {
        return false;
    }
    if password {
        return digits
            || (found.quoted && !plain && !value.ends_with([':', '.', '!', '?']))
            || (found.alone
                && if plain {
                    found.equals && !PLAIN_WORDS.contains(&value.to_ascii_lowercase().as_str())
                } else {
                    value
                        .chars()
                        .any(|c| !c.is_alphanumeric() && !matches!(c, '-' | '_' | '.' | ','))
                        || found.equals
                });
    }
    let opaque = plain && value.len() >= 12;
    letters
        && digits
        && !looks_like_code(value)
        && (found.equals || found.alone || found.quoted || opaque)
}

pub fn data_values(text: &str) -> Vec<Found> {
    let mut found = Vec::new();
    let mut resume = 0;
    for (at, sep) in text.match_indices([':', '=', '\u{FF1A}']) {
        let rest = &text[at + sep.len()..];
        if at < resume || rest.starts_with(['=', '>', ':']) || (sep == ":" && rest.starts_with('/'))
        {
            continue;
        }
        let head = text[..at].strip_suffix(':').unwrap_or(&text[..at]);
        if head.ends_with(['=', '!', '<', '>', ':']) {
            continue;
        }
        let head = head.trim_end_matches(is_gap_in_a_line);
        let bare = head.trim_end_matches(['"', '\'', '*', '`', '\\']);
        if bare.ends_with('\n') {
            continue;
        }
        let json = head[bare.len()..]
            .trim_start_matches('\\')
            .starts_with(['"', '\'']);
        let thai = THAI_PASSWORD_NAMES
            .iter()
            .find(|name| bare.ends_with(*name));
        let (key, key_start) = match thai {
            Some(name) => ("password", bare.len() - name.len()),
            None => match key_before(bare) {
                Some(key) => (key, bare.trim_end().len() - key.len()),
                None => continue,
            },
        };
        let named = key.trim_end_matches(|c: char| c.is_ascii_digit());
        if !(password_name(key) || secret_name(named))
            || key.to_ascii_lowercase().ends_with("encryption")
        {
            continue;
        }
        let value = rest
            .trim_start_matches(is_gap_in_a_line)
            .trim_start_matches("**")
            .trim_start_matches(is_gap_in_a_line);
        let unescaped = value
            .strip_prefix('\\')
            .filter(|v| v.starts_with(['"', '\'']));
        let value = unescaped.unwrap_or(value);
        let wrapper = value
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'));
        let value = wrapper.map_or(value, |_| &value[1..]);
        let start = text.len() - value.len();
        let mut end = 0;
        let mut closed = false;
        for (index, c) in value.char_indices().take(MAX_VALUE_CHARS) {
            if Some(c) == wrapper {
                closed = true;
                break;
            }
            if c == '\n' || (wrapper.is_none() && (ends_value(c) || c == '`')) {
                break;
            }
            end = index + c.len_utf8();
        }
        if wrapper.is_some() && !closed {
            continue;
        }
        let short = end;
        if wrapper.is_none() && !json && sep == "=" {
            let rest = &value[end..];
            let stop = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '<' | '>'))
                .unwrap_or(rest.len());
            if value[..end].chars().count() >= MAX_VALUE_CHARS
                || !rest[stop..].starts_with([':', '='])
            {
                end += rest[..stop]
                    .trim_end_matches(|c: char| c == '`' || ends_value(c))
                    .len();
            }
        }
        if unescaped.is_some() && value[..end].ends_with('\\') {
            end -= 1;
        }
        let short = short.min(end);
        let mut candidates = vec![short];
        if wrapper.is_none() {
            let cuts = value[..short]
                .char_indices()
                .filter(|&(at, c)| {
                    matches!(c, '<' | '>' | '&' | '|' | ']' | '}' | '\\')
                        || (c == ')' && (password_name(key) || !value[at..].starts_with(")](")))
                })
                .map(|(at, c)| at - usize::from(c == '>' && value[..at].ends_with('/')))
                .take_while(|&cut| !value[..cut].contains(['(', '[']))
                .filter(|&cut| !value[..cut].ends_with(':'))
                .take(MAX_VALUE_CUTS);
            candidates.extend(cuts);
            candidates[1..].reverse();
        }
        if end != short {
            candidates.insert(0, end);
        }
        if wrapper.is_none() && !json && starts_its_line(text, key_start) {
            let word = only_word_of_the_line(value);
            if word > end && !value[end..word].contains(['=', ':']) {
                candidates.insert(0, word);
            }
        }
        for end in candidates {
            let mut value = &value[..end];
            if json && wrapper.is_none() {
                value = value.trim_end_matches(['}', ']']);
            }
            let end = start + value.len();
            let after = usize::from(wrapper.is_some());
            let seen = DataValue {
                key,
                equals: sep == "=",
                alone: alone_on_its_line(text, key_start, end + after),
                json,
                quoted: wrapper.is_some_and(|c| c != '`'),
                value,
            };
            if is_literal(&seen) {
                found.push(Found {
                    start,
                    end,
                    rule: KEY_VALUE_RULE,
                });
                let may_hold_a_name =
                    value.contains(|c: char| c.is_whitespace() || matches!(c, '=' | ':'));
                resume = if may_hold_a_name { start } else { end };
                break;
            }
        }
    }
    found
}

pub fn loose_rules(text: &str) -> Vec<Found> {
    static EN: OnceLock<Regex> = OnceLock::new();
    static TH: OnceLock<Regex> = OnceLock::new();
    static LOGIN: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    static BASIC: OnceLock<Regex> = OnceLock::new();
    static ENV_TABLE: OnceLock<Regex> = OnceLock::new();
    let rules = [
        re(&EN, || {
            format!(r#"(?i)\b(?:{KEY_WORDS})\s*[:=\x{{FF1A}}]\s*["']?([^\s"',;]{{3,}})"#)
        }),
        re(&TH, || {
            format!(
                r#"(?i)(?:{p}|{s}|{w1}|{w2}|{w3}|{r}\s*OTP|{r}\s*PIN|{otp}|{pas}|{pin}|{r})\s*(?:[:=\x{{FF1A}}]|{IS_TH})?\s*([^\s"',;{THAI}]{{3,}})"#,
                p = "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}",
                s = "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E25}\u{0E31}\u{0E1A}",
                w1 = "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E14}",
                w2 = "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E14}",
                w3 = "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E17}",
                r = "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}",
                otp = "\u{0E42}\u{0E2D}\u{0E17}\u{0E35}\u{0E1E}\u{0E35}",
                pas = "\u{0E1E}\u{0E32}\u{0E2A}",
                pin = "\u{0E1E}\u{0E34}\u{0E19}",
            )
        }),
        re(&LOGIN, || {
            format!(
                r#"(?i)\b(?:login|logins|creds?|credentials|{up}|{u})\s*(?:[:=\x{{FF1A}}]|is|{IS_TH})?\s*([^\s/|]{{2,64}}\s*[/|]\s*[^\s"',;]{{4,}})"#,
                up = "\u{0E22}\u{0E39}\u{0E2A}\u{0E1E}\u{0E32}\u{0E2A}",
                u = "\u{0E22}\u{0E39}\u{0E2A}",
            )
        }),
        re(&TOKEN, || {
            r"(?i)\b(?:Token|Bearer)\s+([A-Za-z0-9._~+/=\-]{12,})".to_owned()
        }),
        re(&BASIC, || {
            r"(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={1,2})".to_owned()
        }),
    ];
    let mut found = Vec::new();
    let env_table = re(&ENV_TABLE, || {
        r#"(?m)^[ \t]*([A-Z][A-Z0-9_]{1,79})(?:[ \t]{2,}|\t)["']?([^\r\n"']{3,}?)["']?[ \t]*\r?$"#
            .to_owned()
    });
    for c in env_table.captures_iter(text) {
        if let (Some(k), Some(v)) = (c.get(1), c.get(2))
            && secret_name(k.as_str())
            && !reads_as_call(v.as_str())
        {
            found.push(Found {
                start: v.start(),
                end: v.end(),
                rule: LABEL_RULE,
            });
        }
    }
    for r in rules {
        for c in r.captures_iter(text) {
            if let Some(v) = c.get(1)
                && !reads_as_call(v.as_str())
            {
                found.push(Found {
                    start: v.start(),
                    end: v.end(),
                    rule: LABEL_RULE,
                });
            }
        }
    }
    found
}

const QWERTY: &str = "1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./";
const KEDMANEE: &str = "\u{0E45}/-\u{0E20}\u{0E16}\u{0E38}\u{0E36}\u{0E04}\u{0E15}\u{0E08}\u{0E02}\u{0E0A}\u{0E46}\u{0E44}\u{0E33}\u{0E1E}\u{0E30}\u{0E31}\u{0E35}\u{0E23}\u{0E19}\u{0E22}\u{0E1A}\u{0E25}\u{0E03}\u{0E1F}\u{0E2B}\u{0E01}\u{0E14}\u{0E40}\u{0E49}\u{0E48}\u{0E32}\u{0E2A}\u{0E27}\u{0E07}\u{0E1C}\u{0E1B}\u{0E41}\u{0E2D}\u{0E34}\u{0E37}\u{0E17}\u{0E21}\u{0E43}\u{0E1D}";
const PHONETIC: &[(char, &str)] = &[
    ('\u{0E1E}', "p"),
    ('\u{0E20}', "p"),
    ('\u{0E1B}', "p"),
    ('\u{0E1C}', "p"),
    ('\u{0E32}', "a"),
    ('\u{0E30}', "a"),
    ('\u{0E2A}', "s"),
    ('\u{0E0B}', "s"),
    ('\u{0E28}', "s"),
    ('\u{0E29}', "s"),
    ('\u{0E23}', "r"),
    ('\u{0E25}', "l"),
    ('\u{0E2B}', "h"),
    ('\u{0E19}', "n"),
    ('\u{0E14}', "d"),
    ('\u{0E15}', "t"),
    ('\u{0E17}', "t"),
    ('\u{0E18}', "t"),
    ('\u{0E27}', "w"),
    ('\u{0E40}', "e"),
    ('\u{0E41}', "e"),
    ('\u{0E34}', "i"),
    ('\u{0E35}', "i"),
    ('\u{0E38}', "u"),
    ('\u{0E39}', "u"),
    ('\u{0E2D}', "o"),
    ('\u{0E42}', "o"),
    ('\u{0E01}', "k"),
    ('\u{0E04}', "k"),
    ('\u{0E02}', "k"),
    ('\u{0E1A}', "b"),
    ('\u{0E21}', "m"),
    ('\u{0E22}', "y"),
    ('\u{0E08}', "c"),
    ('\u{0E0A}', "c"),
    ('\u{0E1F}', "f"),
    ('\u{0E1D}', "f"),
    ('\u{0E07}', "g"),
    ('\u{0E33}', "am"),
    ('\u{0E44}', "ai"),
    ('\u{0E43}', "ai"),
];
const LEET: &[(char, char)] = &[
    ('@', 'a'),
    ('4', 'a'),
    ('$', 's'),
    ('5', 's'),
    ('0', 'o'),
    ('1', 'i'),
    ('!', 'i'),
    ('|', 'i'),
    ('3', 'e'),
    ('7', 't'),
];
const EXACT_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passw",
    "pword",
    "passcode",
    "passphrase",
    "pass",
    "pwd",
    "pw",
    "secret",
    "token",
    "apikey",
    "otp",
    "pin",
    "pincode",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E25}\u{0E31}\u{0E1A}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E14}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E14}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E17}",
    "\u{0E1E}\u{0E32}\u{0E2A}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E42}\u{0E04}\u{0E49}\u{0E14}",
    "\u{0E1E}\u{0E34}\u{0E19}",
    "\u{0E42}\u{0E2D}\u{0E17}\u{0E35}\u{0E1E}\u{0E35}",
    "\u{0E22}\u{0E39}\u{0E2A}\u{0E1E}\u{0E32}\u{0E2A}",
    "userpass",
];
const FUZZY_WORDS: &[&str] = &[
    "password",
    "passcode",
    "passphrase",
    "secret",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}",
    "\u{0E1E}\u{0E32}\u{0E2A}\u{0E40}\u{0E27}\u{0E34}\u{0E23}\u{0E4C}\u{0E14}",
];
const NOT_WORDS: &[&str] = &[
    "past", "paste", "pasta", "pasty", "passed", "passes", "pasa",
];
const MAX_LABEL_CHARS: usize = 24;

fn is_thai(c: char) -> bool {
    ('\u{0E00}'..='\u{0E7F}').contains(&c)
}

struct Lexicon {
    exact: HashSet<String>,
    fuzzy: Vec<String>,
    not: HashSet<String>,
    thai_to_key: HashMap<char, char>,
    key_to_thai: HashMap<char, char>,
}

fn lexicon() -> &'static Lexicon {
    static LEX: OnceLock<Lexicon> = OnceLock::new();
    LEX.get_or_init(|| {
        let mut thai_to_key = HashMap::new();
        let mut key_to_thai = HashMap::new();
        for (k, t) in QWERTY.chars().zip(KEDMANEE.chars()) {
            if is_thai(t) {
                thai_to_key.insert(t, k);
            }
            if k.is_ascii_lowercase() || matches!(k, ';' | '\'' | ',' | '.' | '/' | '[' | ']') {
                key_to_thai.insert(k, t);
            }
        }
        Lexicon {
            exact: EXACT_WORDS.iter().map(|w| norm_label(w)).collect(),
            fuzzy: FUZZY_WORDS.iter().map(|w| norm_label(w)).collect(),
            not: NOT_WORDS.iter().map(|w| norm_label(w)).collect(),
            thai_to_key,
            key_to_thai,
        }
    })
}

fn norm_label(word: &str) -> String {
    let mut mapped = String::new();
    for c in word.to_lowercase().chars() {
        if matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{0E31}' | '\u{0E47}'..='\u{0E4E}')
        {
            continue;
        }
        if let Some((_, l)) = LEET.iter().find(|(k, _)| *k == c) {
            mapped.push(*l);
        } else if let Some((_, p)) = PHONETIC.iter().find(|(k, _)| *k == c) {
            mapped.push_str(p);
        } else {
            mapped.push(c);
        }
    }
    let mut out = String::new();
    for c in mapped
        .chars()
        .filter(|c| c.is_ascii_lowercase() || is_thai(*c))
    {
        if !out.ends_with(c) {
            out.push(c);
        }
    }
    out
}

fn edit_distance(a: &str, b: &str) -> usize {
    let (x, y): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=y.len()).collect();
    for (i, xc) in x.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, yc) in y.iter().enumerate() {
            cur.push(
                (prev[j + 1] + 1)
                    .min(cur[j] + 1)
                    .min(prev[j] + usize::from(xc != yc)),
            );
        }
        prev = cur;
    }
    prev[y.len()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Exact,
    Fuzzy,
}

fn label_kind(word: &str) -> Option<Kind> {
    if word.is_empty() || word.chars().count() > MAX_LABEL_CHARS {
        return None;
    }
    let lex = lexicon();
    let chars: Vec<char> = word.to_lowercase().chars().collect();
    for map in [&lex.thai_to_key, &lex.key_to_thai] {
        if chars.iter().all(|c| map.contains_key(c)) {
            let swapped: String = chars.iter().filter_map(|c| map.get(c)).collect();
            if lex.exact.contains(&norm_label(&swapped)) {
                return Some(Kind::Exact);
            }
            break;
        }
    }
    let n = norm_label(word);
    let len = n.chars().count();
    if len < 2 {
        return None;
    }
    if lex.exact.contains(&n) {
        return Some(Kind::Exact);
    }
    if lex.not.contains(&n) {
        return None;
    }
    if (4..=5).contains(&len) && n.starts_with("pas") {
        return Some(Kind::Fuzzy);
    }
    lex.fuzzy
        .iter()
        .any(|f| {
            let fl = f.chars().count();
            let limit = if fl >= 7 { 2 } else { 1 };
            len >= 4 && len.abs_diff(fl) <= limit && edit_distance(&n, f) <= limit
        })
        .then_some(Kind::Fuzzy)
}

#[derive(Debug, Clone, Copy)]
struct State {
    kind: Kind,
    explicit: bool,
    thai: bool,
    slash_only: bool,
}

fn core_range(raw: &str) -> (usize, usize) {
    let start = raw.len() - raw.trim_start_matches(['"', '\'', '(']).len();
    let rest = &raw[start..];
    let end = start + rest.trim_end_matches(['"', '\'', ')', ',', '.', ';']).len();
    (start, end.max(start))
}

fn value_in(word: &str, kind: Kind, explicit: bool, thai: bool) -> Option<&str> {
    if accept_value(word, kind, explicit, thai) {
        return Some(word);
    }
    let before_thai = &word[..word.find(is_thai)?];
    accept_value(before_thai, kind, explicit, thai).then_some(before_thai)
}

fn has_tag(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, || r"\[[A-Z_]+\]".to_owned()).is_match(s)
}

fn accept_value(raw: &str, kind: Kind, explicit: bool, thai: bool) -> bool {
    let (s, e) = core_range(raw);
    let core = &raw[s..e];
    if core.chars().count() < 3 || has_tag(core) {
        return false;
    }
    if core.chars().any(is_thai) {
        return explicit && kind == Kind::Exact;
    }
    if explicit || thai {
        return true;
    }
    core.chars().count() >= 6
        && (core.chars().any(|c| c.is_ascii_digit())
            || core.chars().any(|c| !c.is_ascii_alphanumeric())
            || (core.chars().any(|c| c.is_ascii_lowercase())
                && core.chars().any(|c| c.is_ascii_uppercase())))
}

fn sep_word(c: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, || {
        format!(r"(?i)^(?:[:=\x{{FF1A}}]+|=>|->|:=|{IS_TH}|is)$")
    })
    .is_match(c)
}

pub fn labeled_lines(text: &str, claimed: &[(usize, usize)]) -> Vec<Found> {
    static WORD_SEP: OnceLock<Regex> = OnceLock::new();
    static THAI_GLUED: OnceLock<Regex> = OnceLock::new();
    static IS_END: OnceLock<Regex> = OnceLock::new();
    let word_sep = re(&WORD_SEP, || {
        r"(?s)^(.+?)(:=|=>|->|[:=\x{FF1A}])(.*)$".to_owned()
    });
    let thai_glued = re(&THAI_GLUED, || {
        format!(r"(?s)^([{THAI}]+?)({IS_TH})?([^{THAI}\s].*)$")
    });
    let is_end = re(&IS_END, || format!("(?:{IS_TH})$"));
    let mut found = Vec::new();
    let hide = |start: usize, raw: &str, found: &mut Vec<Found>| {
        let (s, e) = core_range(raw);
        if s < e && !reads_as_call(raw) {
            found.push(Found {
                start: start + s,
                end: start + e,
                rule: LABEL_RULE,
            });
        }
    };
    let mut line_start = 0;
    for line in text.split_inclusive('\n') {
        let mut state: Option<State> = None;
        let mut pos = 0;
        for word in line.split(|c: char| c.is_whitespace()) {
            let at = line_start + pos;
            pos += word.len()
                + line[pos + word.len()..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8);
            if word.is_empty() {
                continue;
            }
            if let Some(st) = state.as_mut()
                && st.slash_only
            {
                if word == "/" || word == "|" {
                    st.slash_only = false;
                    continue;
                }
                state = None;
            }
            if let Some(st) = state.as_mut() {
                if sep_word(word) {
                    st.explicit |= word.contains([':', '=', '\u{FF1A}', '>']);
                    continue;
                }
                if !word.chars().any(|c| c.is_ascii_digit()) && label_kind(word).is_some() {
                    continue;
                }
                let word_end = at + word.len();
                let masked = has_tag(word) || claimed.iter().any(|&(s, e)| s < word_end && at < e);
                let crossed = claimed
                    .iter()
                    .filter(|&&(s, e)| s < at && at < e && e < word_end)
                    .map(|&(_, e)| e)
                    .max()
                    .filter(|&e| text[e..word_end].contains(char::is_alphanumeric));
                if let Some(start) = crossed {
                    found.push(Found {
                        start,
                        end: word_end,
                        rule: LABEL_RULE,
                    });
                }
                let value = value_in(word, st.kind, st.explicit, st.thai);
                let ends_in_thai_words = !masked && value.is_some_and(|v| v.len() < word.len());
                if masked || value.is_some() {
                    if let Some(value) = value.filter(|_| !masked) {
                        hide(at, value, &mut found);
                    }
                    *st = State {
                        kind: st.kind,
                        explicit: true,
                        thai: false,
                        slash_only: true,
                    };
                    if !ends_in_thai_words {
                        continue;
                    }
                } else {
                    state = None;
                }
            }
            if let Some(c) = word_sep.captures(word)
                && let (Some(label), Some(sep), Some(value)) = (c.get(1), c.get(2), c.get(3))
                && let Some(kind) = label_kind(label.as_str())
            {
                if value.as_str().is_empty() {
                    state = Some(State {
                        kind,
                        explicit: true,
                        thai: false,
                        slash_only: false,
                    });
                } else if let Some(value) = value_in(value.as_str(), kind, true, false) {
                    hide(at + sep.end(), value, &mut found);
                }
                continue;
            }
            if let Some(c) = thai_glued.captures(word)
                && let (Some(label), Some(value)) = (c.get(1), c.get(3))
                && let Some(kind) = label_kind(label.as_str())
                && let Some(typed) = value_in(value.as_str(), kind, false, kind == Kind::Exact)
            {
                hide(at + value.start(), typed, &mut found);
                continue;
            }
            let bare = is_end.replace(word, "");
            if let Some(kind) = label_kind(&bare) {
                state = Some(State {
                    kind,
                    explicit: word.ends_with([':', '=', '\u{FF1A}']),
                    thai: bare.chars().any(is_thai) && kind == Kind::Exact,
                    slash_only: false,
                });
            }
        }
        line_start += line.len();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hidden(text: &str, found: &[Found]) -> Vec<String> {
        found
            .iter()
            .map(|f| text[f.start..f.end].to_owned())
            .collect()
    }

    fn shown(scan: crate::secrets::TextScan, text: &str) -> Vec<String> {
        scan.findings
            .iter()
            .map(|f| text[f.start..f.end].to_owned())
            .collect()
    }

    #[test]
    fn labels_patterns_compile() {
        let _ = key_values("A=bbb", true);
        let _ = loose_rules("x");
        let _ = labeled_lines("pass: abc", &[]);
        assert!(lexicon().exact.contains("pasword"));
        assert_eq!(QWERTY.chars().count(), KEDMANEE.chars().count());
    }

    #[test]
    fn red_2_a_value_with_thai_words_typed_onto_its_end_is_hidden() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for (text, value) in [
            (
                "password is hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
                "hunter2",
            ),
            ("password is hunter2\u{0E04}\u{0E48}\u{0E30}.", "hunter2"),
            (
                "password is hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}\u{2026}",
                "hunter2",
            ),
            (
                "password is \"hunter2\"\u{0E04}\u{0E23}\u{0E31}\u{0E1A}!",
                "hunter2",
            ),
            (
                "password hunter2\u{0E19}\u{0E30}\u{0E04}\u{0E23}\u{0E31}\u{0E1A} ok",
                "hunter2",
            ),
            (
                "password \u{0E04}\u{0E37}\u{0E2D} hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
                "hunter2",
            ),
            (
                "passwrd: hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
                "hunter2",
            ),
            ("passwrd:hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}", "hunter2"),
            ("otp is 221518\u{0E04}\u{0E23}\u{0E31}\u{0E1A}", "221518"),
        ] {
            assert_eq!(shown(rules.scan_prose(text), text), [value], "{text}");
        }
        let unclear_ending = "password is hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}555";
        assert_eq!(
            shown(rules.scan_prose(unclear_ending), unclear_ending),
            ["hunter2", "\u{0E04}\u{0E23}\u{0E31}\u{0E1A}555"]
        );
        for text in [
            "password is \u{0E25}\u{0E37}\u{0E21}\u{0E41}\u{0E25}\u{0E49}\u{0E27}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
            "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}\u{0E04}\u{0E37}\u{0E2D}\u{0E2D}\u{0E30}\u{0E44}\u{0E23}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
            "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}\u{0E15}\u{0E49}\u{0E2D}\u{0E07}\u{0E21}\u{0E35}8\u{0E15}\u{0E31}\u{0E27}\u{0E2D}\u{0E31}\u{0E01}\u{0E29}\u{0E23}",
            "password \u{0E15}\u{0E49}\u{0E2D}\u{0E07}\u{0E21}\u{0E35}8\u{0E15}\u{0E31}\u{0E27}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
            "password 8\u{0E15}\u{0E31}\u{0E27}\u{0E02}\u{0E36}\u{0E49}\u{0E19}\u{0E44}\u{0E1B}",
            "password is reset\u{0E41}\u{0E25}\u{0E49}\u{0E27}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
            "password policy\u{0E02}\u{0E2D}\u{0E07}\u{0E1A}\u{0E23}\u{0E34}\u{0E29}\u{0E31}\u{0E17}",
            "token \u{0E2B}\u{0E21}\u{0E14}\u{0E2D}\u{0E32}\u{0E22}\u{0E38}2\u{0E27}\u{0E31}\u{0E19}\u{0E41}\u{0E25}\u{0E49}\u{0E27}",
            "\u{0E02}\u{0E2D}\u{0E1E}\u{0E32}\u{0E2A}\u{0E2B}\u{0E19}\u{0E48}\u{0E2D}\u{0E22}",
        ] {
            assert!(rules.scan_prose(text).findings.is_empty(), "{text}");
        }
    }

    #[test]
    fn red_2_key_values_strict_hides_data_but_not_code() {
        for (text, value) in [
            (
                "JWT_SECRET=abcdefghijklmnop0123456789",
                "abcdefghijklmnop0123456789",
            ),
            ("export DB_PASSWORD='Monkey84@'", "Monkey84@"),
            ("SMTP_PASS=Tiger2020!", "Tiger2020!"),
            ("stderr: SMTP_PASS=Tiger2020!", "Tiger2020!"),
            (
                "secret_key = \"abcdefghijklmnop0123\"",
                "abcdefghijklmnop0123",
            ),
            (
                "stripe.webhook-secret: whsec_abc123def456",
                "whsec_abc123def456",
            ),
            ("spring.datasource.password: S3cret!", "S3cret!"),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        for code in [
            "let token = parse(x);",
            "api_key: Option<String>,",
            "SECRET_KEY = os.environ[\"SECRET_KEY\"]",
            "PASSWORD = DEFAULT_PASSWORD",
            "self.token = token_value",
            "password: string;",
            "TOKEN_COUNT=1500",
            "SECRET_URL=https://vault.example/x",
            "PASSWORD_MIN_LENGTH=12",
            "passwordless=true",
            "API_TOKEN = get_token()",
            "secret = \"abc\"",
            "const SECRET_COUNT_MAX_BYTES: u64 = 1024;",
            "const X_TOKEN: &str = TOKEN;",
            "PASSWORD: crate::Path,",
            "SECRET_KEY = process.env.SECRET_KEY!",
            "api-key.header = X-Api-Key",
            "secret_backend = \"vault-store\"",
            "SECRET_HEADER = \"x-secret\"",
            "TOKEN_FORMAT=jwt",
        ] {
            assert!(key_values(code, false).is_empty(), "{code}");
        }
        for (text, value) in [
            ("PASSWORD=Hunter!", "Hunter!"),
            ("PASSWORD=abc:def1", "abc:def1"),
            ("PASSWORD=&abc123", "&abc123"),
            ("password = \"correcthorse\"", "correcthorse"),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        assert_eq!(
            hidden("password=hunter2", &key_values("password=hunter2", true)),
            ["hunter2"]
        );
        assert!(key_values("TOKEN_COUNT=1500", true).is_empty());
    }

    #[test]
    fn red_2_scan_text_is_strict_and_scan_prose_adds_the_loose_rules() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for (text, value) in [
            (
                "Authorization: Bearer abcDEF123456ghiJKL",
                "abcDEF123456ghiJKL",
            ),
            ("postgres://alex:Summer2024!@db/app", "alex:Summer2024!"),
            ("account no: 123-456-7890", "123-456-7890"),
            (
                "JWT_SECRET=abcdefghijklmnop0123456789",
                "abcdefghijklmnop0123456789",
            ),
        ] {
            assert_eq!(shown(rules.scan_text(text), text), [value], "{text}");
        }
        for code in [
            "let token = parse(x);",
            "api_key: Option<String>,",
            "password=hunter2",
            "Basic authentication is required",
            "your OTP is 221518",
        ] {
            assert!(rules.scan_text(code).findings.is_empty(), "{code}");
        }
        assert_eq!(
            shown(rules.scan_prose("password=hunter2"), "password=hunter2"),
            ["hunter2"]
        );
        assert_eq!(
            shown(rules.scan_prose("your OTP is 221518"), "your OTP is 221518"),
            ["221518"]
        );
        assert!(
            !rules
                .secret_rule_ids("JWT_SECRET=abcdefghijklmnop0123456789")
                .is_empty()
        );
        assert!(rules.secret_rule_ids("password=hunter2").is_empty());
    }

    #[test]
    fn red_6_text_and_settings_files_hide_literal_passwords_and_leave_code_and_words() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let scan = |text: &str| {
            shown(
                rules.scan_level(
                    text,
                    crate::secrets::Tier::Data,
                    &std::collections::HashSet::new(),
                ),
                text,
            )
        };
        for (text, value) in [
            ("password=hunter2", "hunter2"),
            ("Password: hunter2 (wifi)", "hunter2"),
            ("db_password = correcthorse\r\n", "correcthorse"),
            ("password=12345678", "12345678"),
            ("token=abc123def", "abc123def"),
            ("user=alice;password=abc123;host=x", "abc123"),
            ("notes.txt:3:password=hunter2", "hunter2"),
            ("password = \"abc1\"", "abc1"),
            ("{\"password\": \"hunt3\"}", "hunt3"),
            ("  \"db_password\": \"correcthorse9\",", "correcthorse9"),
            ("dbPassword=p@ss", "p@ss"),
            ("password=Tr0ub[4]dor", "Tr0ub[4]dor"),
            ("password=p(ss1w0rd", "p(ss1w0rd"),
            ("password=$ecret123", "$ecret123"),
            ("password=*Star123", "*Star123"),
            ("password=/slash123", "/slash123"),
            ("password=k3J/9sLq/Zp2xVbN7Tg0==", "k3J/9sLq/Zp2xVbN7Tg0=="),
            (
                "\"db_password\": \"k3J/9sLq/Zp2xVbN7Tg0==\"",
                "k3J/9sLq/Zp2xVbN7Tg0==",
            ),
            (
                "<add name=\"x\" connectionString=\"Server=db;Password=hunter2\"/>",
                "hunter2",
            ),
            ("<input value='password=hunter2'>", "hunter2"),
            ("<p title=\"password=hunter2\">x</p>", "hunter2"),
            ("`password=hunter2`</td>", "hunter2"),
            ("password=hunter2,host.example.com", "hunter2"),
            ("user=bob,password=hunter2,db.example.com,5432", "hunter2"),
            ("password=hunter2,/var/log", "hunter2"),
            ("password=hunter2;${EXTRA}", "hunter2"),
            ("password=hunter2;$(date)", "hunter2"),
            ("echo \"password=hunter2\">>.env", "hunter2"),
            (
                "{\"mcp\":{\"args\":[\"--password=hunter2\",\"--host\",\"db1\"]}}",
                "hunter2",
            ),
            ("\"user=a,password=hunter2\",\"note text\"", "hunter2"),
            ("curl \"https://x.io/a?token=abc123\">out", "abc123"),
            ("token=abc123,retry(3)", "abc123"),
            ("token=abc123;run(x)", "abc123"),
            ("token=abc123,[a]", "abc123"),
            (
                "{\"cmd\":\"mysql --password=\\\"hunter2\\\" -h db\"}",
                "hunter2",
            ),
            (
                "{\"msg\":\"{\\\"db_password\\\":\\\"hunter2\\\"}\"}",
                "hunter2",
            ),
            ("(token=a1b2c3d4e5f6a7b8)", "a1b2c3d4e5f6a7b8"),
            (
                "[link](https://x.io/cb?access_token=a1b2c3d4e5f6)",
                "a1b2c3d4e5f6",
            ),
            ("<li>password=hunter2</li>", "hunter2"),
            ("password=hunter2,rest!9", "hunter2,rest!9"),
            ("password=ab;cd12ef", "ab;cd12ef"),
            ("password=p@ss'word1", "p@ss'word1"),
            ("password=hunter2;Server=x", "hunter2"),
            ("# password=letmein", "letmein"),
            ("; password=letmein", "letmein"),
            ("passphrase: hunter2", "hunter2"),
            ("passcode: hunter2", "hunter2"),
            ("pin=482913", "482913"),
            ("user_pin: 4821", "4821"),
            ("password1=hunter2", "hunter2"),
            ("userpassword: hunter2", "hunter2"),
            ("**Password:** hunter2", "hunter2"),
            ("**Password**: hunter2", "hunter2"),
            ("Password: `hunter2` (wifi)", "hunter2"),
            ("`password`: hunter2", "hunter2"),
            ("- POSTGRES_PASSWORD=postgres", "postgres"),
            ("export DB_PASSWORD=correcthorse", "correcthorse"),
            ("password=correcthorse # note", "correcthorse"),
            ("password=correcthorse;", "correcthorse"),
            ("{\"password\": 123456}", "123456"),
            ("{\"db_password\": \"correct-horse!x\"}", "correct-horse!x"),
            ("\u{FEFF}password=correcthorse", "correcthorse"),
            ("+password=correcthorse", "correcthorse"),
            (
                "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}: hunter2",
                "hunter2",
            ),
            ("Token: abc123def456ghi in the log", "abc123def456ghi"),
        ] {
            assert_eq!(scan(text), [value], "{text}");
        }
        for text in [
            "password=true",
            "password: required",
            "password: string",
            "password=changeme",
            "password=[[ARKGUARD:secret-assignment:1]]",
            "password=C:/Users/dev/key1.txt",
            "[![x](https://x.io/badge.svg?token=Z92NHFQ70G)](https://x.io/a/b)",
            "password=func1(x)",
            "pin: GPIO4",
            "clk_pin: GPIO18",
            "step_pin: PC13",
            "endstop_pin: ^PG6",
            "enable_pin: !PC15",
            "LED_PIN=GPIO2",
            "{\"led_pin\": \"GPIO2\"}",
            "ledPin = D13",
            "(pin: A0)",
            "{\"m\":\"{\\\"password\\\":\\\"$PASS\\\"}\"}",
            "{\"m\":\"{\\\"password\\\":\\\"required\\\"}\"}",
            "{\"m\":\"{\\\"password\\\":\\\"true\\\"}\"}",
            "password = get_password()",
            "token = parse(x)",
            "token: string",
            "api_key: Option<String>",
            "password=${DB_PASSWORD}",
            "password=%DB_PASSWORD%",
            "secret=/run/secrets/db",
            "max_password_age=90",
            "token_version=1.2.3",
            "#password_encryption = scram-sha-256",
            "The :token:`value_name` item",
            "if token == abc123:",
            "\"confirm_password\": \"Confirm your password\",",
            "password is optional",
            "\"token-types\": \"^4.1.1\",",
            "\"csrf-token\": \"2.x\",",
            "\"mask_token\": \"##mask\",",
            "Token: comma-separated list",
            "Secret: base64-encoded value",
            "Access token: RS256-signed JWT",
            "pass=45/50",
            "first pass: 1.2s",
            "token_lifetime=15m",
            "password_reset=24h",
            "password: !Ref DbPassword2",
            "password: !vault |",
            "password=args[1]",
            "password=$DB_PASSWORD",
            "password=$(cat file1)",
            "password=C:\\\\keys\\\\db1.txt",
            "\"new_password\": \"Neues Passwort 1\",",
            "\"password\": \"Pass:\",",
            "password:\n  hunter2",
        ] {
            assert!(scan(text).is_empty(), "{text}: {:?}", scan(text));
        }
        let loud = "password=hunter2";
        assert!(rules.scan_text(loud).findings.is_empty());
        assert!(rules.secret_rule_ids(loud).is_empty());
    }

    #[test]
    fn tst_2_data_level_stays_linear_on_one_long_line() {
        for piece in [
            "\"password\":\"x1y2\",",
            "password=word ",
            "password=          ",
            "          password=1234",
        ] {
            let started = std::time::Instant::now();
            data_values(&piece.repeat(40_000));
            assert!(started.elapsed().as_secs() < 20, "{piece}");
        }
    }

    #[test]
    fn red_6_nothing_that_follows_a_password_directly_makes_it_visible() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let heads = [
            ("password=", ""),
            ("DB_PASSWORD=", ""),
            ("export DB_PASSWORD=", ""),
            ("--password=", ""),
            ("  password: ", ""),
            ("- password: ", ""),
            ("Server=db;User=a;Password=", ""),
            ("<add connectionString=\"Server=db;Password=", "\""),
            ("<input value='password=", "'"),
            ("https://x.io/a?u=b&password=", ""),
            ("https://x.io/a?u=b&amp;password=", ""),
            ("{\"args\":[\"--password=", "\""),
            ("{\"a\":1,\"db_password\":\"", "\""),
            ("{\"password\": \"", "\""),
            ("{'password': '", "'"),
            ("password: \"", "\""),
            ("password='", "'"),
            ("password=\"", "\""),
            ("`password=", "`"),
            ("\"cmd\":\"mysql --password=\\\"", "\\\""),
            ("\"msg\":\"{\\\"password\\\":\\\"", "\\\""),
            ("\"msg\":\"{\\\"password\\\": \\\"", "\\\""),
        ];
        let tails = [
            "",
            "/>",
            " />",
            ">",
            "</li>",
            "</password>",
            "<br>",
            "<br/>x",
            ",",
            ",host.example.com",
            ",db.example.com,5432",
            ",/var/log/app",
            ",\"--host\",\"db.example.com\"]}",
            ", retry(3)",
            ",retry(3)",
            ";",
            ";${EXTRA}",
            ";$(date)",
            ";run(x)",
            ";Server=db.example.com;",
            "; Server=db.example.com",
            "&next=https://app.example.com/a/b",
            "&amp;next=https://app.example.com/a/b",
            "|${X}",
            "|x|",
            ")",
            ")<br>",
            "]",
            "]</li>",
            "}",
            "}</li>",
            "}}",
            "},",
            "\\r\\nhost=ab",
            "\\nhost=a/b",
            "\\nurl=https://a.b/c",
            "\\nX=${Y}",
            "\\u003c/b\\u003e",
            ">>.env",
            " # example",
            " // your-password",
            " (example)",
            "\r\nhost: db.example.com",
            "\nurl=https://x.example.com/",
            "\u{0E04}\u{0E48}\u{0E30}",
            " \u{1F600}",
        ];
        for (head, close) in heads {
            for value in [
                "hunter2",
                "p4ss-w0rd!",
                "S3cr3t.k3y",
                "ab\\cd12",
                "ab&cd12",
                "q|r8m]K2",
                "a}b\\c&d12",
            ] {
                for tail in tails {
                    let text = format!("{head}{value}{close}{tail}");
                    let findings = rules
                        .scan_level(&text, crate::secrets::Tier::Data, &HashSet::new())
                        .findings;
                    assert!(
                        (head.len()..head.len() + value.len())
                            .all(|at| findings.iter().any(|f| f.start <= at && at < f.end)),
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn red_6_data_level_finds_all_that_code_level_finds() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for text in [
            "DB_PASSWORD=Hunter!",
            "password: hunter2",
            "password = \"correcthorse\"",
            "Authorization: Bearer abcDEF123456ghiJKL",
            "//registry.example.com/:_authToken=abc123def456",
            "postgres://alex:Summer2024!@db/app",
            "key = AKIAARKGUARDFAKE0001",
        ] {
            let strict = shown(rules.scan_text(text), text);
            assert!(!strict.is_empty(), "{text}");
            let data = rules.scan_level(
                text,
                crate::secrets::Tier::Data,
                &std::collections::HashSet::new(),
            );
            assert_eq!(shown(data, text), strict, "{text}");
        }
    }

    #[test]
    fn tst_2_a_value_of_multi_byte_letters_never_panics() {
        for fill in ["\u{0E01}", "\u{1F600}", "\u{E9}"] {
            for lead in 0..8 {
                for count in [50, 85, 86, 100, 128, 256, 300] {
                    let value = format!("{}{}", "a".repeat(lead), fill.repeat(count));
                    for text in [
                        format!("password = \"{value}\"\n"),
                        format!("api_key: \"{value}\" tail"),
                        format!("API_TOKEN='{value}"),
                    ] {
                        let _ = key_values(&text, false);
                        assert!(!key_values(&text, true).is_empty(), "{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn red_1_a_quoted_passphrase_of_short_words_is_found() {
        for text in [
            "PASSWORD=\"my dog has fleas\"",
            "DB_PASSWORD=\"abc def ghi\"",
            "API_SECRET='to be or not to be'",
        ] {
            assert!(!key_values(text, false).is_empty(), "{text}");
        }
        assert!(!key_values("password = \"my dog has fleas\"", true).is_empty());
        for text in ["password = \"Enter your password\"", "secret: \"not set\""] {
            assert!(key_values(text, false).is_empty(), "{text}");
        }
    }

    #[test]
    fn tst_2_key_values_stay_linear_on_long_separator_runs() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        let started = std::time::Instant::now();
        for text in [
            "aa=".repeat(30_000),
            (0..3000).map(|i| format!("k{i}=v&")).collect::<String>(),
            "00:".repeat(10_000),
            "PWD=".repeat(20_000),
        ] {
            let _ = rules.scan_text(&text);
            let _ = rules.scan_prose(&text);
            let _ = rules.secret_rule_ids(&text);
        }
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
        let long = format!("JWT_SECRET={}", "aB3".repeat(200));
        let f = key_values(&long, false);
        assert_eq!((f.len(), f[0].end), (1, long.len()));
    }

    #[test]
    fn red_2_reviewer_e_leaks_are_closed() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for (text, value) in [
            ("sessionToken: abc123xyz", "abc123xyz"),
            ("secretKey=abc123xyz", "abc123xyz"),
            ("apiKey: abc123xyz", "abc123xyz"),
            (
                "//registry.npmjs.org/:_authToken=npm_abc123xyz",
                "npm_abc123xyz",
            ),
            ("curl -H x bearer abcdef1234567890", "abcdef1234567890"),
            (
                "Name   Value
API_TOKEN   hunter2value
PATH   c",
                "hunter2value",
            ),
            (
                "API_TOKEN   hunter2value
OTHER   x",
                "hunter2value",
            ),
        ] {
            assert_eq!(shown(rules.scan_prose(text), text), [value], "{text}");
        }
        for (text, value) in [
            (
                "db:
  password: hunter2
",
                "hunter2",
            ),
            ("- password: hunter2", "hunter2"),
            (
                "password: hunter2
next: 1",
                "hunter2",
            ),
            (
                "//registry.npmjs.org/:_authToken=npm_abc123xyz",
                "npm_abc123xyz",
            ),
            ("secretKey: \"abc123xyz\"", "abc123xyz"),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        for code in [
            "password: string;",
            "password: str",
            "password: hunter2,",
            "let password: hunter2 = x;",
            "password:
  - hunter2",
            "tokenCount: 12",
            "passwordless: abc123",
        ] {
            assert!(key_values(code, false).is_empty(), "{code}");
        }
        for code in [
            "token = self.next_token()?",
            "password = args.password.clone()",
            "API_TOKEN = get_token()",
            "API_TOKEN   get_token()",
        ] {
            assert!(rules.scan_prose(code).findings.is_empty(), "{code}");
        }
        let text = "password=Hunter(1";
        assert_eq!(shown(rules.scan_prose(text), text), ["Hunter(1"]);
    }

    #[test]
    fn red_2_reviewer_e7_cases() {
        let rules = crate::secrets::SecretRules::builtin().unwrap();
        for (text, value) in [
            ("password=Hunter(1)", "Hunter(1)"),
            ("password=Summer(2024)", "Summer(2024)"),
            ("password=Admin.Pass(2024", "Admin.Pass(2024"),
            ("client_secret=sk.live(abc123XYZ", "sk.live(abc123XYZ"),
            ("password=abc:def(1)", "abc:def(1)"),
            ("password=_(secret99)", "_(secret99)"),
            ("token=Hunter(99)", "Hunter(99)"),
        ] {
            assert_eq!(shown(rules.scan_prose(text), text), [value], "{text}");
        }
        for (text, value) in [
            ("PASSWORD=&hunter", "&hunter"),
            ("db-password=&abc", "&abc"),
            ("PASSWORD=abc::def1", "abc::def1"),
            ("PASSWORD=admin::Secret2024", "admin::Secret2024"),
            ("db.password=crate::secret9", "crate::secret9"),
            ("PASSWORD=Monkey.Tiger84!", "Monkey.Tiger84!"),
            ("PASSWORD=Monkey.Tiger84?", "Monkey.Tiger84?"),
            ("auth.token=abc.def1!", "abc.def1!"),
            ("  password: Hunter2   \n", "Hunter2"),
            ("  password: hunter2  \r\n", "hunter2"),
            ("//r/:_password=aHVudGVyMg==", "aHVudGVyMg=="),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        for code in [
            "Token::RecursivePrefix",
            "    Token::CloseCurlyBracket\n",
            "    Password::Hash",
            "passwordMismatch: \"Passwords do not match\",",
            "const passwordRequired = \"Password is required\";",
            "passwordLabel: 'Password',",
            "tokenEndpoint: \"/oauth/token\",",
            "const tokenKey = \"access_token\";",
            "InvalidTokenError.errorCode = 'invalid_token';",
            "ClientSecretPost = \"ClientSecretPost\"",
            "interface A {\n  token: Uint8Array\n  apiKey: Base64\n}",
            "f({\n  password: pass1\n})",
            "pass: 0.95",
            "  password: 1.2.3",
            "  credentials: /etc/gcp/key.json",
            "  credentials: ~/.aws/credentials",
            "  password: change-me",
            "  pass: 100%",
            "_token = tok1",
            "Self::Password => \"Password\",",
            "Category::Secret => \"secret\",",
            "pub use self::__ServerChangeToken::ServerChangeToken;",
            "UnexpectedToken: \"Unexpected token\",",
            "let _secret = guard2;",
            "struct A {
  _token: H256
}",
        ] {
            assert!(key_values(code, false).is_empty(), "{code}");
        }
        for (text, value) in [
            ("PASSWORD_HEADER=Hunter2024", "Hunter2024"),
            ("TOKEN_ENV=abc123xyz", "abc123xyz"),
            ("GITHUB_TOKEN_PROVIDER=abc123xyz", "abc123xyz"),
            ("api-key-header=abc123xyz", "abc123xyz"),
            ("TOKEN_ENV=abc-123-def", "abc-123-def"),
            ("SECRET_HEADER=sk-live-abc123", "sk-live-abc123"),
            ("PASSWORD_HEADER=Hunter-2024", "Hunter-2024"),
            ("API_KEY_VAR=\"xk9-abc-123\"", "xk9-abc-123"),
            ("PASSWORD=Monkey.Tiger84", "Monkey.Tiger84"),
            ("API_KEY=abc123.def456", "abc123.def456"),
            ("DB_PASSWORD=\"my dog has fleas 99\"", "my dog has fleas 99"),
            ("password = \"My Long Pass 2024\"", "My Long Pass 2024"),
            ("apiKey: \"abcdef123456 x\"", "abcdef123456 x"),
            ("clientSecret: \"Hunter2024 xyz\"", "Hunter2024 xyz"),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        assert_eq!(
            hidden(
                "PASSWORD_ENV=CorrectHorse",
                &key_values("PASSWORD_ENV=CorrectHorse", true)
            ),
            ["CorrectHorse"]
        );
        for call in [
            "password=Summer2024()",
            "password=Hunter1()!",
            "token=self.Hunter2024()",
        ] {
            assert!(!shown(rules.scan_prose(call), call).is_empty(), "{call}");
        }
        for yaml in [
            "a: 1,\npassword: Hunter2",
            "description: run backup (nightly)\npassword: Hunter2",
            "image: postgres:${TAG}\npassword: Hunter2",
            "{{- if .Values.x }}\npassword: Hunter2\n{{- end }}",
            "# note (see wiki)\npassword: Hunter2",
        ] {
            assert_eq!(
                hidden(yaml, &key_values(yaml, false)),
                ["Hunter2"],
                "{yaml}"
            );
        }
        let text = "secret=abc:API_TOKEN: Hunter2024";
        assert!(
            shown(rules.scan_prose(text), text).contains(&"Hunter2024".to_owned()),
            "{text}"
        );
        for (text, value) in [
            ("API_TOKEN\thunter2value", "hunter2value"),
            ("API_TOKEN   \"hunter2value\"", "hunter2value"),
            ("API_TOKEN   abc,def", "abc,def"),
            ("API_TOKEN   two words", "two words"),
            ("basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
        ] {
            assert_eq!(shown(rules.scan_prose(text), text), [value], "{text}");
        }
    }

    #[test]
    fn red_2_key_values_walk_keeps_every_form() {
        let key_81 = format!("{}=abcdef12", "K".repeat(81));
        for (text, value) in [
            ("PASSWORD = hunter22", "hunter22"),
            ("PASSWORD:=hunter22", "hunter22"),
            ("password := \"Hunter2024\"", "Hunter2024"),
            (
                "password = \"correct horse battery\"",
                "correct horse battery",
            ),
            ("PASSWORD\u{FF1A}hunter22", "hunter22"),
            ("PASSWORD=\n  hunter22", "hunter22"),
            ("secret = 'abcdef'", "abcdef"),
            ("stderr: SMTP_PASS=abc123", "abc123"),
            ("url=SMTP_PASS=abc123", "abc123"),
            ("\u{0E23}\u{0E2B}\u{0E31}PASSWORD=abc123", "abc123"),
        ] {
            assert_eq!(hidden(text, &key_values(text, false)), [value], "{text}");
        }
        for text in [
            "PASSWORD=ab",
            "PASSWORD=",
            "PASSWORD = = x",
            "secret = ''",
            "secret = 'abcde'",
            "=PASSWORD",
            &key_81,
        ] {
            assert!(key_values(text, false).is_empty(), "{text}");
        }
        let two = "secret=abc.pass : xyz123";
        assert_eq!(hidden(two, &key_values(two, true)), ["abc.pass", "xyz123"]);
    }

    #[test]
    fn red_2_labels_find_loosely_typed_and_thai_labels() {
        for (text, value) in [
            ("p@ssw0rd: Hunter22", "Hunter22"),
            ("pa55 = abc123", "abc123"),
            ("passwrd Xk9!mq2z", "Xk9!mq2z"),
            ("P4$$W0RD -> Tr0ub4dor&3", "Tr0ub4dor&3"),
            ("your OTP is 221518", "221518"),
            ("isylzjko: Hello123", "Hello123"),
            ("\u{0E1E}\u{0E32}\u{0E2A}abc123", "abc123"),
        ] {
            assert_eq!(hidden(text, &labeled_lines(text, &[])), [value], "{text}");
        }
        for prose in [
            "we need to pass the test",
            "pass the salt please",
            "past: yesterday",
            "paste = ctrl+v",
            "passed: 12 tests",
            "password reset email queued",
            "\u{0E02}\u{0E2D}\u{0E1E}\u{0E32}\u{0E2A}\u{0E2B}\u{0E19}\u{0E48}\u{0E2D}\u{0E22}",
        ] {
            assert!(labeled_lines(prose, &[]).is_empty(), "{prose}");
        }
        let pair = "db login is admin / Monkey1730#";
        assert_eq!(hidden(pair, &loose_rules(pair)), ["admin / Monkey1730#"]);
        assert!(loose_rules("login is required").is_empty());
    }
}
