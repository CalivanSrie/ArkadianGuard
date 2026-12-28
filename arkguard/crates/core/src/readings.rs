use regex::Regex;
use std::sync::OnceLock;

const TERMINAL_CODE: &str =
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[ -/]*[0-~])";
const WRITTEN_CODE: &str = r"\\(?:e|033|x1[bB]|u001[bB]|u\{1[bB]\})\[[0-9;]*[A-Za-z]";
const UNSEEN: &str = r"[\p{Cf}\p{Default_Ignorable_Code_Point}]+";
const WRITTEN_UNSEEN: &str = r"(?i:\\u(?:00ad|034f|115f|1160|17b[45]|180[b-f]|200[b-f]|202[a-e]|206[0-9a-f]|3164|fe0[0-9a-f]|feff|ffa0|db40\\ud[cd][0-9a-f]{2}))";
const TYPED_OVER: &str = r"[^\r\n\x00\x08]\x08";
const WRITTEN_ESCAPE: &str = r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[0-7]{3}|[abefnrtv])";
const URL_ESCAPE: &str = r"%[0-9A-Fa-f]{2}";
const OTHER_LETTER: &str = r"[\w&&[^\x00-\x7F]]";
const ASCII_LETTER: &str = "[0-9A-Za-z_]";
const TOKEN_START: &str = r"(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|sk-ant-|sk-proj-|sk_(?:live|test)_|rk_(?:live|test)_|npm_|hf_|SG\.|AKIA|ASIA|AIza)[0-9A-Za-z]";
const AWS_ID_WITH_A_TAIL: &str = "(?:AKIA|ASIA)[0-9A-Z]{16}_";

const NARROWEST_SCREEN: usize = 40;
const ERROR_INDENT: usize = 3;
const ERROR_LINES: &[&str] = &["    + CategoryInfo ", "    + FullyQualifiedErrorId "];

#[derive(Debug)]
pub(crate) struct Reading {
    pub(crate) text: String,
    pieces: Vec<Piece>,
}

#[derive(Debug, Clone, Copy)]
struct Piece {
    here: usize,
    there: usize,
    copied: bool,
}

impl Reading {
    fn new() -> Self {
        Reading {
            text: String::new(),
            pieces: Vec::new(),
        }
    }

    fn copy(&mut self, from: &str, there: usize) {
        if from.is_empty() {
            return;
        }
        self.pieces.push(Piece {
            here: self.text.len(),
            there,
            copied: true,
        });
        self.text.push_str(from);
    }

    fn space(&mut self, there: usize) {
        self.stand_in(' ', there);
    }

    fn stand_in(&mut self, c: char, there: usize) {
        self.pieces.push(Piece {
            here: self.text.len(),
            there,
            copied: false,
        });
        self.text.push(c);
    }

    fn place(&self, at: usize) -> usize {
        let next = self.pieces.partition_point(|p| p.here <= at);
        let Some(piece) = next.checked_sub(1).and_then(|i| self.pieces.get(i)) else {
            return at;
        };
        if piece.copied {
            piece.there + (at - piece.here)
        } else {
            piece.there
        }
    }

    pub(crate) fn range_in_text(&self, start: usize, end: usize) -> (usize, usize) {
        (self.place(start), self.place(end.saturating_sub(1)) + 1)
    }
}

fn pattern(slot: &OnceLock<Option<Regex>>, source: impl Fn() -> String) -> Option<&Regex> {
    slot.get_or_init(|| Regex::new(&source()).ok()).as_ref()
}

pub(crate) fn after_colours(run: &str) -> &str {
    static COLOURS: OnceLock<Option<Regex>> = OnceLock::new();
    static BREAKS: OnceLock<Option<Regex>> = OnceLock::new();
    let colours = pattern(&COLOURS, || {
        r"^(?:(?:\x1b|\\(?:e|033|x1[bB]|u001[bB]))\[[0-9;]{0,20}[mK])+".to_owned()
    });
    let breaks = pattern(&BREAKS, || r"^(?:\\[nrt])+$".to_owned());
    let end = colours.and_then(|c| c.find(run)).map_or(0, |m| m.end());
    let rest = &run[end..];
    if breaks.is_some_and(|b| b.is_match(rest)) {
        ""
    } else {
        rest
    }
}

pub(crate) fn without_unseen_parts(text: &str) -> Option<Reading> {
    static PARTS: OnceLock<Option<Regex>> = OnceLock::new();
    let parts = pattern(&PARTS, || {
        format!(r"{TERMINAL_CODE}|{WRITTEN_CODE}|{UNSEEN}|{WRITTEN_UNSEEN}|{TYPED_OVER}|\x00")
    })?;
    let nul = |at: Option<usize>| at.and_then(|at| text.as_bytes().get(at)) == Some(&0);
    let shown = |c: Option<char>| c.is_some_and(|c| c.is_ascii() && !c.is_whitespace());
    let mut out = Reading::new();
    let mut from = 0;
    for part in parts.find_iter(text) {
        let (start, end) = (part.start(), part.end());
        let splits_a_word = if part.as_str() == "\0" {
            nul(start.checked_sub(2)) || nul(Some(start + 2))
        } else if part.as_str().starts_with(|c: char| !c.is_ascii()) {
            part.as_str().contains('\u{8}')
                || (shown(text[..start].chars().next_back()) && shown(text[end..].chars().next()))
        } else {
            true
        };
        if !splits_a_word {
            continue;
        }
        out.copy(&text[from..start], from);
        from = end;
    }
    if from == 0 {
        return None;
    }
    out.copy(&text[from..], from);
    Some(out)
}

fn goes_on(line: &str, indent: usize) -> bool {
    let (Some(margin), Some(value)) = (line.get(..indent), line.get(indent..)) else {
        return false;
    };
    margin.bytes().all(|b| b == b' ') && !value.trim().is_empty()
}

pub(crate) fn with_cut_lines_joined(text: &str) -> Option<Reading> {
    let mut at = 0;
    let mut lines = text
        .split_inclusive('\n')
        .map(|line| {
            at += line.len();
            (at - line.len(), line.trim_end_matches(['\r', '\n']))
        })
        .peekable();
    let mut out = Reading::new();
    while let Some((first_at, first)) = lines.next() {
        if first.len() < NARROWEST_SCREEN {
            continue;
        }
        let of_an_error = ERROR_LINES.iter().any(|name| first.starts_with(name));
        let indent = match first.find(" : ") {
            Some(_) if of_an_error => ERROR_INDENT,
            Some(at) => first[..at].chars().count() + " : ".len(),
            None => continue,
        };
        let shown = |line: &str| match line.strip_suffix(' ') {
            Some(cut) if of_an_error => cut.len(),
            _ => line.len(),
        };
        let width = first.chars().count();
        let is_full = |line: &str| {
            let letters = line.chars().count();
            letters == width
                || (letters >= NARROWEST_SCREEN && !(line.is_ascii() && first.is_ascii()))
        };
        let mut joined = false;
        let mut last = (first_at, 0, first);
        while let Some(&(next_at, next)) = lines.peek() {
            let another = of_an_error && next.starts_with("    + ");
            if another || !is_full(last.2) || !goes_on(next, indent) {
                break;
            }
            let (line_at, from, line) = last;
            out.copy(&line[from..shown(line)], line_at + from);
            last = (next_at, indent, next);
            joined = true;
            lines.next();
        }
        if joined {
            let (line_at, from, line) = last;
            out.copy(&line[from..], line_at + from);
            out.stand_in('\n', line_at + line.len() - 1);
        }
    }
    (!out.text.is_empty()).then_some(out)
}

pub(crate) fn with_escapes_as_spaces(text: &str) -> Option<Reading> {
    static EVENTS: OnceLock<Option<Regex>> = OnceLock::new();
    let events = pattern(&EVENTS, || {
        format!(
            "{TERMINAL_CODE}|{WRITTEN_CODE}|{WRITTEN_ESCAPE}|{URL_ESCAPE}|{OTHER_LETTER}{ASCII_LETTER}|{ASCII_LETTER}{OTHER_LETTER}|{AWS_ID_WITH_A_TAIL}|{TOKEN_START}"
        )
    })?;
    let mut out = Reading::new();
    let mut line_start = 0;
    for line in text.split_inclusive('\n') {
        let mut from = 0;
        let mut changed = false;
        for event in events.find_iter(line) {
            let (start, end) = (event.start(), event.end());
            let named = event.as_str();
            let first = named.chars().next().unwrap_or(' ');
            let at = if !named.is_ascii() {
                let after = start + first.len_utf8();
                (after, after)
            } else if first.is_ascii_alphanumeric() {
                let glued = line[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
                if glued && start >= from {
                    out.copy(&line[from..start], line_start + from);
                    out.space(line_start + start);
                    from = start;
                    changed = true;
                }
                if !named.ends_with('_') {
                    continue;
                }
                (end - 1, end - 1)
            } else {
                let before_word = line[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
                if !before_word {
                    continue;
                }
                (start, end)
            };
            if at.0 < from {
                continue;
            }
            out.copy(&line[from..at.0], line_start + from);
            out.space(line_start + at.0);
            from = at.1;
            changed = true;
        }
        if changed {
            out.copy(&line[from..], line_start + from);
            if !line.ends_with('\n') {
                out.space(line_start + line.len().saturating_sub(1));
            }
        }
        line_start += line.len();
    }
    (!out.text.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn red_2_places_in_a_reading_lead_back_to_the_text() {
        let text = "a\u{1b}[32mghp_x\u{1b}[0m b\n\u{e01}ghp_y\nplain\nz\\nghp_w%22AKIAQ";
        for reading in [
            without_unseen_parts(text).unwrap(),
            with_escapes_as_spaces(text).unwrap(),
        ] {
            for token in ["ghp_x", "ghp_y", "ghp_w", "AKIAQ"] {
                let at = reading.text.find(token).unwrap();
                let (start, end) = reading.range_in_text(at, at + token.len());
                assert_eq!(&text[start..end], token);
            }
        }
        let reading = with_escapes_as_spaces(text).unwrap();
        assert!(!reading.text.contains("plain"));
        assert!(reading.text.contains(" ghp_y"));
        for same in [
            "ghp_x",
            "plain text",
            "a\\\\b",
            "100% sure",
            "\u{e01}\u{e02} x",
        ] {
            assert!(with_escapes_as_spaces(same).is_none(), "{same}");
            assert!(without_unseen_parts(same).is_none(), "{same}");
        }
    }

    #[test]
    fn red_2_a_token_split_by_a_colour_is_whole_in_a_reading() {
        let text = "x \u{1b}[01;31m\u{1b}[Kghp_\u{1b}[m\u{1b}[Kabc end";
        let reading = without_unseen_parts(text).unwrap();
        assert_eq!(reading.text, "x ghp_abc end");
        let at = reading.text.find("ghp_abc").unwrap();
        let (start, end) = reading.range_in_text(at, at + "ghp_abc".len());
        assert_eq!(&text[start..end], "ghp_\u{1b}[m\u{1b}[Kabc");
    }

    #[test]
    fn red_2_lines_that_powershell_cut_are_one_line_in_a_reading() {
        let w = "w".repeat(33);
        let text = format!("id   : 7\nnote : {w}\n       {w}\n       end\nlast : 1\n");
        let reading = with_cut_lines_joined(&text).unwrap();
        assert_eq!(reading.text, format!("note : {w}{w}end\n"));
        let at = reading.text.find("end").unwrap();
        let (start, end) = reading.range_in_text(at, at + 3);
        assert_eq!(&text[start..end], "end");
        let thai = "\u{e01}\u{e33}".repeat(18);
        for (text, read) in [
            (
                format!("note : {w}\n        b\n"),
                format!("note : {w} b\n"),
            ),
            (
                format!("note : {thai}\n       {w}{w}\n       c"),
                format!("note : {thai}{w}{w}c\n"),
            ),
            (
                format!("    + FullyQualifiedErrorId : {w} \n   {w}"),
                format!("    + FullyQualifiedErrorId : {w}{w}\n"),
            ),
        ] {
            assert_eq!(with_cut_lines_joined(&text).unwrap().text, read, "{text}");
        }
        for text in [
            format!("note : {w}\n      b\n"),
            format!("note : {w}\n         \n"),
            format!("note : short\n       {w}{w}\n"),
            format!("note = {w}\n       b\n"),
            format!("note : {w}"),
        ] {
            assert!(with_cut_lines_joined(&text).is_none(), "{text}");
        }
    }

    #[test]
    fn red_2_unseen_characters_are_left_out_of_a_reading_but_lists_keep_their_nuls() {
        for (text, read) in [
            ("g\0h\0p\0_\0", "ghp_"),
            ("\0g\0h\0p\0_", "ghp_"),
            ("n\u{8}na\u{8}am\u{8}me\u{8}e", "name"),
            ("_\u{8}n_\u{8}o", "no"),
            ("a\u{200b}b\u{ad}c\u{feff}d\u{2066}e", "abcde"),
            ("a\\u200Bb\\u00adc", "abc"),
            ("a\u{fe0f}\u{34f}b\u{3164}c\u{e0041}d\u{180b}e", "abcde"),
            ("a\\uFE0Fb\\udb40\\udc41c", "abc"),
        ] {
            assert_eq!(without_unseen_parts(text).unwrap().text, read, "{text:?}");
        }
        for text in [
            "TOKEN=one\0PATH=/usr/bin\0LANG=C\0",
            "src/a.rs\0src/b.rs\0",
            "a\\u0041b",
            "\u{feff}first line",
            "done \u{2714}\u{fe0f} and \u{26a0}\u{fe0f}: a warning",
            "\u{1f469}\u{200d}\u{1f4bb} x",
        ] {
            assert!(without_unseen_parts(text).is_none(), "{text:?}");
        }
    }
}
