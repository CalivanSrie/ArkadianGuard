use crate::explorer::{Mark, is_dependency, is_private, short_name};
use crate::languages::{self, Language};
use crate::ops::{ErrorKind, OpError};
use crate::paths::{SafePath, WorkspaceRoot, special_entry};
use crate::secrets::SecretRules;
use crate::text::{Decoded, decode};
use crate::view::{Segment, ViewLimits, file_lines};
use crate::workspace::{ReadError, read_file_bounded};
use serde::Serialize;
use std::time::{Duration, Instant};

pub const MAX_FILES: usize = 20_000;
pub const MAX_RESULTS: usize = 2_000;
pub const MAX_PER_FILE: usize = 200;
pub const MAX_SEARCH_BYTES: u64 = 1024 * 1024;
pub const MAX_QUERY_CHARS: usize = 1_000;
pub const MAX_PREVIEW_CHARS: usize = 240;
pub const SECRET_MARK: &str = "•••";
const TIME_BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize)]
pub struct ProjectFile {
    pub path: String,
    pub name: String,
    pub mark: Mark,
    pub language: Option<Language>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileList {
    pub files: Vec<ProjectFile>,
    pub truncated: bool,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Query {
    pub text: String,
    pub match_case: bool,
    pub whole_word: bool,
    pub regex: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub line: usize,
    pub preview: String,
    pub ranges: Vec<[usize; 2]>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileHits {
    pub path: String,
    pub language: Option<Language>,
    pub hits: Vec<Hit>,
    pub more: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Skipped {
    pub sensitive: usize,
    pub too_large: usize,
    pub binary: usize,
    pub withheld: usize,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResult {
    pub files: Vec<FileHits>,
    pub total_hits: usize,
    pub files_searched: usize,
    pub truncated: bool,
    pub too_many_files: bool,
    pub timed_out: bool,
    pub skipped: Skipped,
}

fn err(kind: ErrorKind, message: impl Into<String>) -> OpError {
    OpError::new(kind, message.into())
}

fn project_paths(root: &WorkspaceRoot, rules: &SecretRules) -> (Vec<SafePath>, bool, usize) {
    let secret_dirs: Vec<String> = rules.secret_dirs().to_vec();
    let dependency_dirs: Vec<String> = rules.dependency_dirs().to_vec();
    let mut builder = ignore::WalkBuilder::new(root.path());
    builder
        .hidden(false)
        .ignore(false)
        .parents(false)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .follow_links(false)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Some(name) = entry.file_name().to_str() else {
                return false;
            };
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if special_entry(&meta).is_some() {
                return false;
            }
            if meta.is_dir() {
                let lower = name.to_ascii_lowercase();
                return lower != ".git"
                    && !secret_dirs.iter().any(|d| d.eq_ignore_ascii_case(&lower))
                    && !dependency_dirs
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&lower));
            }
            true
        });
    let mut paths = Vec::new();
    let mut unreadable = 0;
    let mut truncated = false;
    for item in builder.build() {
        let Ok(entry) = item else {
            unreadable += 1;
            continue;
        };
        if entry.depth() == 0 || !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root.path()) else {
            unreadable += 1;
            continue;
        };
        let Some(rel) = rel.to_str() else {
            unreadable += 1;
            continue;
        };
        let rel = rel.replace('\\', "/");
        let Ok(safe) = SafePath::parse(&rel) else {
            unreadable += 1;
            continue;
        };
        let parts: Vec<&str> = safe.as_str().split('/').collect();
        if parts
            .iter()
            .any(|p| short_name(p) || is_private(rules, p) || is_dependency(rules, p))
        {
            continue;
        }
        if paths.len() >= MAX_FILES {
            truncated = true;
            break;
        }
        paths.push(safe);
    }
    (paths, truncated, unreadable)
}

fn name_of(path: &SafePath) -> String {
    path.as_str()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

pub fn files(root: &WorkspaceRoot, rules: &SecretRules) -> FileList {
    let (paths, truncated, unreadable) = project_paths(root, rules);
    let files = paths
        .iter()
        .map(|path| {
            let name = name_of(path);
            ProjectFile {
                path: path.as_str().to_owned(),
                mark: if rules.classify_name(&name).is_some() {
                    Mark::Sensitive
                } else {
                    Mark::Plain
                },
                language: languages::of(&name),
                name,
            }
        })
        .collect();
    FileList {
        files,
        truncated,
        unreadable,
    }
}

pub fn compile(query: &Query) -> Result<regex::Regex, OpError> {
    if query.text.is_empty() {
        return Err(err(ErrorKind::Input, "type something to search for"));
    }
    if query.text.chars().count() > MAX_QUERY_CHARS {
        return Err(err(
            ErrorKind::Input,
            format!("the search text is longer than {MAX_QUERY_CHARS} characters"),
        ));
    }
    let body = if query.regex {
        query.text.clone()
    } else {
        regex::escape(&query.text)
    };
    let pattern = if query.whole_word {
        format!(r"\b(?:{body})\b")
    } else {
        body
    };
    regex::RegexBuilder::new(&pattern)
        .case_insensitive(!query.match_case)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 22)
        .build()
        .map_err(|e| err(ErrorKind::Input, format!("not a valid pattern: {e}")))
}

pub fn masked_line(segments: &[Segment]) -> String {
    segments
        .iter()
        .map(|seg| match seg {
            Segment::Text { text } => text.as_str(),
            Segment::Secret { .. } => SECRET_MARK,
            Segment::Hidden { code } => code.as_str(),
        })
        .collect()
}

fn hit(line: usize, masked: &str, re: &regex::Regex) -> Option<Hit> {
    let byte_ranges: Vec<(usize, usize)> = re
        .find_iter(masked)
        .filter(|m| !m.is_empty())
        .map(|m| (m.start(), m.end()))
        .collect();
    let first = *byte_ranges.first()?;
    let char_at = |byte: usize| masked[..byte].chars().count();
    let total = masked.chars().count();
    let start = char_at(first.0)
        .saturating_sub(40)
        .min(total.saturating_sub(MAX_PREVIEW_CHARS));
    let start = if total <= MAX_PREVIEW_CHARS { 0 } else { start };
    let end = (start + MAX_PREVIEW_CHARS).min(total);
    let preview: String = masked.chars().skip(start).take(end - start).collect();
    let ranges = byte_ranges
        .iter()
        .map(|(s, e)| [char_at(*s), char_at(*e)])
        .filter(|[s, e]| *s >= start && *e <= end)
        .map(|[s, e]| [s - start, e - start])
        .collect();
    Some(Hit {
        line,
        preview,
        ranges,
    })
}

pub fn search(
    root: &WorkspaceRoot,
    rules: &SecretRules,
    query: &Query,
) -> Result<SearchResult, OpError> {
    let re = compile(query)?;
    let started = Instant::now();
    let (paths, too_many_files, unreadable) = project_paths(root, rules);
    let mut result = SearchResult {
        files: Vec::new(),
        total_hits: 0,
        files_searched: 0,
        truncated: false,
        too_many_files,
        timed_out: false,
        skipped: Skipped {
            unreadable,
            ..Skipped::default()
        },
    };
    let limits = ViewLimits {
        lines_per_file: 1_000_000,
        lines_total: 1_000_000,
        chars_per_line: 2_000,
        chars_total: usize::try_from(MAX_SEARCH_BYTES).unwrap_or(usize::MAX) * 2,
    };
    for path in &paths {
        if started.elapsed() > TIME_BUDGET {
            result.timed_out = true;
            break;
        }
        if result.total_hits >= MAX_RESULTS {
            result.truncated = true;
            break;
        }
        if rules.classify_name(&name_of(path)).is_some() {
            result.skipped.sensitive += 1;
            continue;
        }
        let bytes = match read_file_bounded(root, path, MAX_SEARCH_BYTES) {
            Ok(b) => b,
            Err(ReadError::TooLarge { .. }) => {
                result.skipped.too_large += 1;
                continue;
            }
            Err(_) => {
                result.skipped.unreadable += 1;
                continue;
            }
        };
        let text = match decode(&bytes) {
            Decoded::Text { text, .. } => text,
            Decoded::Binary | Decoded::InvalidEncoding => {
                result.skipped.binary += 1;
                continue;
            }
        };
        let lines = file_lines(&text, rules, limits);
        if lines.withheld {
            result.skipped.withheld += 1;
            continue;
        }
        result.files_searched += 1;
        let mut found = FileHits {
            path: path.as_str().to_owned(),
            language: languages::of(&name_of(path)),
            hits: Vec::new(),
            more: false,
        };
        for (i, line) in lines.lines.iter().enumerate() {
            let Some(h) = hit(i + 1, &masked_line(&line.segments), &re) else {
                continue;
            };
            if found.hits.len() >= MAX_PER_FILE || result.total_hits >= MAX_RESULTS {
                found.more = true;
                result.truncated |= result.total_hits >= MAX_RESULTS;
                break;
            }
            result.total_hits += 1;
            found.hits.push(h);
        }
        if !found.hits.is_empty() {
            result.files.push(found);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn rules() -> &'static SecretRules {
        SecretRules::builtin().unwrap()
    }

    fn query(text: &str) -> Query {
        Query {
            text: text.to_owned(),
            ..Query::default()
        }
    }

    fn project() -> (crate::ops::tests::Setup, std::path::PathBuf) {
        let s = crate::ops::tests::setup();
        let ws = s.ws.path().to_path_buf();
        for entry in fs::read_dir(&ws).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                fs::remove_dir_all(p).unwrap();
            } else {
                fs::remove_file(p).unwrap();
            }
        }
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::create_dir_all(ws.join("build")).unwrap();
        fs::write(
            ws.join("src/app.py"),
            "import os\nTOKEN = 'ghp_ARKGUARDFAKE000000000000000000000000'\nprint('hello world')\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "fn hello() {}\nfn Hello_There() {}\n",
        )
        .unwrap();
        fs::write(ws.join(".env"), "API=hello\n").unwrap();
        fs::write(ws.join("node_modules/pkg/index.js"), "hello\n").unwrap();
        fs::write(ws.join(".git/config"), "hello\n").unwrap();
        fs::write(ws.join("build/out.txt"), "hello\n").unwrap();
        fs::write(ws.join(".gitignore"), "build/\n").unwrap();
        fs::write(
            ws.join("blob.bin"),
            [0u8, 1, 2, b'h', b'e', b'l', b'l', b'o', 0],
        )
        .unwrap();
        (s, ws)
    }

    #[test]
    fn ide_1_quick_open_lists_project_files_but_never_private_dependency_or_ignored_ones() {
        let (s, _) = project();
        let list = files(&s.root, rules());
        let paths: Vec<&str> = list.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"src/app.py"), "{paths:?}");
        assert!(paths.contains(&"src/lib.rs"));
        assert!(paths.contains(&".env"));
        assert!(paths.contains(&".gitignore"));
        for hidden in ["node_modules/pkg/index.js", ".git/config", "build/out.txt"] {
            assert!(
                !paths.contains(&hidden),
                "{hidden} must not be listed: {paths:?}"
            );
        }
        let env = list.files.iter().find(|f| f.path == ".env").unwrap();
        assert_eq!(env.mark, Mark::Sensitive);
        assert!(!list.truncated);
    }

    #[test]
    fn ide_2_search_finds_text_but_never_reads_sensitive_private_dependency_or_binary_files() {
        let (s, _) = project();
        let found = search(&s.root, rules(), &query("hello")).unwrap();
        let paths: Vec<&str> = found.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["src/app.py", "src/lib.rs"], "{found:?}");
        assert_eq!(found.total_hits, 3);
        assert_eq!(found.skipped.sensitive, 1);
        assert_eq!(found.skipped.binary, 1);
        let lib = &found.files[1];
        assert_eq!(lib.hits[0].line, 1);
        assert_eq!(lib.hits[0].preview, "fn hello() {}");
        assert_eq!(lib.hits[0].ranges, vec![[3, 8]]);
        let exact = search(
            &s.root,
            rules(),
            &Query {
                match_case: true,
                ..query("Hello")
            },
        )
        .unwrap();
        assert_eq!(exact.total_hits, 1);
        let word = search(
            &s.root,
            rules(),
            &Query {
                whole_word: true,
                ..query("hello")
            },
        )
        .unwrap();
        assert_eq!(word.total_hits, 2, "{word:?}");
        let re = search(
            &s.root,
            rules(),
            &Query {
                regex: true,
                ..query(r"fn \w+\(")
            },
        )
        .unwrap();
        assert_eq!(re.total_hits, 2);
    }

    #[test]
    fn ide_2_search_never_shows_or_reveals_a_secret_value() {
        let (s, _) = project();
        for probe in ["ghp_ARKGUARDFAKE", "ARKGUARDFAKE000", "FAKE0000", "ghp_"] {
            let found = search(&s.root, rules(), &query(probe)).unwrap();
            assert_eq!(
                found.total_hits, 0,
                "{probe} must not match inside a hidden secret: {found:?}"
            );
        }
        let found = search(&s.root, rules(), &query("TOKEN")).unwrap();
        assert_eq!(found.total_hits, 1);
        let preview = &found.files[0].hits[0].preview;
        assert!(preview.contains(SECRET_MARK), "{preview}");
        assert!(!preview.contains("ARKGUARDFAKE"), "{preview}");
    }

    fn summary(found: &SearchResult) -> String {
        format!(
            "{:?}|{}|{}|{}|{}|{:?}",
            found.files,
            found.total_hits,
            found.files_searched,
            found.truncated,
            found.timed_out,
            found.skipped
        )
    }

    #[test]
    fn ide_2_withheld_count_and_results_do_not_depend_on_raw_secret_content() {
        let (s, ws) = project();
        let mut noisy = "AKIAARKGUARDFAKE0001\n".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        noisy.push_str("token = ghp_ARKGUARDFAKE000000000000000000000000\n");
        fs::write(ws.join("src/noisy.txt"), noisy).unwrap();
        let pairs = [
            ("ghp_ARKGUARDFAKE0", "ghp_ZZZZZZZZZZZZZ0"),
            ("AKIAARKGUARDFAKE", "AKIAZZZZZZZZZZZZ"),
            ("ARKGUARDFAKE000000", "ZZZZZZZZZZZZ000000"),
        ];
        for (secret_prefix, other) in pairs {
            let hit = search(&s.root, rules(), &query(secret_prefix)).unwrap();
            let miss = search(&s.root, rules(), &query(other)).unwrap();
            assert_eq!(summary(&hit), summary(&miss), "{secret_prefix} vs {other}");
            assert_eq!(hit.skipped.withheld, 1, "{hit:?}");
            assert_eq!(hit.total_hits, 0, "{hit:?}");
        }
        let unrelated = search(&s.root, rules(), &query("no-such-text-anywhere")).unwrap();
        assert_eq!(unrelated.skipped.withheld, 1, "{unrelated:?}");
    }

    #[test]
    fn ide_2_withheld_file_is_counted_once_and_never_searched() {
        let (s, ws) = project();
        let noisy =
            "AKIAARKGUARDFAKE0001 hello\n".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        fs::write(ws.join("src/noisy.txt"), noisy).unwrap();
        let found = search(&s.root, rules(), &query("hello")).unwrap();
        assert_eq!(found.skipped.withheld, 1, "{found:?}");
        assert!(found.files.iter().all(|f| f.path != "src/noisy.txt"));
        assert_eq!(found.total_hits, 3);
    }

    #[test]
    fn ide_2_a_bad_or_empty_pattern_is_refused_not_guessed() {
        let (s, _) = project();
        for bad in [
            Query {
                regex: true,
                ..query("(")
            },
            query(""),
        ] {
            assert_eq!(
                search(&s.root, rules(), &bad).unwrap_err().kind,
                ErrorKind::Input
            );
        }
        let long = "a".repeat(MAX_QUERY_CHARS + 1);
        assert_eq!(
            search(&s.root, rules(), &query(&long)).unwrap_err().kind,
            ErrorKind::Input
        );
    }

    #[test]
    fn ide_2_long_lines_are_cut_around_the_match() {
        let masked = format!("{}needle{}", "x".repeat(500), "y".repeat(500));
        let re = compile(&query("needle")).unwrap();
        let h = hit(7, &masked, &re).unwrap();
        assert_eq!(h.preview.chars().count(), MAX_PREVIEW_CHARS);
        let [a, b] = h.ranges[0];
        let shown: String = h.preview.chars().skip(a).take(b - a).collect();
        assert_eq!(shown, "needle");
    }
}
