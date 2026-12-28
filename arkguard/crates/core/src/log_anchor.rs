use crate::appdirs::AppDirs;
use crate::digest::sha256_hex;
use crate::logs::ChainKind;
use std::collections::HashMap;
use std::io::{BufRead, Write};

const SOURCE: &str = "ArkadianGuard";
const HEADER: &str = "arkguard-anchor v1";
const FILE_NAME: &str = "anchors.txt";
pub const EVERY: u64 = 10;
const RETENTION_MARK: &str = " retention";
const LATEST_REMOVED: &str = "latest-removed=";
const BEHIND: &str = " behind=";
const LINE_END: &str = " end";

fn store_id(dirs: &AppDirs) -> String {
    let real = std::fs::canonicalize(&dirs.logs).unwrap_or_else(|_| dirs.logs.clone());
    let path = real.to_string_lossy().to_lowercase();
    sha256_hex(path.as_bytes())[..16].to_owned()
}

pub fn is_due(seq: u64, new_day: bool) -> bool {
    seq == 1 || new_day || seq.is_multiple_of(EVERY)
}

fn line(dirs: &AppDirs, kind: ChainKind, seq: u64, hash: &str) -> String {
    format!(
        "{HEADER} store={} kind={} seq={seq} hash={hash}",
        store_id(dirs),
        kind.prefix()
    )
}

pub fn write(dirs: &AppDirs, kind: ChainKind, seq: u64, hash: &str) -> Result<(), String> {
    std::fs::create_dir_all(&dirs.logs).map_err(|e| e.to_string())?;
    store(dirs, &line(dirs, kind, seq, hash))
}

pub fn write_retention(
    dirs: &AppDirs,
    kind: ChainKind,
    seq: u64,
    hash: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(&dirs.logs).map_err(|e| e.to_string())?;
    let text = format!("{}{RETENTION_MARK}", line(dirs, kind, seq, hash));
    store(dirs, &text)
}

pub fn write_latest_removed(
    dirs: &AppDirs,
    kind: ChainKind,
    stamp_ms: u64,
    behind_ms: u64,
) -> Result<(), String> {
    std::fs::create_dir_all(&dirs.logs).map_err(|e| e.to_string())?;
    let text = format!(
        "{HEADER} store={} kind={} {LATEST_REMOVED}{stamp_ms}{BEHIND}{behind_ms}{LINE_END}",
        store_id(dirs),
        kind.prefix()
    );
    store(dirs, &text)
}

fn parse_latest_removed(rest: &str, whole_entries: bool) -> Option<(u64, u64)> {
    let body = match rest.strip_suffix(LINE_END) {
        Some(body) => body,
        None if whole_entries => rest,
        None => return None,
    };
    let (stamp, behind) = body.split_once(BEHIND)?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(stamp) || !digits(behind) {
        return None;
    }
    Some((stamp.parse().ok()?, behind.parse().ok()?))
}

fn store(dirs: &AppDirs, text: &str) -> Result<(), String> {
    if dirs.os_anchors {
        return arkguard_winsec::event_write(SOURCE, text).map_err(|e| e.to_string());
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dirs.logs.join(FILE_NAME))
        .map_err(|e| e.to_string())?;
    file.write_all(format!("{text}\n").as_bytes())
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Default)]
pub struct Anchors {
    pub by_seq: HashMap<u64, Vec<String>>,
    pub retention: HashMap<u64, Vec<String>>,
    pub latest_removed: u64,
    pub removed_behind: u64,
    pub unreadable_retention: Option<String>,
}

pub fn read(dirs: &AppDirs, kind: ChainKind) -> Result<Anchors, String> {
    let texts = if dirs.os_anchors {
        arkguard_winsec::event_read(SOURCE).map_err(|e| e.to_string())?
    } else {
        match std::fs::File::open(dirs.logs.join(FILE_NAME)) {
            Ok(file) => std::io::BufReader::new(file)
                .lines()
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.to_string()),
        }
    };
    let start = format!(
        "{HEADER} store={} kind={} seq=",
        store_id(dirs),
        kind.prefix()
    );
    let latest = format!(
        "{HEADER} store={} kind={} {LATEST_REMOVED}",
        store_id(dirs),
        kind.prefix()
    );
    let mut anchors = Anchors::default();
    for text in &texts {
        if let Some(rest) = text.strip_prefix(&latest) {
            match parse_latest_removed(rest, dirs.os_anchors) {
                Some((stamp, behind)) => {
                    anchors.latest_removed = anchors.latest_removed.max(stamp);
                    anchors.removed_behind = anchors.removed_behind.max(behind);
                }
                None => {
                    anchors
                        .unreadable_retention
                        .get_or_insert_with(|| text.trim_end().to_owned());
                }
            }
            continue;
        }
        if text.contains(&latest) {
            anchors
                .unreadable_retention
                .get_or_insert_with(|| text.trim_end().to_owned());
            continue;
        }
        if let Some((seq, hash)) = text
            .strip_prefix(&start)
            .and_then(|rest| rest.split_once(" hash="))
            && let Ok(seq) = seq.parse()
        {
            let (map, hash) = match hash.strip_suffix(RETENTION_MARK) {
                Some(hash) => (&mut anchors.retention, hash),
                None => (&mut anchors.by_seq, hash),
            };
            map.entry(seq).or_default().push(hash.to_owned());
        }
    }
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_6_anchors_are_read_by_store_and_log() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (AppDirs::under(a.path()), AppDirs::under(b.path()));
        write(&a, ChainKind::Audit, 1, "aaa").unwrap();
        write(&a, ChainKind::Audit, 1, "bbb").unwrap();
        write(&a, ChainKind::Agent, 2, "ccc").unwrap();
        let audit = read(&a, ChainKind::Audit).unwrap();
        assert_eq!(audit.by_seq[&1], ["aaa", "bbb"]);
        assert_eq!(audit.by_seq.len(), 1);
        assert_eq!(read(&a, ChainKind::Agent).unwrap().by_seq[&2], ["ccc"]);
        assert!(read(&a, ChainKind::Security).unwrap().by_seq.is_empty());
        assert!(read(&b, ChainKind::Audit).unwrap().by_seq.is_empty());
        write_retention(&a, ChainKind::Audit, 7, "ddd").unwrap();
        let audit = read(&a, ChainKind::Audit).unwrap();
        assert_eq!(audit.retention[&7], ["ddd"]);
        assert_eq!(audit.by_seq.len(), 1);

        let foreign = line(&b, ChainKind::Audit, 9, "zzz");
        let file = a.logs.join(FILE_NAME);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("{text}{foreign}\nnonsense\n")).unwrap();
        assert_eq!(read(&a, ChainKind::Audit).unwrap().by_seq.len(), 1);
    }

    #[test]
    fn sbx_11_a_cut_retention_line_is_never_read_as_a_smaller_margin() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        write_latest_removed(&dirs, ChainKind::Agent, 500, 86_400_000).unwrap();
        let whole = read(&dirs, ChainKind::Agent).unwrap();
        assert_eq!(
            (whole.latest_removed, whole.removed_behind),
            (500, 86_400_000)
        );
        assert!(whole.unreadable_retention.is_none());
        let file = dirs.logs.join(FILE_NAME);
        let text = std::fs::read_to_string(&file).unwrap();
        let cut = text
            .trim_end()
            .strip_suffix(" behind=86400000 end")
            .unwrap();
        std::fs::write(&file, format!("{text}{cut} behind=86\n")).unwrap();
        let read_back = read(&dirs, ChainKind::Agent).unwrap();
        assert!(read_back.unreadable_retention.is_some());
        assert_eq!(read_back.removed_behind, 86_400_000);
        assert!(
            read(&dirs, ChainKind::Audit)
                .unwrap()
                .unreadable_retention
                .is_none()
        );
        let fresh = tempfile::tempdir().unwrap();
        let glued = AppDirs::under(fresh.path());
        write(&glued, ChainKind::Agent, 19, "ab").unwrap();
        write_latest_removed(&glued, ChainKind::Agent, 900, 86_400_000).unwrap();
        let glued_file = glued.logs.join(FILE_NAME);
        let text = std::fs::read_to_string(&glued_file).unwrap();
        std::fs::write(&glued_file, text.replacen("hash=ab\n", "hash=ab", 1)).unwrap();
        let read_glued = read(&glued, ChainKind::Agent).unwrap();
        assert!(read_glued.unreadable_retention.is_some());
        assert_eq!(read_glued.removed_behind, 0);

        assert_eq!(parse_latest_removed("9 behind=1 end", false), Some((9, 1)));
        assert_eq!(parse_latest_removed("9 behind=1", true), Some((9, 1)));
        assert_eq!(parse_latest_removed("9 behind=1", false), None);
        for bad in [
            "9",
            "9 behind= end",
            "9 behind=1x end",
            " behind=1 end",
            "9 behind=-1 end",
        ] {
            assert_eq!(parse_latest_removed(bad, true), None, "{bad}");
        }
    }

    #[test]
    fn sbx_11_anchors_that_cannot_be_read_are_an_error() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        std::fs::create_dir_all(dirs.logs.join(FILE_NAME)).unwrap();
        assert!(read(&dirs, ChainKind::Agent).is_err());
    }

    #[test]
    fn log_6_due_on_the_first_entry_each_day_and_every_few() {
        assert!(is_due(1, false));
        assert!(is_due(50, true));
        assert!(is_due(EVERY, false));
        assert!(!is_due(EVERY + 1, false));
    }
}
