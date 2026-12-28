use crate::appdirs::AppDirs;
use crate::digest::sha256_hex;
use crate::fsutil::write_new;
use crate::log_anchor;
use crate::logs::{self, AuditRecord, ChainKind, check_entry};
use crate::ops::{Env, ErrorKind, OpError, audit_before_write};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

const MANIFEST: &str = "manifest.json";
const READABLE: &str = "readable.csv";
const FORMAT: u32 = 1;
const LIMIT: &str = "shows that the lines match this manifest and each other. Whoever remakes both files can pass this check: to \
                     prove the origin, run arkguard log verify-export <folder> --here on the machine they came from";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    pub kind: ChainKind,
    pub since: Option<String>,
    pub csv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchored {
    pub seq: u64,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub log: String,
    pub since: Option<String>,
    pub entries: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub first_hash: String,
    pub last_hash: String,
    pub file: String,
    pub file_sha256: String,
    pub anchors: Vec<Anchored>,
    pub warnings: Vec<String>,
    pub limit: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportPlan {
    pub plan_id: String,
    pub manifest: Manifest,
    pub csv: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogExported {
    pub folder: String,
    pub files: Vec<String>,
    pub entries: u64,
    pub file_sha256: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportCheck {
    pub ok: bool,
    pub problems: Vec<String>,
    pub entries: u64,
    pub anchors_matched: u64,
    pub here_matched: Option<u64>,
    pub warnings: Vec<String>,
    pub limit: String,
}

fn since_is_valid(since: &str) -> bool {
    let number = |range: std::ops::Range<usize>| since.get(range)?.parse::<u32>().ok();
    let bytes = since.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                *b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        && number(5..7).is_some_and(|m| (1..=12).contains(&m))
        && number(8..10).is_some_and(|d| (1..=31).contains(&d))
}

pub fn kind_of(name: &str) -> Option<ChainKind> {
    match name {
        "audit" => Some(ChainKind::Audit),
        "security" => Some(ChainKind::Security),
        "agent" => Some(ChainKind::Agent),
        _ => None,
    }
}

struct Built {
    plan: ExportPlan,
    text: String,
    csv: Option<String>,
}

fn build(env: &Env, request: &ExportRequest) -> Result<Built, OpError> {
    if let Some(since) = &request.since
        && !since_is_valid(since)
    {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("--since {since:?}: write the day as YYYY-MM-DD"),
        ));
    }
    let report = logs::verify(&env.dirs, request.kind)?;
    let mut warnings = Vec::new();
    if let Some(b) = &report.broken {
        if b.by_anchor {
            warnings.push(format!("{} line {}: {}", b.file, b.line, b.reason));
        } else {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!(
                    "the log is damaged at {} line {} ({}) — not exported · see arkguard log verify",
                    b.file, b.line, b.reason
                ),
            ));
        }
    }
    let mut text = String::new();
    let mut csv = request
        .csv
        .then(|| "seq,date_utc,user,channel,body\r\n".to_owned());
    let (mut entries, mut first, mut last) = (0, None, None);
    let mut expected: Option<(u64, String)> = None;
    for line in logs::chain_lines(&env.dirs, request.kind)? {
        let (seq, hash, _) = check_entry(&line, expected.as_ref()).map_err(|reason| {
            OpError::new(
                ErrorKind::Refused,
                format!("the log changed while exporting ({reason}) — not exported"),
            )
        })?;
        expected = Some((seq, hash.clone()));
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| OpError::new(ErrorKind::Internal, format!("log line: {e}")))?;
        let time = value["time_ms"].as_u64().unwrap_or(0);
        if request
            .since
            .as_ref()
            .is_some_and(|since| logs::day_key(time) < *since)
        {
            continue;
        }
        if let Some(csv) = &mut csv {
            let row = [
                seq.to_string(),
                logs::day_key(time),
                value["user"].as_str().unwrap_or_default().to_owned(),
                value["channel"].as_str().unwrap_or_default().to_owned(),
                value["body"].to_string(),
            ];
            let cells: Vec<String> = row.iter().map(|cell| csv_cell(cell)).collect();
            csv.push_str(&cells.join(","));
            csv.push_str("\r\n");
        }
        text.push_str(&line);
        text.push('\n');
        entries += 1;
        first.get_or_insert((seq, hash.clone()));
        last = Some((seq, hash));
    }
    let (Some((first_seq, first_hash)), Some((last_seq, last_hash))) = (first, last) else {
        return Err(OpError::new(
            ErrorKind::Input,
            "nothing to export: no entries in that range",
        ));
    };
    let read = log_anchor::read(&env.dirs, request.kind);
    if let Err(e) = &read {
        warnings.push(format!("the anchors could not be read: {e}"));
    }
    let mut anchors: Vec<Anchored> = read
        .unwrap_or_default()
        .by_seq
        .into_iter()
        .filter(|(seq, _)| (first_seq..=last_seq).contains(seq))
        .flat_map(|(seq, hashes)| hashes.into_iter().map(move |hash| Anchored { seq, hash }))
        .collect();
    anchors.sort_by(|a, b| (a.seq, &a.hash).cmp(&(b.seq, &b.hash)));
    let manifest = Manifest {
        format: FORMAT,
        log: request.kind.prefix().to_owned(),
        since: request.since.clone(),
        entries,
        first_seq,
        last_seq,
        first_hash,
        last_hash,
        file: format!("{}.jsonl", request.kind.prefix()),
        file_sha256: sha256_hex(text.as_bytes()),
        anchors,
        warnings,
        limit: LIMIT.to_owned(),
    };
    let plan_id = sha256_hex(
        format!(
            "{}\n{:?}\n{}\n{}",
            manifest.log, manifest.since, manifest.file_sha256, request.csv
        )
        .as_bytes(),
    )[..16]
        .to_owned();
    Ok(Built {
        plan: ExportPlan {
            plan_id,
            manifest,
            csv: request.csv,
        },
        text,
        csv,
    })
}

fn csv_cell(cell: &str) -> String {
    let guarded = if cell.starts_with([
        '=', '+', '-', '@', '\t', '\r', '\n', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
    ]) {
        format!("'{cell}")
    } else {
        cell.to_owned()
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

pub fn plan(env: &Env, request: &ExportRequest) -> Result<ExportPlan, OpError> {
    build(env, request).map(|b| b.plan)
}

pub fn export(
    env: &Env,
    request: &ExportRequest,
    out: &Path,
    confirm: &str,
) -> Result<LogExported, OpError> {
    let mut built = build(env, request)?;
    if built.plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            format!(
                "the log changed after the preview (confirmed {confirm} but it is now {}) — look again and confirm once more",
                built.plan.plan_id
            ),
        ));
    }
    let shown = crate::appdirs::display_path(out);
    let storage =
        |e: std::io::Error| OpError::new(ErrorKind::Storage, format!("cannot write {shown}: {e}"));
    if let Ok(meta) = std::fs::symlink_metadata(out)
        && crate::paths::special_entry(&meta).is_some()
    {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!("{shown} is a link — choose a plain new folder"),
        ));
    }
    let exists = match std::fs::read_dir(out) {
        Ok(mut items) => {
            if items.next().is_some() {
                return Err(OpError::new(
                    ErrorKind::Refused,
                    format!("{shown} is not empty — choose a new folder"),
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(storage(e)),
    };
    logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "log-exported".to_owned(),
            target: Some(shown.clone()),
            input_hash: Some(built.plan.manifest.file_sha256.clone()),
            result: "writing".to_owned(),
            detail: Some(format!(
                "{} · {} entries · since {}",
                built.plan.manifest.log,
                built.plan.manifest.entries,
                built.plan.manifest.since.as_deref().unwrap_or("the start")
            )),
            ..AuditRecord::default()
        },
    )
    .map_err(audit_before_write)?;
    let manifest = &mut built.plan.manifest;
    if !manifest.anchors.iter().any(|a| a.seq == manifest.last_seq) {
        match log_anchor::write(
            &env.dirs,
            request.kind,
            manifest.last_seq,
            &manifest.last_hash,
        ) {
            Ok(()) => manifest.anchors.push(Anchored {
                seq: manifest.last_seq,
                hash: manifest.last_hash.clone(),
            }),
            Err(e) => manifest
                .warnings
                .push(format!("the last entry could not be anchored: {e}")),
        }
    }
    let body = serde_json::to_string_pretty(&*manifest)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    if !exists {
        std::fs::create_dir_all(out).map_err(storage)?;
    }
    let mut parts = vec![
        (manifest.file.clone(), built.text.as_bytes()),
        (MANIFEST.to_owned(), body.as_bytes()),
    ];
    if let Some(csv) = &built.csv {
        parts.push((READABLE.to_owned(), csv.as_bytes()));
    }
    for (index, (name, bytes)) in parts.iter().enumerate() {
        if let Err(e) = write_new(&out.join(name), bytes) {
            for (written, _) in &parts[..index] {
                let _ = std::fs::remove_file(out.join(written));
            }
            return Err(storage(e));
        }
    }
    Ok(LogExported {
        folder: shown.clone(),
        files: parts.iter().map(|(name, _)| name.clone()).collect(),
        entries: manifest.entries,
        file_sha256: manifest.file_sha256.clone(),
        warnings: manifest.warnings.clone(),
    })
}

pub fn verify_export(folder: &Path, here: Option<&AppDirs>) -> Result<ExportCheck, OpError> {
    let read = |name: &str| {
        std::fs::read(folder.join(name)).map_err(|e| {
            OpError::new(
                ErrorKind::Input,
                format!("cannot read {name} in the folder: {e}"),
            )
        })
    };
    let raw = read(MANIFEST)?;
    let bad = |e: serde_json::Error| {
        OpError::new(ErrorKind::Input, format!("{MANIFEST} cannot be read: {e}"))
    };
    let value: Value = serde_json::from_slice(&raw).map_err(bad)?;
    if value["format"].as_u64() != Some(u64::from(FORMAT)) {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("{MANIFEST}: unknown format {}", value["format"]),
        ));
    }
    let manifest: Manifest = serde_json::from_value(value).map_err(bad)?;
    if manifest.file.contains(['/', '\\', ':']) || manifest.file.contains("..") {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("{MANIFEST} names a file outside the folder"),
        ));
    }
    let bytes = read(&manifest.file)?;
    let mut problems = Vec::new();
    if sha256_hex(&bytes) != manifest.file_sha256 {
        problems.push(format!(
            "{} does not match the manifest's SHA-256",
            manifest.file
        ));
    }
    let kind = kind_of(&manifest.log);
    if kind.is_none() || manifest.file != format!("{}.jsonl", manifest.log) {
        problems.push(format!(
            "the manifest's log {:?} does not fit",
            manifest.log
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut by_seq: HashMap<u64, Vec<&str>> = HashMap::new();
    for anchor in &manifest.anchors {
        by_seq.entry(anchor.seq).or_default().push(&anchor.hash);
    }
    let local = match (here, kind) {
        (Some(dirs), Some(kind)) => Some(log_anchor::read(dirs, kind).map_err(|e| {
            OpError::new(
                ErrorKind::Storage,
                format!("the anchors here cannot be read: {e}"),
            )
        })?),
        _ => None,
    };
    let mut here_matched = local.as_ref().map(|_| 0);
    let (mut entries, mut matched) = (0, 0);
    let mut expected: Option<(u64, String)> = None;
    let mut first: Option<(u64, String)> = None;
    for (index, line) in text.lines().enumerate() {
        match check_entry(line, expected.as_ref()) {
            Ok((seq, hash, _)) => {
                for anchor in by_seq.get(&seq).into_iter().flatten() {
                    if *anchor == hash {
                        matched += 1;
                    } else {
                        problems.push(format!("line {}: differs from its anchor", index + 1));
                    }
                }
                if let (Some(local), Some(count)) = (&local, &mut here_matched) {
                    for anchor in local.by_seq.get(&seq).into_iter().flatten() {
                        if *anchor == hash {
                            *count += 1;
                        } else {
                            problems.push(format!(
                                "line {}: differs from the anchor on this machine",
                                index + 1
                            ));
                        }
                    }
                }
                let day = serde_json::from_str::<Value>(line)
                    .ok()
                    .and_then(|v| v["time_ms"].as_u64())
                    .map(logs::day_key);
                if let (Some(since), Some(day)) = (&manifest.since, day)
                    && day < *since
                {
                    problems.push(format!(
                        "line {}: older than the manifest's since",
                        index + 1
                    ));
                }
                first.get_or_insert((seq, hash.clone()));
                expected = Some((seq, hash));
                entries += 1;
            }
            Err(reason) => {
                problems.push(format!("line {}: {reason}", index + 1));
                break;
            }
        }
    }
    if problems.is_empty() {
        if entries != manifest.entries {
            problems.push(format!(
                "{entries} lines, the manifest says {}",
                manifest.entries
            ));
        }
        if first != Some((manifest.first_seq, manifest.first_hash.clone())) {
            problems.push("the first line is not the one in the manifest".to_owned());
        }
        if expected != Some((manifest.last_seq, manifest.last_hash.clone())) {
            problems.push("the last line is not the one in the manifest".to_owned());
        }
        if manifest
            .anchors
            .iter()
            .any(|a| !(manifest.first_seq..=manifest.last_seq).contains(&a.seq))
        {
            problems.push("an anchor is outside the exported range".to_owned());
        }
    }
    if here_matched == Some(0) {
        problems.push("no line matches an anchor on this machine".to_owned());
    }
    Ok(ExportCheck {
        ok: problems.is_empty(),
        problems,
        entries,
        anchors_matched: matched,
        here_matched,
        warnings: manifest.warnings,
        limit: LIMIT.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dat_1_csv_cells_cannot_become_formulas() {
        assert_eq!(csv_cell("=cmd|x"), "\"'=cmd|x\"");
        assert_eq!(csv_cell("@sum"), "\"'@sum\"");
        assert_eq!(csv_cell("-1"), "\"'-1\"");
        assert_eq!(csv_cell("\n=1"), "\"'\n=1\"");
        assert_eq!(csv_cell("\u{FF1D}1"), "\"'\u{FF1D}1\"");
        assert_eq!(csv_cell("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_cell("plain"), "\"plain\"");
    }

    #[test]
    fn since_needs_a_whole_day() {
        assert!(since_is_valid("2026-10-31"));
        for bad in [
            "2026-10",
            "2026/10/31",
            "yesterday",
            "2026-10-3a",
            "2026-13-99",
            "0000-00-00",
        ] {
            assert!(!since_is_valid(bad), "{bad}");
        }
    }
}
