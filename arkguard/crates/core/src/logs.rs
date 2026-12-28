use crate::appdirs::{AppDirs, display_path};
use crate::digest::{is_sha256_hex, sha256_hex};
use crate::findings::SECURITY_EVENTS;
use crate::fsutil::{
    StampTrust, TRUSTED_TIME_FLOOR_MS, age_point, clock_is_plausible, now_unix_ms, stamp_trust,
    write_atomic,
};
use crate::policy::{LoadedPolicy, Policy, PolicyChange, diff};
use crate::redact::{Numbering, redact_scan};
use crate::secrets::SecretRules;
use crate::verdict::Verdict;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const GENESIS: &str = "genesis";
const LOCK_WAIT: Duration = Duration::from_millis(20);
const LOCK_TRIES: u32 = 500;
const AGENT_LOCK_TRIES: u32 = 25;
const MAX_TEXT_CHARS: usize = 8_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    Cli,
    Gui,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Channel::Cli => "cli",
            Channel::Gui => "gui",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChainKind {
    Audit,
    Security,
    Agent,
}

impl ChainKind {
    pub fn prefix(self) -> &'static str {
        match self {
            ChainKind::Audit => "audit",
            ChainKind::Security => "security",
            ChainKind::Agent => "agent",
        }
    }

    fn file_key(self, time_ms: u64) -> String {
        match self {
            ChainKind::Agent => day_key(time_ms),
            ChainKind::Audit | ChainKind::Security => month_key(time_ms),
        }
    }

    fn valid_key(self, key: &str) -> bool {
        let digits_at = |key: &str, dashes: &[usize]| {
            key.bytes().enumerate().all(|(i, b)| {
                if dashes.contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
        };
        match self {
            ChainKind::Agent => key.len() == 10 && digits_at(key, &[4, 7]),
            ChainKind::Audit | ChainKind::Security => key.len() == 7 && digits_at(key, &[4]),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    pub workspace_id: String,
    pub agent: String,
    pub event: String,
    pub tool: String,
    pub decision: Option<String>,
    pub rule: Option<String>,
    pub what: String,
    pub redacted: Vec<String>,
    #[serde(default)]
    pub call: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub lowered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub action: String,
    pub target: Option<String>,
    pub input_hash: Option<String>,
    pub policy_hash: Option<String>,
    pub rules: Vec<String>,
    pub result: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityRecord {
    pub event: String,
    pub reason: String,
    pub check: Option<String>,
    pub rule: Option<String>,
    pub path: Option<String>,
    pub change_set_id: Option<String>,
    pub policy_hash: Option<String>,
}

#[derive(Debug)]
pub enum LogError {
    Io(io::Error),
    UnknownEvent(String),
    Busy,
    Encode(String),
    PartlyRemoved {
        removed: Vec<String>,
        error: Box<LogError>,
    },
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Io(e) => write!(f, "cannot write the log: {e}"),
            LogError::UnknownEvent(e) => write!(f, "security event id {e:?} is not in the list"),
            LogError::Busy => write!(f, "the log is being written by another process — try again"),
            LogError::Encode(e) => write!(f, "cannot turn the log into JSON: {e}"),
            LogError::PartlyRemoved { removed, error } => write!(
                f,
                "{error} · {} old log file(s) were already removed before it: {}",
                removed.len(),
                removed.join(", ")
            ),
        }
    }
}

impl std::error::Error for LogError {}

impl From<io::Error> for LogError {
    fn from(e: io::Error) -> Self {
        LogError::Io(e)
    }
}

pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*key).clone()).to_string());
                out.push(':');
                if let Some(v) = map.get(*key) {
                    write_canonical(v, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

pub fn month_key(time_ms: u64) -> String {
    let days = i64::try_from(time_ms / 86_400_000).unwrap_or(i64::MAX / 2);
    let (y, m, _) = civil_from_days(days);
    format!("{y:04}-{m:02}")
}

pub fn day_key(time_ms: u64) -> String {
    let days = i64::try_from(time_ms / 86_400_000).unwrap_or(i64::MAX / 2);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn current_user() -> String {
    let named = if cfg!(unix) {
        arkguard_winsec::account_name()
            .or_else(|_| arkguard_winsec::user_sid())
            .ok()
    } else {
        std::env::var("USERNAME").ok()
    };
    named
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "(unknown)".to_owned())
}

pub(crate) struct FileLock {
    _file: std::fs::File,
}

impl FileLock {
    pub(crate) fn acquire(path: PathBuf) -> Result<FileLock, LogError> {
        Self::acquire_within(path, LOCK_TRIES)
    }

    fn acquire_within(path: PathBuf, tries: u32) -> Result<FileLock, LogError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(LogError::Io)?;
        for _ in 0..tries {
            match file.try_lock() {
                Ok(()) => return Ok(FileLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_WAIT),
                Err(std::fs::TryLockError::Error(e)) => return Err(LogError::Io(e)),
            }
        }
        Err(LogError::Busy)
    }
}

fn chain_files(dir: &Path, kind: ChainKind) -> io::Result<Vec<PathBuf>> {
    let prefix = format!("{}-", kind.prefix());
    let mut files = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let key = name
                    .strip_prefix(&prefix)
                    .and_then(|r| r.strip_suffix(".jsonl"));
                let valid = key.is_some_and(|k| kind.valid_key(k));
                if valid {
                    files.push(entry.path());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    files.sort();
    Ok(files)
}

fn last_line(path: &Path) -> io::Result<Option<String>> {
    let file = std::fs::File::open(path)?;
    let mut last = None;
    for line in io::BufReader::new(file).lines() {
        let line = line?;
        if !line.trim().is_empty() {
            last = Some(line);
        }
    }
    Ok(last)
}

fn entry_times(path: &Path) -> io::Result<Vec<u64>> {
    let bytes = std::fs::read(path)?;
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let value: Value = serde_json::from_slice(line).ok()?;
            value.get("seq").and_then(Value::as_u64)?;
            value.get("hash").and_then(Value::as_str)?;
            value.get("time_ms").and_then(Value::as_u64)
        })
        .collect())
}

fn last_entry(path: &Path) -> io::Result<Option<(u64, String, u64)>> {
    let bytes = std::fs::read(path)?;
    Ok(bytes.rsplit(|b| *b == b'\n').find_map(|line| {
        let value: Value = serde_json::from_slice(line).ok()?;
        let seq = value.get("seq").and_then(Value::as_u64)?;
        let hash = value.get("hash").and_then(Value::as_str)?;
        let time = value.get("time_ms").and_then(Value::as_u64).unwrap_or(0);
        (seq < u64::MAX && is_sha256_hex(hash)).then(|| (seq, hash.to_owned(), time))
    }))
}

fn chain_tail(dir: &Path, kind: ChainKind) -> Result<(u64, String, u64, String), LogError> {
    for file in chain_files(dir, kind)?.iter().rev() {
        if let Some((seq, hash, time)) = last_entry(file)? {
            let name = file.file_name().map(|n| n.to_string_lossy().to_string());
            let key = name
                .as_deref()
                .and_then(|n| n.strip_prefix(kind.prefix()))
                .and_then(|n| n.strip_prefix('-'))
                .and_then(|n| n.strip_suffix(".jsonl"))
                .unwrap_or_default()
                .to_owned();
            return Ok((seq, hash, time, key));
        }
    }
    Ok((0, GENESIS.to_owned(), 0, String::new()))
}

fn append_chain(
    dirs: &AppDirs,
    kind: ChainKind,
    channel: Channel,
    body: Value,
    time_ms: u64,
) -> Result<String, LogError> {
    let (hash, set_aside) = append_locked(dirs, kind, channel, body, time_ms)?;
    if let Some(tail_bytes) = set_aside {
        let _ = security(
            dirs,
            channel,
            &SecurityRecord {
                event: "log-tail-set-aside".to_owned(),
                reason: format!(
                    "the end of the {} log was not a whole entry — {tail_bytes} bytes kept in {}.torn",
                    kind.prefix(),
                    kind.prefix()
                ),
                ..SecurityRecord::default()
            },
        );
    }
    Ok(hash)
}

fn append_locked(
    dirs: &AppDirs,
    kind: ChainKind,
    channel: Channel,
    body: Value,
    time_ms: u64,
) -> Result<(String, Option<usize>), LogError> {
    std::fs::create_dir_all(&dirs.logs)?;
    let lock_path = dirs.logs.join(format!("{}.lock", kind.prefix()));
    let _lock = match kind {
        ChainKind::Agent => FileLock::acquire_within(lock_path, AGENT_LOCK_TRIES)?,
        ChainKind::Audit | ChainKind::Security => FileLock::acquire(lock_path)?,
    };
    let set_aside = repair_torn_end(dirs, kind)?;
    let (seq, prev, last_time, last_key) = chain_tail(&dirs.logs, kind)?;
    let seq = seq
        .checked_add(1)
        .ok_or_else(|| LogError::Encode("the log's entry number is at its limit".to_owned()))?;
    let mut obj = Map::new();
    obj.insert("seq".into(), Value::from(seq));
    obj.insert("time_ms".into(), Value::from(time_ms));
    let user = match kind {
        ChainKind::Agent => "~".to_owned(),
        ChainKind::Audit | ChainKind::Security => current_user(),
    };
    obj.insert("user".into(), Value::from(user));
    obj.insert("channel".into(), Value::from(channel.as_str()));
    obj.insert("body".into(), body);
    obj.insert("prev".into(), Value::from(prev));
    let hash = sha256_hex(canonical_json(&Value::Object(obj.clone())).as_bytes());
    obj.insert("hash".into(), Value::from(hash.clone()));
    let line = canonical_json(&Value::Object(obj));
    let key = kind.file_key(time_ms).max(last_key);
    let path = dirs.logs.join(format!("{}-{key}.jsonl", kind.prefix()));
    let opener = if ends_open(&path)? { "\n" } else { "" };
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{opener}{line}\n").as_bytes())?;
    file.sync_data()?;
    if crate::log_anchor::is_due(seq, day_key(last_time) != day_key(time_ms)) {
        let _ = crate::log_anchor::write(dirs, kind, seq, &hash);
    }
    Ok((hash, set_aside))
}

fn torn_file(dirs: &AppDirs, kind: ChainKind) -> PathBuf {
    dirs.logs.join(format!("{}.torn", kind.prefix()))
}

fn whole_part(tail: &[u8]) -> Option<usize> {
    let padding = |bytes: &[u8]| bytes.iter().all(|b| *b == 0 || b.is_ascii_whitespace());
    if tail.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let mut values = serde_json::Deserializer::from_slice(tail).into_iter::<Value>();
    if let Some(Ok(Value::Object(_))) = values.next() {
        let entry = values.byte_offset();
        return (tail[entry..].contains(&0) && padding(&tail[entry..])).then_some(entry);
    }
    (tail.starts_with(b"{") || padding(tail)).then_some(0)
}

fn repair_torn_end(dirs: &AppDirs, kind: ChainKind) -> Result<Option<usize>, LogError> {
    let mut newest = None;
    for file in chain_files(&dirs.logs, kind)?.into_iter().rev() {
        let bytes = std::fs::read(&file)?;
        if !bytes.iter().all(u8::is_ascii_whitespace) {
            newest = Some((file, bytes));
            break;
        }
    }
    let Some((path, bytes)) = newest else {
        return Ok(None);
    };
    let start = bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |at| at + 1);
    let tail = &bytes[start..];
    let Some(whole) = whole_part(tail) else {
        return Ok(None);
    };
    let keep = torn_file(dirs, kind);
    let mut kept = OpenOptions::new().create(true).append(true).open(keep)?;
    kept.write_all(&tail[whole..])?;
    kept.write_all(b"\n")?;
    kept.sync_data()?;
    let file = OpenOptions::new().write(true).open(&path)?;
    file.set_len((start + whole) as u64)?;
    file.sync_data()?;
    Ok(Some(tail.len() - whole))
}

fn ends_open(path: &Path) -> io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

pub fn audit(dirs: &AppDirs, channel: Channel, record: &AuditRecord) -> Result<String, LogError> {
    let body = serde_json::to_value(record).map_err(|e| LogError::Encode(e.to_string()))?;
    append_chain(dirs, ChainKind::Audit, channel, body, now_unix_ms())
}

pub fn agent(dirs: &AppDirs, record: &AgentRecord) -> Result<String, LogError> {
    let body = serde_json::to_value(record).map_err(|e| LogError::Encode(e.to_string()))?;
    append_chain(dirs, ChainKind::Agent, Channel::Cli, body, now_unix_ms())
}

pub fn prune_agent(dirs: &AppDirs, keep_days: u32, now_ms: u64) -> Result<Vec<String>, LogError> {
    if !clock_is_plausible(now_ms) {
        return Ok(Vec::new());
    }
    let back = u64::from(keep_days.max(1) - 1) * 86_400_000;
    let cutoff = day_key(now_ms.saturating_sub(back));
    let floor = day_key(TRUSTED_TIME_FLOOR_MS);
    let prefix = ChainKind::Agent.prefix().len() + 1;
    let name_of = |file: &PathBuf| {
        file.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    };
    let files = chain_files(&dirs.logs, ChainKind::Agent)?;
    let ahead = day_key(now_ms.saturating_add(86_400_000));
    let clock_moved_back = files.iter().any(|file| {
        let name = name_of(file);
        let day = name.get(prefix..prefix + 10).unwrap_or_default();
        day > ahead.as_str() && std::fs::metadata(file).is_ok_and(|m| m.len() > 0)
    });
    if clock_moved_back {
        return Ok(Vec::new());
    }
    let day_of = |file: &PathBuf| {
        name_of(file)
            .get(prefix..prefix + 10)
            .unwrap_or_default()
            .to_owned()
    };
    if files.first().is_none_or(|f| {
        let d = day_of(f);
        d.as_str() >= cutoff.as_str() && d.as_str() >= floor.as_str()
    }) {
        return Ok(Vec::new());
    }
    let mut written: Vec<(PathBuf, String, Vec<u64>)> = Vec::new();
    for file in files {
        let times = entry_times(&file)?;
        if times.is_empty() && !std::fs::metadata(&file).is_ok_and(|m| m.len() == 0) {
            break;
        }
        let day = day_of(&file);
        written.push((file, day, times));
    }
    let anchors = crate::log_anchor::read(dirs, ChainKind::Agent).map_err(|e| {
        LogError::Encode(format!(
            "the log anchors cannot be read ({e}) — nothing was deleted"
        ))
    })?;
    if let Some(line) = &anchors.unreadable_retention {
        return Err(LogError::Encode(format!(
            "a retention line of the log anchors cannot be read ({line}) — it may hold how far the clock was behind, so nothing was deleted"
        )));
    }
    let first =
        (anchors.latest_removed > 0).then_some((anchors.latest_removed, anchors.removed_behind));
    let trust = stamp_trust(
        first
            .into_iter()
            .chain(
                written
                    .iter()
                    .flat_map(|(_, _, t)| t.iter().map(|&t| (t, 0))),
            )
            .chain([(now_ms, 0)]),
    );
    let trust = &trust[usize::from(first.is_some())..];
    let past = |d: &str| d < cutoff.as_str() && d >= floor.as_str();
    let mut at = 0;
    let own_past: Vec<bool> = written
        .iter()
        .map(|(_, day, times)| {
            let marks = &trust[at..at + times.len()];
            at += times.len();
            let before_name = times
                .last()
                .is_some_and(|t| day_key(t.saturating_add(86_400_000)).as_str() < day.as_str());
            if times.is_empty() || before_name || day.as_str() < floor.as_str() {
                false
            } else {
                times.iter().zip(marks).all(|(&t, &m)| {
                    age_point(t, m).is_some_and(|p| day_key(p).as_str() < cutoff.as_str())
                })
            }
        })
        .collect();
    let newest = written
        .iter()
        .rposition(|(_, _, t)| !t.is_empty())
        .unwrap_or(0);
    let mut old = Vec::new();
    for (i, (file, day, times)) in written.iter().enumerate().take(newest) {
        let goes = if times.is_empty() {
            past(day) || day.as_str() < floor.as_str()
        } else {
            own_past[i..].iter().any(|p| *p)
        };
        if !goes {
            break;
        }
        old.push(file.clone());
    }
    let gone: usize = written
        .iter()
        .take(old.len())
        .map(|(_, _, t)| t.len())
        .sum();
    let latest = written
        .iter()
        .take(old.len())
        .flat_map(|(_, _, t)| t.iter().copied())
        .max()
        .unwrap_or(0);
    let behind = trust[..gone]
        .iter()
        .map(|m| match m {
            StampTrust::Behind { by_ms } => *by_ms,
            _ => 0,
        })
        .max()
        .unwrap_or(0);
    if latest > anchors.latest_removed || behind > anchors.removed_behind {
        crate::log_anchor::write_latest_removed(dirs, ChainKind::Agent, latest, behind)
            .map_err(|e| LogError::Encode(format!("retention anchor not written: {e}")))?;
    }
    remove_files(dirs, ChainKind::Agent, &old)
}

fn remove_files(dirs: &AppDirs, kind: ChainKind, old: &[PathBuf]) -> Result<Vec<String>, LogError> {
    let known = crate::log_anchor::read(dirs, kind).unwrap_or_default();
    let mut removed = Vec::new();
    for file in old {
        if let Err(error) = remove_one(dirs, kind, &known, file) {
            return Err(if removed.is_empty() {
                error
            } else {
                LogError::PartlyRemoved {
                    removed,
                    error: Box::new(error),
                }
            });
        }
        removed.push(
            file.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
        );
    }
    Ok(removed)
}

fn remove_one(
    dirs: &AppDirs,
    kind: ChainKind,
    known: &crate::log_anchor::Anchors,
    file: &Path,
) -> Result<(), LogError> {
    if let Some(line) = last_line(file)? {
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| LogError::Encode(format!("last line of {}: {e}", file.display())))?;
        let (Some(seq), Some(hash)) = (
            value.get("seq").and_then(Value::as_u64),
            value.get("hash").and_then(Value::as_str),
        ) else {
            return Err(LogError::Encode(format!(
                "last line of {} has no seq/hash",
                file.display()
            )));
        };
        let done = known
            .retention
            .get(&seq)
            .is_some_and(|hashes| hashes.iter().any(|h| h == hash));
        if !done {
            crate::log_anchor::write_retention(dirs, kind, seq, hash)
                .map_err(|e| LogError::Encode(format!("retention anchor not written: {e}")))?;
        }
    }
    std::fs::remove_file(file)?;
    Ok(())
}

pub fn security(
    dirs: &AppDirs,
    channel: Channel,
    record: &SecurityRecord,
) -> Result<String, LogError> {
    if !SECURITY_EVENTS.contains(&record.event.as_str()) {
        return Err(LogError::UnknownEvent(record.event.clone()));
    }
    let body = serde_json::to_value(record).map_err(|e| LogError::Encode(e.to_string()))?;
    append_chain(dirs, ChainKind::Security, channel, body, now_unix_ms())
}

pub fn events_from_verdict(verdict: &Verdict) -> Vec<SecurityRecord> {
    let mut out: Vec<SecurityRecord> = verdict
        .reasons
        .iter()
        .filter_map(|r| {
            r.event.as_ref().map(|event| SecurityRecord {
                event: event.clone(),
                reason: r.message.clone(),
                check: r.check.clone(),
                rule: r.rule_id.clone(),
                path: r.path.as_ref().map(|p| p.as_str().to_owned()),
                change_set_id: Some(verdict.change_set_id.clone()),
                policy_hash: Some(verdict.policy_hash.clone()),
            })
        })
        .collect();
    for reduction in &verdict.reductions {
        out.push(SecurityRecord {
            event: "protection-reduced".to_owned(),
            reason: format!(
                "policy layer {:?} sets {} from {} to {}",
                reduction.layer, reduction.key, reduction.from, reduction.to
            ),
            change_set_id: Some(verdict.change_set_id.clone()),
            policy_hash: Some(verdict.policy_hash.clone()),
            ..SecurityRecord::default()
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainBreak {
    pub file: String,
    pub line: usize,
    pub reason: String,
    pub by_anchor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainReport {
    pub kind: ChainKind,
    pub files: usize,
    pub entries: u64,
    pub broken: Option<ChainBreak>,
    pub last_seq: u64,
    pub last_hash: String,
    pub anchors_matched: u64,
    pub anchors_older: u64,
    pub anchored_to: u64,
    pub covered_to: u64,
    pub anchors_expected: u64,
    pub anchors_missing: u64,
    pub anchors_unread: Option<String>,
    pub torn_lines: u64,
}

pub(crate) fn check_entry(
    line: &str,
    expected: Option<&(u64, String)>,
) -> Result<(u64, String, String), &'static str> {
    let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(line) else {
        return Err("cannot read JSON");
    };
    let whole = canonical_json(&Value::Object(obj.clone()));
    let stored = obj.remove("hash");
    let Some(stored) = stored.as_ref().and_then(Value::as_str) else {
        return Err("no hash");
    };
    let actual = sha256_hex(canonical_json(&Value::Object(obj.clone())).as_bytes());
    if actual != stored {
        return Err("hash does not match the content — this line was edited");
    }
    if whole != line {
        return Err("not in the form the log writes — this line was edited");
    }
    let seq = obj.get("seq").and_then(Value::as_u64);
    let prev = obj.get("prev").and_then(Value::as_str);
    if let Some((last_seq, last_hash)) = expected {
        if seq.is_none() || seq != last_seq.checked_add(1) {
            return Err("seq is not continuous — a line is missing or was inserted");
        }
        if prev != Some(last_hash.as_str()) {
            return Err(
                "prev does not match the previous line's hash — a line is missing or was swapped",
            );
        }
    }
    match (seq, prev) {
        (Some(seq), Some(prev)) => Ok((seq, stored.to_owned(), prev.to_owned())),
        (None, _) => Err("no seq"),
        (_, None) => Err("no prev"),
    }
}

pub(crate) fn chain_lines(dirs: &AppDirs, kind: ChainKind) -> Result<Vec<String>, LogError> {
    let mut lines = Vec::new();
    for file in chain_files(&dirs.logs, kind)? {
        for line in io::BufReader::new(std::fs::File::open(file)?).lines() {
            let line = line?;
            if !line.trim().is_empty() {
                lines.push(line);
            }
        }
    }
    Ok(lines)
}

pub fn verify(dirs: &AppDirs, kind: ChainKind) -> Result<ChainReport, LogError> {
    let read = crate::log_anchor::read(dirs, kind);
    let files = chain_files(&dirs.logs, kind)?;
    let mut report = ChainReport {
        kind,
        files: files.len(),
        entries: 0,
        broken: None,
        last_seq: 0,
        last_hash: String::new(),
        anchors_matched: 0,
        anchors_older: 0,
        anchored_to: 0,
        covered_to: 0,
        anchors_expected: 0,
        anchors_missing: 0,
        anchors_unread: None,
        torn_lines: match std::fs::read(torn_file(dirs, kind)) {
            Ok(bytes) => bytes.iter().filter(|b| **b == b'\n').count() as u64,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        },
    };
    let unread = read.as_ref().err().cloned();
    let anchors = read.unwrap_or_default();
    report.anchors_unread = unread;
    report.anchored_to = anchors.by_seq.keys().copied().max().unwrap_or(0);
    let mut expected: Option<(u64, String)> = None;
    let mut last_place = (String::new(), 0);
    let mut first_seq = None;
    for file in &files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let reader = io::BufReader::new(std::fs::File::open(file)?);
        for (index, line) in reader.split(b'\n').enumerate() {
            let fail = |reason: &str, by_anchor: bool| ChainBreak {
                file: name.clone(),
                line: index + 1,
                reason: reason.to_owned(),
                by_anchor,
            };
            let Ok(line) = String::from_utf8(line?) else {
                report.broken = Some(fail("not valid text — this line was cut or edited", false));
                return Ok(report);
            };
            if line.trim().is_empty() {
                continue;
            }
            let (seq, stored, prev) = match check_entry(&line, expected.as_ref()) {
                Ok(entry) => entry,
                Err(reason) => {
                    report.broken = Some(fail(reason, false));
                    return Ok(report);
                }
            };
            if first_seq.is_none() {
                first_seq = Some(seq);
                let starts = if seq == 1 {
                    prev == GENESIS
                } else {
                    report.anchors_unread.is_some()
                        || (kind == ChainKind::Agent
                            && seq.checked_sub(1).is_some_and(|before| {
                                anchors
                                    .retention
                                    .get(&before)
                                    .is_some_and(|hashes| hashes.contains(&prev))
                                    && anchors
                                        .by_seq
                                        .get(&before)
                                        .is_none_or(|hashes| hashes.iter().all(|h| *h == prev))
                            }))
                };
                if !starts {
                    report.broken = Some(fail(
                        "the log does not start at entry 1 and no retention anchor explains it — earlier entries were removed or the log was replaced (or Windows has overwritten that anchor)",
                        true,
                    ));
                    return Ok(report);
                }
            }
            if let Some(hashes) = anchors.by_seq.get(&seq) {
                if hashes.iter().any(|h| *h != stored) {
                    report.broken = Some(fail(
                        "differs from the hash anchored for this entry — the log was rewritten (or a false anchor was added)",
                        true,
                    ));
                    return Ok(report);
                }
                report.anchors_matched += hashes.len() as u64;
                report.covered_to = seq;
            }
            report.entries += 1;
            report.last_seq = seq;
            report.last_hash.clone_from(&stored);
            expected = Some((seq, stored));
            last_place = (name.clone(), index + 1);
        }
    }
    let first_seq = first_seq.unwrap_or(1);
    report.anchors_older = anchors
        .by_seq
        .iter()
        .filter(|&(&seq, _)| seq < first_seq)
        .map(|(_, hashes)| hashes.len() as u64)
        .sum();
    if report.entries > 0 {
        let every = crate::log_anchor::EVERY;
        let mut due: Vec<u64> = (first_seq.div_ceil(every)..=report.last_seq / every)
            .map(|n| n * every)
            .collect();
        if first_seq == 1 {
            due.push(1);
        }
        report.anchors_expected = due.len() as u64;
        report.anchors_missing = due
            .iter()
            .filter(|seq| !anchors.by_seq.contains_key(seq))
            .count() as u64;
    }
    if report.anchored_to > report.last_seq {
        report.broken = Some(ChainBreak {
            file: if last_place.0.is_empty() {
                "(no log file left)".to_owned()
            } else {
                last_place.0
            },
            line: last_place.1,
            reason: format!(
                "the log ends at entry {} but entry {} was anchored — lines were cut from the end, the log files were deleted, or a false anchor was added",
                report.last_seq, report.anchored_to
            ),
            by_anchor: true,
        });
    }
    Ok(report)
}

fn redact_text(text: &str, secrets: &SecretRules) -> String {
    let scan = secrets.scan_prose(text);
    let mut out = redact_scan(text, &scan, &mut Numbering::default()).text;
    if out.chars().count() > MAX_TEXT_CHARS {
        out = out.chars().take(MAX_TEXT_CHARS).collect();
        out.push_str("…(cut)");
    }
    out
}

pub fn record_crash(
    dirs: &AppDirs,
    secrets: &SecretRules,
    text: &str,
) -> Result<PathBuf, LogError> {
    std::fs::create_dir_all(&dirs.logs)?;
    let now = now_unix_ms();
    let path = dirs.logs.join(format!("crash-{}.log", day_key(now)));
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "--- {now} ---\n{}", redact_text(text, secrets))?;
    file.sync_data()?;
    let cutoff = day_key(now.saturating_sub(30 * 86_400_000));
    for entry in std::fs::read_dir(&dirs.logs)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        if let Some(day) = name
            .strip_prefix("crash-")
            .and_then(|r| r.strip_suffix(".log"))
            && day.len() == 10
            && day < cutoff.as_str()
        {
            std::fs::remove_file(dirs.logs.join(&name))?;
        }
    }
    Ok(path)
}

pub fn install_panic_hook(report: fn(&str)) {
    std::panic::set_hook(Box::new(move |info| {
        let text = format!("{info}\n{}", std::backtrace::Backtrace::force_capture());
        let saved = match (AppDirs::from_env(), SecretRules::builtin()) {
            (Ok(dirs), Ok(rules)) => record_crash(&dirs, rules, &text)
                .map(|p| display_path(&p))
                .map_err(|e| e.to_string()),
            _ => Err("cannot find a place for logs".to_owned()),
        };
        report(&crash_message(saved));
    }));
}

pub fn crash_message(saved: Result<String, String>) -> String {
    match saved {
        Ok(path) => format!(
            "ArkadianGuard internal error — a redacted crash log was saved at {path} · send it to the maintainer through diagnostics (arkguard diag or the screen's Settings page)"
        ),
        Err(e) => format!("ArkadianGuard internal error — could not save the crash log: {e}"),
    }
}

pub struct DebugLog {
    path: Option<PathBuf>,
}

impl DebugLog {
    pub fn disabled() -> DebugLog {
        DebugLog { path: None }
    }

    pub fn enable(dirs: &AppDirs) -> Result<DebugLog, LogError> {
        std::fs::create_dir_all(&dirs.logs)?;
        let path = dirs.logs.join(format!("debug-{}.log", std::process::id()));
        OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(DebugLog { path: Some(path) })
    }

    pub fn enabled(&self) -> bool {
        self.path.is_some()
    }

    pub fn write(&self, secrets: &SecretRules, message: &str) -> Result<(), LogError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut file = OpenOptions::new().append(true).open(path)?;
        writeln!(file, "{} {}", now_unix_ms(), redact_text(message, secrets))?;
        Ok(())
    }

    pub fn finish(self) -> Result<(), LogError> {
        if let Some(path) = self.path {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LogError::Io(e)),
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PolicyTrack {
    Baseline,
    Unchanged,
    Changed { changes: Vec<PolicyChange> },
}

pub fn track_policy(
    dirs: &AppDirs,
    loaded: &LoadedPolicy,
    channel: Channel,
) -> Result<PolicyTrack, LogError> {
    let state = dirs.state.join("last-policy.json");
    let previous: Option<Policy> = match std::fs::read(&state) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(policy) => Some(policy),
            Err(e) => {
                audit(
                    dirs,
                    channel,
                    &AuditRecord {
                        action: "policy-state-unreadable".to_owned(),
                        policy_hash: Some(loaded.hash.clone()),
                        result: "baseline-reset".to_owned(),
                        detail: Some(e.to_string()),
                        ..AuditRecord::default()
                    },
                )?;
                None
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(LogError::Io(e)),
    };
    let track = match &previous {
        None => PolicyTrack::Baseline,
        Some(prev) if prev == &loaded.policy => PolicyTrack::Unchanged,
        Some(prev) => PolicyTrack::Changed {
            changes: diff(prev, &loaded.policy),
        },
    };
    match &track {
        PolicyTrack::Unchanged => return Ok(track),
        PolicyTrack::Baseline => {
            audit(
                dirs,
                channel,
                &AuditRecord {
                    action: "policy-baseline".to_owned(),
                    policy_hash: Some(loaded.hash.clone()),
                    result: "recorded".to_owned(),
                    ..AuditRecord::default()
                },
            )?;
        }
        PolicyTrack::Changed { changes } => {
            let detail = changes
                .iter()
                .map(|c| {
                    format!(
                        "{}: {} → {}",
                        c.key,
                        c.before.as_deref().unwrap_or("(none)"),
                        c.after.as_deref().unwrap_or("(none)")
                    )
                })
                .collect::<Vec<_>>()
                .join(" · ");
            let before_hash = previous.as_ref().map(Policy::hash);
            audit(
                dirs,
                channel,
                &AuditRecord {
                    action: "policy-changed".to_owned(),
                    policy_hash: Some(loaded.hash.clone()),
                    result: "detected".to_owned(),
                    detail: Some(format!(
                        "before {} · {detail}",
                        before_hash.as_deref().unwrap_or("(none)")
                    )),
                    ..AuditRecord::default()
                },
            )?;
            security(
                dirs,
                channel,
                &SecurityRecord {
                    event: "policy-changed".to_owned(),
                    reason: format!("policy changed: {} item(s)", changes.len()),
                    policy_hash: Some(loaded.hash.clone()),
                    ..SecurityRecord::default()
                },
            )?;
        }
    }
    let json = serde_json::to_vec(&loaded.policy).map_err(|e| LogError::Encode(e.to_string()))?;
    std::fs::create_dir_all(&dirs.state)?;
    write_atomic(&state, &json)?;
    Ok(track)
}

#[cfg(test)]
mod tests {
    fn chain(n: u64) -> (tempfile::TempDir, AppDirs) {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        for _ in 0..n {
            let body = serde_json::json!({"x": 1});
            append_chain(
                &dirs,
                ChainKind::Audit,
                Channel::Cli,
                body,
                100 * 86_400_000,
            )
            .unwrap();
        }
        (home, dirs)
    }

    fn only_file(dirs: &AppDirs) -> PathBuf {
        chain_files(&dirs.logs, ChainKind::Audit).unwrap().remove(0)
    }

    fn forged(seq: u64, prev: &str) -> String {
        let mut obj = Map::new();
        obj.insert("seq".into(), Value::from(seq));
        obj.insert("time_ms".into(), Value::from(1u64));
        obj.insert("prev".into(), Value::from(prev));
        let hash = sha256_hex(canonical_json(&Value::Object(obj.clone())).as_bytes());
        obj.insert("hash".into(), Value::from(hash));
        canonical_json(&Value::Object(obj))
    }

    #[test]
    fn log_6_a_forged_retention_anchor_does_not_excuse_a_cut() {
        let (_home, dirs) = chain(25);
        let file = only_file(&dirs);
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let (seq, hash, _) = check_entry(lines[19], None).unwrap();
        std::fs::write(&file, format!("{}\n", lines[20..].join("\n"))).unwrap();
        crate::log_anchor::write_retention(&dirs, ChainKind::Audit, seq, &hash).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());

        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        for _ in 0..25 {
            let body = serde_json::json!({"x": 1});
            append_chain(
                &dirs,
                ChainKind::Agent,
                Channel::Cli,
                body,
                100 * 86_400_000,
            )
            .unwrap();
        }
        let file = chain_files(&dirs.logs, ChainKind::Agent).unwrap().remove(0);
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let (seq, hash, _) = check_entry(lines[19], None).unwrap();
        let first = lines[20].replace(&hash, &"f".repeat(64));
        std::fs::write(&file, format!("{first}\n")).unwrap();
        crate::log_anchor::write_retention(&dirs, ChainKind::Agent, seq, &"f".repeat(64)).unwrap();
        assert!(verify(&dirs, ChainKind::Agent).unwrap().broken.is_some());
    }

    #[test]
    fn log_2_an_edited_last_line_stays_reported() {
        let (_home, dirs) = chain(3);
        let file = only_file(&dirs);
        let text = std::fs::read_to_string(&file).unwrap();
        let edited = text.trim_end().replace("\"seq\":3", "\"seq\":3,\"x\":1");
        std::fs::write(&file, &edited).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
        append_chain(
            &dirs,
            ChainKind::Audit,
            Channel::Cli,
            serde_json::json!({"x": 1}),
            100 * 86_400_000,
        )
        .unwrap();
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert!(report.broken.is_some(), "{report:?}");
        assert_eq!(report.torn_lines, 0);
        assert!(!dirs.logs.join("audit.torn").exists());
    }

    fn append_one(dirs: &AppDirs) {
        append_chain(
            dirs,
            ChainKind::Audit,
            Channel::Cli,
            serde_json::json!({"x": 1}),
            100 * 86_400_000,
        )
        .unwrap();
    }

    #[test]
    fn log_2_an_edit_on_an_open_last_line_stays_reported() {
        let edits: [fn(&str) -> String; 3] = [
            |line| line.replace("\"hash\":\"", "\"hash\":\"zz"),
            |line| format!("{line}x"),
            |line| line.replace('{', "<"),
        ];
        for edit in edits {
            let (_home, dirs) = chain(3);
            let file = only_file(&dirs);
            let text = std::fs::read_to_string(&file).unwrap();
            let (rest, last) = text.trim_end().rsplit_once('\n').unwrap();
            std::fs::write(&file, format!("{rest}\n{}", edit(last))).unwrap();
            assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
            append_one(&dirs);
            let report = verify(&dirs, ChainKind::Audit).unwrap();
            assert!(report.broken.is_some(), "{report:?}");
            assert_eq!(report.torn_lines, 0);
            assert!(!dirs.logs.join("audit.torn").exists());
        }
    }

    #[test]
    fn log_2_a_whole_entry_with_padding_stays_in_the_chain() {
        let (_home, dirs) = chain(3);
        let file = only_file(&dirs);
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.pop();
        bytes.extend_from_slice(&[0; 16]);
        std::fs::write(&file, bytes).unwrap();
        append_one(&dirs);
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!((report.broken, report.entries), (None, 4));
        assert_eq!(report.last_seq, 4);
        assert_eq!(report.torn_lines, 1);
        assert_eq!(
            std::fs::read(dirs.logs.join("audit.torn")).unwrap(),
            [&[0u8; 16][..], b"\n"].concat()
        );
    }

    #[test]
    fn log_2_crafted_files_do_not_stop_the_log() {
        let last_seq = format!("{{\"seq\":{},\"hash\":\"{}\"}}", u64::MAX, "a".repeat(64));
        let (_home, dirs) = chain(2);
        let file = only_file(&dirs);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("{text}{last_seq}")).unwrap();
        append_one(&dirs);
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());

        for blank in ["\n", "   ", "\r\n\r\n"] {
            let (_home, dirs) = chain(2);
            let file = only_file(&dirs);
            let text = std::fs::read(&file).unwrap();
            std::fs::write(&file, &text[..text.len() - 40]).unwrap();
            std::fs::write(dirs.logs.join("audit-9999-12.jsonl"), blank).unwrap();
            append_one(&dirs);
            assert_eq!(verify(&dirs, ChainKind::Audit).unwrap().torn_lines, 1);
        }
    }

    #[test]
    fn log_2_an_empty_newest_file_does_not_stop_the_repair() {
        let (_home, dirs) = chain(2);
        let file = only_file(&dirs);
        let text = std::fs::read(&file).unwrap();
        std::fs::write(&file, &text[..text.len() - 40]).unwrap();
        std::fs::write(dirs.logs.join("audit-9999-12.jsonl"), b"").unwrap();
        let before = file.file_name().unwrap().to_string_lossy().to_string();
        assert!(before.as_str() < "audit-9999-12.jsonl", "{before}");
        append_chain(
            &dirs,
            ChainKind::Audit,
            Channel::Cli,
            serde_json::json!({"x": 1}),
            100 * 86_400_000,
        )
        .unwrap();
        assert_eq!(verify(&dirs, ChainKind::Audit).unwrap().torn_lines, 1);
    }

    #[test]
    fn log_2_a_torn_line_is_kept_aside_and_the_log_carries_on() {
        let (_home, dirs) = chain(3);
        let file = only_file(&dirs);
        let text = std::fs::read(&file).unwrap();
        let cut = text.len() - 40;
        std::fs::write(&file, &text[..cut]).unwrap();
        let body = serde_json::json!({"x": 1});
        append_chain(
            &dirs,
            ChainKind::Audit,
            Channel::Cli,
            body,
            100 * 86_400_000,
        )
        .unwrap();
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!(report.torn_lines, 1);
        assert_eq!((report.broken, report.entries), (None, 3));
        let events = std::fs::read_dir(&dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("security-"))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect::<String>();
        assert!(events.contains("log-tail-set-aside"), "{events}");
        let kept = std::fs::read(dirs.logs.join("audit.torn")).unwrap();
        assert!(
            kept.starts_with(
                &text[text[..cut].iter().rposition(|b| *b == b'\n').unwrap() + 1..cut]
            )
        );

        let (_home, dirs) = chain(1);
        let file = only_file(&dirs);
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.extend_from_slice(&[0xE0, 0xB8, b'\n']);
        std::fs::write(&file, bytes).unwrap();
        let broken = verify(&dirs, ChainKind::Audit).unwrap().broken.unwrap();
        assert_eq!(broken.line, 2);
    }

    #[cfg(windows)]
    #[test]
    fn log_8_each_removed_file_leaves_its_anchor_once() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let day = 86_400_000;
        let base = TRUSTED_TIME_FLOOR_MS;
        for at in [100 * day, 101 * day, 102 * day, 300 * day].map(|t| base + t) {
            let body = serde_json::json!({"x": 1});
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, body, at).unwrap();
        }
        let files = chain_files(&dirs.logs, ChainKind::Agent).unwrap();
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&files[1])
                .unwrap()
        };
        assert!(prune_agent(&dirs, 7, base + 300 * day).is_err());
        assert!(prune_agent(&dirs, 7, base + 300 * day).is_err());
        assert!(verify(&dirs, ChainKind::Agent).unwrap().broken.is_none());
        let anchors = crate::log_anchor::read(&dirs, ChainKind::Agent).unwrap();
        assert_eq!(anchors.retention[&2].len(), 1, "{anchors:?}");
        drop(held);
        assert_eq!(prune_agent(&dirs, 7, base + 300 * day).unwrap().len(), 2);
        assert!(verify(&dirs, ChainKind::Agent).unwrap().broken.is_none());
    }

    #[test]
    fn log_6_a_log_must_start_at_one_or_at_a_retention_anchor() {
        let (_home, dirs) = chain(25);
        let file = only_file(&dirs);
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&file, format!("{}\n", lines[20..].join("\n"))).unwrap();
        let cut = verify(&dirs, ChainKind::Audit).unwrap();
        assert!(
            cut.broken
                .unwrap()
                .reason
                .contains("does not start at entry 1")
        );
        std::fs::write(&file, format!("{}\n", forged(26, GENESIS))).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
        std::fs::write(&file, format!("{}\n", forged(1, "something"))).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
    }

    #[test]
    fn tst_2_seq_at_the_limit_does_not_panic() {
        let (_home, dirs) = chain(0);
        std::fs::create_dir_all(&dirs.logs).unwrap();
        let file = dirs.logs.join("audit-1970-04.jsonl");
        std::fs::write(&file, format!("{}\n", forged(u64::MAX, GENESIS))).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
        let body = serde_json::json!({"x": 1});
        append_chain(&dirs, ChainKind::Audit, Channel::Cli, body, 1).unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_some());
        assert!(check_entry(&forged(u64::MAX, "x"), Some(&(u64::MAX, "x".to_owned()))).is_err());
    }

    #[test]
    fn log_6_missing_anchors_are_counted() {
        let (_home, dirs) = chain(35);
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!((report.anchors_expected, report.anchors_missing), (4, 0));
        assert_eq!(report.covered_to, 30);
        let file = dirs.logs.join("anchors.txt");
        let text = std::fs::read_to_string(&file).unwrap();
        let kept: Vec<&str> = text.lines().filter(|l| !l.contains("seq=20 ")).collect();
        std::fs::write(&file, kept.join("\n")).unwrap();
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!(report.anchors_missing, 1);
        assert!(report.broken.is_none());
    }

    #[test]
    fn log_2_a_clock_moved_back_does_not_break_the_chain() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let day = 86_400_000;
        for at in [200 * day, 199 * day, 30 * day] {
            let body = serde_json::json!({"x": 1});
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, body, at).unwrap();
        }
        let report = verify(&dirs, ChainKind::Agent).unwrap();
        assert_eq!((report.broken, report.entries), (None, 3));
    }

    #[test]
    fn log_2_torn_end_and_respelt_lines() {
        let (_home, dirs) = chain(2);
        let file = only_file(&dirs);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.trim_end()).unwrap();
        let body = serde_json::json!({"x": 1});
        append_chain(
            &dirs,
            ChainKind::Audit,
            Channel::Cli,
            body,
            100 * 86_400_000,
        )
        .unwrap();
        assert!(verify(&dirs, ChainKind::Audit).unwrap().broken.is_none());
        let line = std::fs::read_to_string(&file).unwrap();
        let first = line.lines().next().unwrap();
        let spaced = first.replacen(':', ": ", 1);
        std::fs::write(&file, format!("{spaced}\n")).unwrap();
        let broken = verify(&dirs, ChainKind::Audit).unwrap().broken.unwrap();
        assert!(broken.reason.contains("form"), "{broken:?}");
    }

    #[test]
    fn log_8_an_empty_future_file_is_not_the_newest() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let body = serde_json::json!({"x": 1});
        let base = TRUSTED_TIME_FLOOR_MS;
        append_chain(
            &dirs,
            ChainKind::Agent,
            Channel::Cli,
            body,
            base + 86_400_000,
        )
        .unwrap();
        std::fs::write(dirs.logs.join("agent-9999-12-31.jsonl"), "").unwrap();
        assert!(
            prune_agent(&dirs, 7, base + 300 * 86_400_000)
                .unwrap()
                .is_empty()
        );
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().entries, 1);
    }

    #[test]
    fn sbx_11_a_wrong_clock_prunes_no_agent_log() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let wrong = 1_000_000_000_000;
        for at in [wrong, base + 295 * day, base + 300 * day] {
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, record.clone(), at).unwrap();
        }
        assert!(prune_agent(&dirs, 7, wrong + 300 * day).unwrap().is_empty());
        assert!(prune_agent(&dirs, 7, base + 300 * day).unwrap().is_empty());
        let removed = prune_agent(&dirs, 7, base + 310 * day).unwrap();
        let name = |t: u64| format!("agent-{}.jsonl", day_key(t));
        assert_eq!(removed, [name(wrong), name(base + 295 * day)]);
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }
    #[test]
    fn sbx_11_a_clock_moved_back_prunes_no_agent_log() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        for at in [base + day, base + 300 * day] {
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, record.clone(), at).unwrap();
        }
        assert!(prune_agent(&dirs, 7, base + 200 * day).unwrap().is_empty());
        let removed = prune_agent(&dirs, 7, base + 299 * day).unwrap();
        assert_eq!(removed, [format!("agent-{}.jsonl", day_key(base + day))]);
    }

    #[test]
    fn sbx_11_a_log_written_while_the_clock_was_behind_is_kept() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let name = |d: u64| {
            dirs.logs
                .join(format!("agent-{}.jsonl", day_key(base + d * day)))
        };
        let add = |d: u64| {
            append_chain(
                &dirs,
                ChainKind::Agent,
                Channel::Cli,
                record.clone(),
                base + d * day,
            )
            .unwrap();
        };
        add(100);
        add(300);
        add(200);
        assert!(
            !name(200).exists(),
            "never a file named before the last one"
        );
        add(399);
        let removed = prune_agent(&dirs, 7, base + 402 * day).unwrap();
        assert_eq!(
            removed,
            [format!("agent-{}.jsonl", day_key(base + 100 * day))]
        );
        assert!(name(300).exists());
        add(499);
        assert!(prune_agent(&dirs, 7, base + 500 * day).unwrap().is_empty());
        add(600);
        let removed = prune_agent(&dirs, 7, base + 600 * day).unwrap();
        assert_eq!(removed.len(), 2, "{removed:?}");
        assert!(!name(300).exists() && !name(399).exists() && name(499).exists());
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }

    #[test]
    fn sbx_11_a_long_stretch_behind_deletes_nothing_early() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let at = |d: f64| base + (d * day as f64) as u64;
        let name = |d: u64| {
            dirs.logs
                .join(format!("agent-{}.jsonl", day_key(base + d * day)))
        };
        for d in [
            300.0, 290.5, 293.0, 296.0, 299.0, 300.9, 301.0, 303.0, 305.0, 315.0,
        ] {
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, record.clone(), at(d)).unwrap();
        }
        assert!(name(301).exists() && name(305).exists() && name(315).exists());
        assert!(prune_agent(&dirs, 7, at(316.0)).unwrap().is_empty());
        append_chain(
            &dirs,
            ChainKind::Agent,
            Channel::Cli,
            record.clone(),
            at(330.0),
        )
        .unwrap();
        assert!(prune_agent(&dirs, 7, at(330.0)).unwrap().is_empty());
        append_chain(&dirs, ChainKind::Agent, Channel::Cli, record, at(340.0)).unwrap();
        let removed = prune_agent(&dirs, 7, at(340.0)).unwrap();
        assert_eq!(removed.len(), 5, "{removed:?}");
        assert!(name(330).exists());
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }

    #[test]
    fn sbx_11_a_stretch_that_never_ends_prunes_after_its_margin() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let name = |d: u64| format!("agent-{}.jsonl", day_key(base + d * day));
        let add = |days: &mut dyn Iterator<Item = u64>| {
            for d in days {
                append_chain(
                    &dirs,
                    ChainKind::Agent,
                    Channel::Cli,
                    record.clone(),
                    base + d * day,
                )
                .unwrap();
            }
        };
        add(&mut [10, 385].into_iter());
        add(&mut (21..=696).step_by(5));
        assert_eq!(prune_agent(&dirs, 7, base + 700 * day).unwrap(), [name(10)]);
        add(&mut (701..=756).step_by(5));
        let removed = prune_agent(&dirs, 7, base + 760 * day).unwrap();
        assert_eq!(removed, [name(385), name(386)]);
        assert!(dirs.logs.join(name(391)).exists());
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }

    #[cfg(windows)]
    #[test]
    fn log_6_a_retention_stopped_part_way_names_what_it_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let name = |d: u64| format!("agent-{}.jsonl", day_key(base + d * day));
        for d in [1, 2, 3, 30] {
            append_chain(
                &dirs,
                ChainKind::Agent,
                Channel::Cli,
                record.clone(),
                base + d * day,
            )
            .unwrap();
        }
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(dirs.logs.join(name(2)))
            .unwrap();
        let err = prune_agent(&dirs, 7, base + 30 * day).unwrap_err();
        let LogError::PartlyRemoved { removed, error } = &err else {
            panic!("{err}");
        };
        assert_eq!(removed, &[name(1)]);
        assert!(matches!(error.as_ref(), LogError::Io(_)));
        assert!(err.to_string().contains(&name(1)), "{err}");
        assert!(dirs.logs.join(name(2)).exists() && dirs.logs.join(name(3)).exists());
        drop(lock);
        assert_eq!(
            prune_agent(&dirs, 7, base + 30 * day).unwrap(),
            [name(2), name(3)]
        );
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }

    #[test]
    fn sbx_11_a_step_back_stays_seen_after_its_file_is_pruned() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        let record = serde_json::json!({"x": 1});
        let name = |d: u64| {
            dirs.logs
                .join(format!("agent-{}.jsonl", day_key(base + d * day)))
        };
        let add = |d: u64| {
            append_chain(
                &dirs,
                ChainKind::Agent,
                Channel::Cli,
                record.clone(),
                base + d * day,
            )
            .unwrap();
        };
        add(100);
        for d in (50..=175).step_by(5) {
            add(d);
        }
        let removed = prune_agent(&dirs, 7, base + 179 * day).unwrap();
        assert!(!name(100).exists() && name(125).exists(), "{removed:?}");
        let anchors = crate::log_anchor::read(&dirs, ChainKind::Agent).unwrap();
        assert_eq!(
            (anchors.latest_removed, anchors.removed_behind),
            (base + 120 * day, 50 * day)
        );
        add(230);
        assert!(prune_agent(&dirs, 7, base + 230 * day).unwrap().is_empty());
        add(290);
        prune_agent(&dirs, 7, base + 290 * day).unwrap();
        assert!(!name(175).exists() && !name(230).exists() && name(290).exists());
        assert_eq!(verify(&dirs, ChainKind::Agent).unwrap().broken, None);
    }

    #[test]
    fn sbx_11_unreadable_anchors_delete_nothing_and_are_said() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (day, base) = (86_400_000, TRUSTED_TIME_FLOOR_MS);
        for d in [10, 20, 30] {
            append_chain(
                &dirs,
                ChainKind::Agent,
                Channel::Cli,
                serde_json::json!({"x": d}),
                base + d * day,
            )
            .unwrap();
        }
        let first = dirs
            .logs
            .join(format!("agent-{}.jsonl", day_key(base + 10 * day)));
        crate::log_anchor::write_latest_removed(&dirs, ChainKind::Agent, base, 0).unwrap();
        let anchors = dirs.logs.join("anchors.txt");
        let text = std::fs::read_to_string(&anchors).unwrap();
        std::fs::write(&anchors, text.replace(" behind=0 end", " behind=")).unwrap();
        let e = prune_agent(&dirs, 7, base + 31 * day).unwrap_err();
        assert!(e.to_string().contains("nothing was deleted"), "{e}");
        assert!(first.exists());
        std::fs::write(&anchors, &text).unwrap();
        assert!(!prune_agent(&dirs, 7, base + 31 * day).unwrap().is_empty());
        assert!(!first.exists());
    }

    #[test]
    fn log_6_retention_keeps_the_chain_going() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let day = 86_400_000;
        let record = serde_json::json!({"x": 1});
        let base = TRUSTED_TIME_FLOOR_MS;
        for at in [100 * day, 101 * day].map(|t| base + t) {
            append_chain(&dirs, ChainKind::Agent, Channel::Cli, record.clone(), at).unwrap();
        }
        let removed = prune_agent(&dirs, 7, base + 300 * day).unwrap();
        assert_eq!(removed.len(), 1);
        append_chain(
            &dirs,
            ChainKind::Agent,
            Channel::Cli,
            record,
            base + 300 * day,
        )
        .unwrap();
        let report = verify(&dirs, ChainKind::Agent).unwrap();
        assert_eq!((report.broken, report.last_seq), (None, 3));
        assert_eq!(report.anchors_older, 1);
        assert_eq!(prune_agent(&dirs, 7, base + 300 * day).unwrap().len(), 1);
    }

    use super::*;
    use crate::policy::{LayerKind, LayerSource, resolve};

    fn dirs() -> (tempfile::TempDir, AppDirs) {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(tmp.path());
        (tmp, dirs)
    }

    fn record(n: usize) -> AuditRecord {
        AuditRecord {
            action: "check".into(),
            result: format!("r{n}"),
            ..AuditRecord::default()
        }
    }

    fn files(dirs: &AppDirs, kind: ChainKind) -> Vec<PathBuf> {
        chain_files(&dirs.logs, kind).unwrap()
    }

    #[test]
    fn log_2_the_audit_log_names_who_did_it_on_every_system() {
        let (_t, dirs) = dirs();
        audit(&dirs, Channel::Cli, &record(1)).unwrap();
        let file = files(&dirs, ChainKind::Audit).remove(0);
        let line: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let user = line["user"].as_str().unwrap();
        assert!(!user.is_empty() && user != "(unknown)", "{user}");
        if cfg!(unix) {
            assert_eq!(user, arkguard_winsec::account_name().unwrap());
        }
    }

    #[test]
    fn log_2_chain_links_and_verifies() {
        let (_t, dirs) = dirs();
        for n in 0..5 {
            audit(&dirs, Channel::Cli, &record(n)).unwrap();
        }
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!(report.entries, 5);
        assert_eq!(report.broken, None);
    }

    #[test]
    fn log_2_tampering_is_detected() {
        let tamper = |edit: &dyn Fn(Vec<String>) -> Vec<String>| {
            let (_t, dirs) = dirs();
            for n in 0..4 {
                audit(&dirs, Channel::Gui, &record(n)).unwrap();
            }
            let file = files(&dirs, ChainKind::Audit).remove(0);
            let lines: Vec<String> = std::fs::read_to_string(&file)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect();
            std::fs::write(&file, edit(lines).join("\n") + "\n").unwrap();
            verify(&dirs, ChainKind::Audit).unwrap().broken
        };
        let broken = tamper(&|mut l| {
            l[1] = l[1].replace("\"r1\"", "\"rX\"");
            l
        });
        assert_eq!(broken.map(|b| b.line), Some(2));
        let broken = tamper(&|mut l| {
            l.remove(1);
            l
        });
        assert_eq!(broken.map(|b| b.line), Some(2));
        let broken = tamper(&|mut l| {
            l.swap(1, 2);
            l
        });
        assert!(broken.is_some());
        assert_eq!(tamper(&|l| l), None);
    }

    #[test]
    fn log_2_concurrent_writers_keep_one_chain() {
        let (_t, dirs) = dirs();
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let dirs = dirs.clone();
                std::thread::spawn(move || {
                    for n in 0..10 {
                        audit(&dirs, Channel::Cli, &record(t * 100 + n)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!((report.entries, report.broken), (40, None));
    }

    #[test]
    fn log_4_unknown_events_are_refused() {
        let (_t, dirs) = dirs();
        let err = security(
            &dirs,
            Channel::Cli,
            &SecurityRecord {
                event: "secret-leeked".into(),
                ..SecurityRecord::default()
            },
        );
        assert!(matches!(err, Err(LogError::UnknownEvent(_))));
        assert!(files(&dirs, ChainKind::Security).is_empty());
        security(
            &dirs,
            Channel::Cli,
            &SecurityRecord {
                event: "blocked-command".into(),
                reason: "x".into(),
                ..SecurityRecord::default()
            },
        )
        .unwrap();
        assert_eq!(verify(&dirs, ChainKind::Security).unwrap().entries, 1);
    }

    #[test]
    fn dat_1_crash_and_debug_logs_are_redacted() {
        let (_t, dirs) = dirs();
        let secrets = SecretRules::builtin().unwrap();
        let secret = "ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let path = record_crash(&dirs, secrets, &format!("panic: token {secret}")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("ARKGUARDFAKE"), "{text}");
        assert!(text.contains("[[ARKGUARD:"), "{text}");
        let shown = crash_message(Ok(display_path(&path)));
        assert!(
            shown.contains("crash-") && !shown.contains("panic"),
            "{shown}"
        );
        assert!(crash_message(Err("x".to_owned())).contains("could not save the crash log"));

        let off = DebugLog::disabled();
        assert!(!off.enabled());
        off.write(secrets, "x").unwrap();
        let debug = DebugLog::enable(&dirs).unwrap();
        assert!(debug.enabled());
        debug.write(secrets, &format!("token {secret}")).unwrap();
        let file = dirs.logs.join(format!("debug-{}.log", std::process::id()));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("ARKGUARDFAKE"), "{text}");
        debug.finish().unwrap();
        assert!(!file.exists(), "the debug log must be deleted on close");
    }

    #[test]
    fn pol_5_policy_changes_are_recorded_with_diff() {
        let (_t, dirs) = dirs();
        let a = resolve(&[], &[]);
        assert_eq!(
            track_policy(&dirs, &a, Channel::Cli).unwrap(),
            PolicyTrack::Baseline
        );
        assert_eq!(
            track_policy(&dirs, &a, Channel::Cli).unwrap(),
            PolicyTrack::Unchanged
        );
        let b = resolve(
            &[(
                LayerKind::User,
                LayerSource::Text("version = 1\n[limits]\nblast_max_files = 5\n".into()),
            )],
            &[],
        );
        let PolicyTrack::Changed { changes } = track_policy(&dirs, &b, Channel::Gui).unwrap()
        else {
            panic!("a change must be found");
        };
        assert_eq!(changes[0].key, "limits.blast_max_files");
        let audit_report = verify(&dirs, ChainKind::Audit).unwrap();
        assert_eq!((audit_report.entries, audit_report.broken), (2, None));
        assert_eq!(verify(&dirs, ChainKind::Security).unwrap().entries, 1);
        std::fs::write(dirs.state.join("last-policy.json"), b"{broken").unwrap();
        assert_eq!(
            track_policy(&dirs, &b, Channel::Cli).unwrap(),
            PolicyTrack::Baseline
        );
        let text: String = chain_files(&dirs.logs, ChainKind::Audit)
            .unwrap()
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect();
        assert!(text.contains("policy-state-unreadable"));
    }

    #[test]
    fn canonical_json_and_dates_are_stable() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"d":[1,"x"],"c":null}}"#).unwrap();
        assert_eq!(canonical_json(&v), r#"{"a":{"c":null,"d":[1,"x"]},"b":1}"#);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_000), (2024, 10, 4));
        assert_eq!(month_key(0), "1970-01");
    }

    fn over_cap_text() -> String {
        let mut text = "AKIAARKGUARDFAKE0001 ".repeat(crate::secrets::MAX_FINDINGS_PER_TEXT + 1);
        text.push_str("late ghp_ARKGUARDFAKE000000000000000000000000");
        text
    }

    #[test]
    fn dat_1_log_text_past_the_finding_cap_is_withheld() {
        let out = redact_text(&over_cap_text(), SecretRules::builtin().unwrap());
        assert_eq!(out, crate::redact::WITHHELD_OVER_CAP);
    }
}
