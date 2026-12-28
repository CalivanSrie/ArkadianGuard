use crate::logs::AgentRecord;
use crate::ops::{Env, ErrorKind, OpError};
use arkguard_winsec::{PipeServer, WinSecError, pipe_bytes_waiting, pipe_connect, pipe_name};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

pub const MAX_LINE_BYTES: u64 = 64 * 1024;
pub const RECENT_EVENTS: usize = 200;
pub const MAX_CLIENTS: usize = 16;
pub const MAX_FOLLOWERS: usize = 8;
const HOOK_CONNECT_TRIES: u32 = 10;
const REPORT_WAIT: std::time::Duration = std::time::Duration::from_millis(200);
const FIRST_LINE_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);
const FOLLOWER_QUEUE: usize = 256;

fn pipe_error(e: impl std::fmt::Display) -> OpError {
    OpError::new(
        ErrorKind::Storage,
        format!("the arkadianguard service pipe: {e}"),
    )
}

#[derive(Default)]
struct Hub {
    recent: Mutex<VecDeque<String>>,
    followers: Mutex<Vec<SyncSender<String>>>,
}

impl Hub {
    fn publish(&self, line: String) {
        if let Ok(mut recent) = self.recent.lock() {
            if recent.len() == RECENT_EVENTS {
                recent.pop_front();
            }
            recent.push_back(line.clone());
        }
        if let Ok(mut followers) = self.followers.lock() {
            followers.retain(|f| {
                !matches!(
                    f.try_send(line.clone()),
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_))
                )
            });
        }
    }
}

fn read_line(mut file: &std::fs::File) -> Option<String> {
    let deadline = std::time::Instant::now() + FIRST_LINE_WITHIN;
    let mut bytes = Vec::new();
    loop {
        let Ok(waiting) = pipe_bytes_waiting(file) else {
            let room = (MAX_LINE_BYTES + 1).saturating_sub(bytes.len() as u64);
            file.take(room).read_to_end(&mut bytes).ok()?;
            let end = bytes.iter().position(|&b| b == b'\n')?;
            bytes.truncate(end);
            return String::from_utf8(bytes)
                .ok()
                .map(|l| l.trim_end().to_owned());
        };
        if waiting == 0 {
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let room = (MAX_LINE_BYTES as usize + 1).saturating_sub(bytes.len());
        let mut chunk = vec![0u8; (waiting as usize).min(room).max(1)];
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.iter().position(|&b| b == b'\n') {
            bytes.truncate(end);
            return String::from_utf8(bytes)
                .ok()
                .map(|l| l.trim_end().to_owned());
        }
        if bytes.len() > MAX_LINE_BYTES as usize {
            return None;
        }
    }
}

fn handle(file: std::fs::File, hub: &Hub, active: &AtomicUsize, followers: &AtomicUsize) {
    let line = read_line(&file);
    active.fetch_sub(1, Ordering::SeqCst);
    let Some(line) = line else {
        return;
    };
    let Ok(message) = serde_json::from_str::<Value>(&line) else {
        return;
    };
    match message.get("type").and_then(Value::as_str) {
        Some("decision") => {
            let Some(record) = message.get("record") else {
                return;
            };
            if serde_json::from_value::<AgentRecord>(record.clone()).is_err() {
                return;
            }
            hub.publish(line);
        }
        Some("follow") => {
            if followers.fetch_add(1, Ordering::SeqCst) >= MAX_FOLLOWERS {
                followers.fetch_sub(1, Ordering::SeqCst);
                return;
            }
            follow_client(&file, hub);
            followers.fetch_sub(1, Ordering::SeqCst);
        }
        _ => {}
    }
}

fn follow_client(file: &std::fs::File, hub: &Hub) {
    let (tx, rx) = sync_channel(FOLLOWER_QUEUE);
    let backlog: Vec<String> = hub
        .recent
        .lock()
        .map(|r| r.iter().cloned().collect())
        .unwrap_or_default();
    if let Ok(mut followers) = hub.followers.lock() {
        followers.push(tx);
    }
    let mut out = file;
    for line in backlog.into_iter().chain(rx) {
        if out.write_all(line.as_bytes()).is_err() || out.write_all(b"\n").is_err() {
            return;
        }
    }
}

pub fn serve(ready: impl FnOnce(&str)) -> Result<(), OpError> {
    serve_on(&pipe_name().map_err(pipe_error)?, ready)
}

fn serve_on(name: &str, ready: impl FnOnce(&str)) -> Result<(), OpError> {
    let mut server = PipeServer::bind(name).map_err(|e| {
        OpError::new(
            ErrorKind::Refused,
            format!("the arkadianguard service is already running for this user (or the pipe name is taken): {e}"),
        )
    })?;
    ready(name);
    let hub = Arc::new(Hub::default());
    let active = Arc::new(AtomicUsize::new(0));
    let followers = Arc::new(AtomicUsize::new(0));
    loop {
        let Some(file) = server.accept().map_err(pipe_error)? else {
            continue;
        };
        if active.load(Ordering::SeqCst) >= MAX_CLIENTS {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (hub, active, followers) = (
            Arc::clone(&hub),
            Arc::clone(&active),
            Arc::clone(&followers),
        );
        std::thread::spawn(move || handle(file, &hub, &active, &followers));
    }
}

pub fn report(record: &AgentRecord, time_ms: u64) -> Result<bool, String> {
    report_on(&pipe_name().map_err(|e| e.to_string())?, record, time_ms)
}

fn report_on(name: &str, record: &AgentRecord, time_ms: u64) -> Result<bool, String> {
    let mut file = match pipe_connect(name, HOOK_CONNECT_TRIES) {
        Ok(Some(file)) => file,
        Ok(None) | Err(WinSecError::Unsupported) => return Ok(false),
        Err(other) => return Err(other.to_string()),
    };
    let line = json!({"type": "decision", "time_ms": time_ms, "record": record}).to_string();
    file.write_all(line.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| e.to_string())?;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(file.sync_all());
    });
    let _ = done_rx.recv_timeout(REPORT_WAIT);
    Ok(true)
}

pub fn follow(on_event: impl FnMut(&ActivityItem) -> bool) -> Result<bool, OpError> {
    follow_on(&pipe_name().map_err(pipe_error)?, on_event)
}

fn follow_on(name: &str, mut on_event: impl FnMut(&ActivityItem) -> bool) -> Result<bool, OpError> {
    let Some(mut file) = pipe_connect(name, HOOK_CONNECT_TRIES).map_err(pipe_error)? else {
        return Ok(false);
    };
    file.write_all(b"{\"type\":\"follow\"}\n")
        .map_err(pipe_error)?;
    let mut lines = 0usize;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(pipe_error)?;
        lines += 1;
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let time_ms = message.get("time_ms").and_then(Value::as_u64).unwrap_or(0);
        let Some(record) = message
            .get("record")
            .and_then(|r| serde_json::from_value::<AgentRecord>(r.clone()).ok())
        else {
            continue;
        };
        let item = ActivityItem::from_record(time_ms, record, None);
        if !on_event(&item) {
            return Ok(true);
        }
    }
    if lines == 0 {
        return Err(OpError::new(
            ErrorKind::LogBusy,
            "the arkadianguard service closed the connection (too many clients, or it is stopping) — try again",
        ));
    }
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivityItem {
    pub time_ms: u64,
    pub workspace_id: String,
    pub event: String,
    pub tool: String,
    pub decision: Option<String>,
    pub rule: Option<String>,
    pub what: String,
    pub redacted: Vec<String>,
    pub lowered: bool,
    pub outcome: Option<String>,
}

impl ActivityItem {
    fn from_record(time_ms: u64, r: AgentRecord, outcome: Option<String>) -> ActivityItem {
        ActivityItem {
            time_ms,
            workspace_id: r.workspace_id,
            event: r.event,
            tool: r.tool,
            decision: r.decision,
            rule: r.rule,
            what: r.what,
            redacted: r.redacted,
            lowered: r.lowered,
            outcome,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivityView {
    pub workspace_id: String,
    pub days_kept: u32,
    pub items: Vec<ActivityItem>,
    pub unreadable: usize,
}

fn outcome(decision: Option<&str>, ran: bool) -> Option<String> {
    let text = match (decision?, ran) {
        ("DENY", _) => "blocked",
        ("REQUIRE_APPROVAL", true) => "approved — ran",
        ("REQUIRE_APPROVAL", false) => "not run (declined, or still waiting)",
        (_, true) => "ran",
        (_, false) => "not run (stopped, or declined by the agent's own settings)",
    };
    Some(text.to_owned())
}

pub fn activity(env: &Env, workspace_id: &str, limit: usize) -> Result<ActivityView, OpError> {
    let (entries, unreadable) = agent_entries(env, workspace_id)?;
    let days_kept = crate::limits::LIMITS.log_days;
    activity_of(days_kept, workspace_id, entries, unreadable, limit)
}

pub(crate) fn agent_entries(
    env: &Env,
    workspace_id: &str,
) -> Result<(Vec<(u64, AgentRecord)>, usize), OpError> {
    let mut entries: Vec<(u64, AgentRecord)> = Vec::new();
    let mut unreadable = 0;
    let mut files: Vec<_> = match std::fs::read_dir(&env.dirs.logs) {
        Ok(dir) => dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("agent-") && n.ends_with(".jsonl"))
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(OpError::new(
                ErrorKind::Storage,
                format!("cannot read the agent log: {e}"),
            ));
        }
    };
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(|e| {
            OpError::new(
                ErrorKind::Storage,
                format!("cannot read the agent log: {e}"),
            )
        })?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let parsed = serde_json::from_str::<Value>(line).ok().and_then(|v| {
                let time = v.get("time_ms")?.as_u64()?;
                let record = serde_json::from_value::<AgentRecord>(v.get("body")?.clone()).ok()?;
                Some((time, record))
            });
            match parsed {
                Some((time, record)) if record.workspace_id == workspace_id => {
                    entries.push((time, record));
                }
                Some(_) => {}
                None => unreadable += 1,
            }
        }
    }
    Ok((entries, unreadable))
}

fn activity_of(
    days_kept: u32,
    workspace_id: &str,
    entries: Vec<(u64, AgentRecord)>,
    unreadable: usize,
    limit: usize,
) -> Result<ActivityView, OpError> {
    let ran: std::collections::HashSet<String> = entries
        .iter()
        .filter(|(_, r)| r.event == "post-tool" || r.event == "post-tool-failed")
        .filter_map(|(_, r)| r.call.clone())
        .collect();
    let start = entries.len().saturating_sub(limit);
    let items = entries
        .into_iter()
        .skip(start)
        .map(|(time, r)| {
            let outcome = (r.event == "pre-tool")
                .then(|| {
                    outcome(
                        r.decision.as_deref(),
                        r.call.as_ref().is_some_and(|c| ran.contains(c)),
                    )
                })
                .flatten();
            ActivityItem::from_record(time, r, outcome)
        })
        .collect();
    Ok(ActivityView {
        workspace_id: workspace_id.to_owned(),
        days_kept,
        items,
        unreadable,
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::ops::tests::setup as env_setup;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    fn record(event: &str, decision: Option<&str>, call: &str) -> AgentRecord {
        AgentRecord {
            workspace_id: "ws1".into(),
            agent: "claude-code".into(),
            event: event.into(),
            tool: "Bash".into(),
            decision: decision.map(str::to_owned),
            rule: None,
            what: "npm install .".into(),
            redacted: Vec::new(),
            call: Some(call.into()),
            exact: true,
            lowered: false,
            input_sha256: None,
        }
    }

    #[test]
    fn cc_14_the_service_passes_decisions_to_followers_only() {
        let name = format!(r"\\.\pipe\arkadianguard-test-svc-{}", std::process::id());
        let (tx, rx) = channel();
        let n = name.clone();
        std::thread::spawn(move || serve_on(&n, |_| tx.send(()).unwrap()));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(serve_on(&name, |_| ()).is_err(), "second service");
        let mut raw = pipe_connect(&name, 50).unwrap().unwrap();
        raw.write_all(b"{\"type\":\"decision\",\"record\":{\"x\":1}}\n")
            .unwrap();
        drop(raw);
        assert!(report_on(&name, &record("pre-tool", Some("DENY"), "c1"), 5).unwrap());
        let (got_tx, got_rx) = channel();
        let n = name.clone();
        std::thread::spawn(move || {
            follow_on(&n, |item| {
                got_tx.send(item.clone()).unwrap();
                true
            })
        });
        let first = got_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            (first.time_ms, first.decision.as_deref()),
            (5, Some("DENY"))
        );
        assert!(
            report_on(
                &name,
                &record("pre-tool", Some("REQUIRE_APPROVAL"), "c2"),
                6
            )
            .unwrap()
        );
        let second = got_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(second.time_ms, 6);
        assert!(
            got_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the dropped message never shows"
        );
        let idle: Vec<_> = (0..MAX_CLIENTS + 2)
            .filter_map(|_| pipe_connect(&name, 50).unwrap())
            .collect();
        std::thread::sleep(FIRST_LINE_WITHIN);
        let delivered = |at: u64| {
            let until = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < until {
                let _ = report_on(&name, &record("pre-tool", Some("DENY"), "c3"), at);
                if let Ok(item) = got_rx.recv_timeout(Duration::from_millis(300)) {
                    return item.time_ms == at;
                }
            }
            false
        };
        assert!(
            delivered(7),
            "the service did not come back after idle clients"
        );
        drop(idle);
        let stuck: Vec<_> = (0..MAX_FOLLOWERS + 2)
            .filter_map(|_| {
                let mut f = pipe_connect(&name, 50).unwrap()?;
                f.write_all(b"{\"type\":\"follow\"}\n").unwrap();
                Some(f)
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            delivered(8),
            "followers that never read kept hooks from reporting"
        );
        drop(stuck);
        assert!(
            !report_on(
                r"\\.\pipe\arkadianguard-test-none",
                &record("pre-tool", None, "c"),
                1
            )
            .unwrap()
        );
    }

    #[test]
    fn cc_15_activity_shows_the_outcome_of_each_decision() {
        let s = env_setup();
        let env = &s.env;
        for r in [
            record("pre-tool", Some("REQUIRE_APPROVAL"), "a"),
            record("post-tool", None, "a"),
            record("pre-tool", Some("REQUIRE_APPROVAL"), "b"),
            record("pre-tool", Some("DENY"), "c"),
            record("pre-tool", Some("ALLOW"), "d"),
            record("post-tool", None, "d"),
            AgentRecord {
                workspace_id: "other".into(),
                ..record("pre-tool", Some("DENY"), "e")
            },
        ] {
            crate::logs::agent(&env.dirs, &r).unwrap();
        }
        let v = activity(env, "ws1", 50).unwrap();
        let outcomes: Vec<_> = v
            .items
            .iter()
            .filter(|i| i.event == "pre-tool")
            .map(|i| i.outcome.clone().unwrap())
            .collect();
        assert_eq!(
            outcomes,
            [
                "approved — ran",
                "not run (declined, or still waiting)",
                "blocked",
                "ran"
            ]
        );
        assert_eq!(v.items.len(), 6);
        assert_eq!(v.unreadable, 0);
        assert_eq!(activity(env, "ws1", 2).unwrap().items.len(), 2);
        let day = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().starts_with("agent-"))
            .unwrap()
            .path();
        let mut f = std::fs::OpenOptions::new().append(true).open(day).unwrap();
        f.write_all(b"not json\n").unwrap();
        assert_eq!(activity(env, "ws1", 50).unwrap().unreadable, 1);
    }
}

#[cfg(all(test, unix))]
mod where_no_service_can_run {
    use super::*;

    #[test]
    fn plat_1_where_no_service_can_run_a_decision_is_not_said_to_be_missing_there() {
        let decision = AgentRecord {
            workspace_id: "ws1".into(),
            agent: "claude-code".into(),
            event: "pre-tool".into(),
            tool: "Bash".into(),
            decision: Some("DENY".into()),
            rule: None,
            what: "npm install .".into(),
            redacted: Vec::new(),
            call: None,
            exact: true,
            lowered: false,
            input_sha256: None,
        };
        assert_eq!(report(&decision, 5), Ok(false));
        assert!(
            follow(|_| true).is_err(),
            "whoever asks for the live view is told"
        );
    }
}
