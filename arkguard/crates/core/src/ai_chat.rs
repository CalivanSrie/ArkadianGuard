use crate::agent_claude::SESSION_START_EVENT;
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::WorkspaceRoot;
use crate::snapshot::workspace_id;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;

pub const HANDSHAKE_SECONDS: u64 = 20;
pub const MAX_MESSAGE_CHARS: usize = 20_000;
const MAX_SUMMARY_CHARS: usize = 300;

pub fn new_nonce() -> Result<String, OpError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| OpError::new(ErrorKind::Internal, format!("no random numbers: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChatItem {
    You {
        text: String,
    },
    Assistant {
        text: String,
    },
    Tool {
        id: String,
        name: String,
        what: String,
    },
    ToolResult {
        id: String,
        error: bool,
    },
    Result {
        text: String,
        error: bool,
    },
    System {
        text: String,
    },
    Denied {
        id: Option<String>,
    },
    Ask {
        request: String,
        tool_use_id: String,
        name: String,
        what: String,
        detail: String,
        flagged: bool,
        rule: Option<String>,
    },
    Answered {
        request: String,
        allowed: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Control {
    CanUseTool {
        request_id: String,
        tool_use_id: String,
        name: String,
        input: Value,
    },
    Other {
        request_id: String,
    },
}

pub fn control_request(line: &str) -> Option<Control> {
    let value: Value = serde_json::from_str(line).ok()?;
    if value.get("type").and_then(Value::as_str) != Some("control_request") {
        return None;
    }
    let request_id = value.get("request_id")?.as_str()?.to_owned();
    let request = value.get("request");
    let text = |k: &str| {
        request
            .and_then(|r| r.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if text("subtype").as_deref() == Some("can_use_tool")
        && let (Some(tool_use_id), Some(name), Some(input)) = (
            text("tool_use_id"),
            text("tool_name"),
            request
                .and_then(|r| r.get("input"))
                .filter(|i| i.is_object()),
        )
    {
        return Some(Control::CanUseTool {
            request_id,
            tool_use_id,
            name,
            input: input.clone(),
        });
    }
    Some(Control::Other { request_id })
}

pub const MAX_SHOWN_INPUT_BYTES: usize = 64 * 1024;

pub fn input_hash(input: &Value) -> String {
    crate::digest::sha256_hex(input.to_string().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub decision: Option<String>,
    pub rule: Option<String>,
    pub input_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskStep {
    AskUser,
    Deny(&'static str),
    Stop(&'static str),
}

pub fn ask_step(recorded: Option<&Recorded>, input: &Value) -> AskStep {
    let Some(r) = recorded else {
        return AskStep::Stop(
            "A tool asked for approval without a decision from ArkadianGuard — the session was stopped",
        );
    };
    if r.input_sha256.as_deref() != Some(input_hash(input).as_str()) {
        return AskStep::Stop(
            "A tool asked for approval for something other than what ArkadianGuard checked — the session was stopped",
        );
    }
    match r.decision.as_deref() {
        None => AskStep::Stop(
            "A tool asked for approval without a decision from ArkadianGuard — the session was stopped",
        ),
        Some("DENY") => AskStep::Deny("ArkadianGuard blocked this action"),
        Some(_) if shown_input(input).is_none() => AskStep::Deny(
            "This action is too large to show in full, so it cannot be approved here — ask for smaller steps",
        ),
        Some(_) => AskStep::AskUser,
    }
}

fn is_hidden_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    ) || (c.is_control() && c != '\n' && c != '\t')
}

pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden_char(c) {
            out.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn shown_input(input: &Value) -> Option<String> {
    serde_json::to_string_pretty(input)
        .ok()
        .map(|s| visible(&s))
        .filter(|s| s.len() <= MAX_SHOWN_INPUT_BYTES)
}

pub fn ask_item(
    request_id: &str,
    tool_use_id: &str,
    name: &str,
    input: &Value,
    recorded: &Recorded,
) -> ChatItem {
    ChatItem::Ask {
        request: request_id.to_owned(),
        tool_use_id: tool_use_id.to_owned(),
        name: name.to_owned(),
        what: tool_what(name, input),
        detail: shown_input(input).unwrap_or_default(),
        flagged: recorded.decision.as_deref() == Some("REQUIRE_APPROVAL"),
        rule: recorded.rule.clone(),
    }
}

pub fn tool_record(env: &Env, root: &WorkspaceRoot, id: &str) -> Result<Option<Recorded>, OpError> {
    let (entries, _) = crate::agent_service::agent_entries(env, &workspace_id(root))?;
    Ok(entries
        .iter()
        .rev()
        .find(|(_, r)| r.event == "pre-tool" && r.call.as_deref() == Some(id))
        .map(|(_, r)| Recorded {
            decision: r.decision.clone(),
            rule: r.rule.clone(),
            input_sha256: r.input_sha256.clone(),
        }))
}

pub fn allow_reply(request_id: &str, input: &Value) -> String {
    json!({
        "type": "control_response",
        "response": {
            "subtype": "success",
            "request_id": request_id,
            "response": {"behavior": "allow", "updatedInput": input},
        },
    })
    .to_string()
        + "\n"
}

pub fn deny_reply(request_id: &str, message: &str) -> String {
    json!({
        "type": "control_response",
        "response": {
            "subtype": "success",
            "request_id": request_id,
            "response": {"behavior": "deny", "message": message},
        },
    })
    .to_string()
        + "\n"
}

pub fn error_reply(request_id: &str) -> String {
    json!({
        "type": "control_response",
        "response": {
            "subtype": "error",
            "request_id": request_id,
            "error": "ArkadianGuard does not support this request",
        },
    })
    .to_string()
        + "\n"
}

pub const READY_PREFIX: &str = "Claude Code is ready";

pub fn denied_text(decision: Option<&str>) -> String {
    match decision {
        Some("REQUIRE_APPROVAL") => "ArkadianGuard asked about this action and the chat cannot answer yet, so it was not run — open Agent → Review to remember an approval, then ask again".to_owned(),
        Some("DENY") => "ArkadianGuard blocked this action".to_owned(),
        Some(_) => "ArkadianGuard allowed this action, but Claude Code's own permission settings did not, so it was not run — allow it in Claude Code's settings (%USERPROFILE%\\.claude\\settings.json → permissions.allow), then ask again".to_owned(),
        None => "An action was not run because it needed approval, and ArkadianGuard has no decision recorded for it".to_owned(),
    }
}

pub fn tool_decision(env: &Env, root: &WorkspaceRoot, id: &str) -> Result<Option<String>, OpError> {
    let (entries, _) = crate::agent_service::agent_entries(env, &workspace_id(root))?;
    Ok(entries
        .iter()
        .rev()
        .find(|(_, r)| r.event == "pre-tool" && r.call.as_deref() == Some(id))
        .and_then(|(_, r)| r.decision.clone()))
}

fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut s: String = text.chars().take(max).collect();
        s.push('…');
        s
    }
}

fn tool_what(name: &str, input: &Value) -> String {
    let field = |k: &str| input.get(k).and_then(Value::as_str);
    let text = match name {
        "Bash" | "PowerShell" => field("command"),
        "Read" | "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
            field("file_path").or_else(|| field("notebook_path"))
        }
        "Glob" | "Grep" => field("pattern"),
        "WebFetch" => field("url"),
        "WebSearch" => field("query"),
        "Skill" => field("skill"),
        "Agent" | "Task" => field("description"),
        _ => None,
    };
    cut(&visible(text.unwrap_or_default()), MAX_SUMMARY_CHARS)
}

pub fn parse_line(line: &str) -> Vec<ChatItem> {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return Vec::new();
    };
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let content = |v: &Value| {
        v.get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    match kind {
        "assistant" => content(&value)
            .iter()
            .filter_map(|c| match c.get("type").and_then(Value::as_str)? {
                "text" => Some(ChatItem::Assistant {
                    text: c.get("text")?.as_str()?.to_owned(),
                }),
                "tool_use" => {
                    let name = c.get("name")?.as_str()?.to_owned();
                    Some(ChatItem::Tool {
                        id: c.get("id")?.as_str()?.to_owned(),
                        what: tool_what(&name, c.get("input").unwrap_or(&Value::Null)),
                        name,
                    })
                }
                _ => None,
            })
            .collect(),
        "user" => content(&value)
            .iter()
            .filter(|c| c.get("type").and_then(Value::as_str) == Some("tool_result"))
            .map(|c| ChatItem::ToolResult {
                id: c
                    .get("tool_use_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                error: c.get("is_error").and_then(Value::as_bool).unwrap_or(false),
            })
            .collect(),
        "result" => vec![ChatItem::Result {
            text: value
                .get("result")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            error: value
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }],
        "system" => match value.get("subtype").and_then(Value::as_str) {
            Some("init") => vec![ChatItem::System {
                text: format!(
                    "{READY_PREFIX} (model {})",
                    value
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                ),
            }],
            Some("permission_denied") => vec![ChatItem::Denied {
                id: value
                    .get("tool_use_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            }],
            Some("api_retry") => vec![ChatItem::System {
                text: "The AI service did not answer — retrying".to_owned(),
            }],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

pub fn user_line(text: &str) -> Result<String, OpError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(OpError::new(ErrorKind::Input, "the message is empty"));
    }
    if text.chars().count() > MAX_MESSAGE_CHARS {
        return Err(OpError::new(
            ErrorKind::Input,
            format!("the message is longer than {MAX_MESSAGE_CHARS} characters"),
        ));
    }
    Ok(json!({"type": "user", "message": {"role": "user", "content": text}}).to_string() + "\n")
}

pub fn handshake_seen(env: &Env, root: &WorkspaceRoot, nonce: &str) -> Result<bool, OpError> {
    let (entries, _) = crate::agent_service::agent_entries(env, &workspace_id(root))?;
    Ok(entries
        .iter()
        .any(|(_, r)| r.event == SESSION_START_EVENT && r.call.as_deref() == Some(nonce)))
}

pub fn undecided(env: &Env, root: &WorkspaceRoot, ids: &[String]) -> Result<Vec<String>, OpError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (entries, _) = crate::agent_service::agent_entries(env, &workspace_id(root))?;
    let decided: HashSet<&str> = entries
        .iter()
        .filter(|(_, r)| r.event == "pre-tool")
        .filter_map(|(_, r)| r.call.as_deref())
        .collect();
    Ok(ids
        .iter()
        .filter(|id| !decided.contains(id.as_str()))
        .cloned()
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatPrepared {
    pub claude: std::path::PathBuf,
    pub cli: std::path::PathBuf,
    pub version: String,
    pub workspace_id: String,
}

pub fn prepare(
    env: &Env,
    root: &WorkspaceRoot,
    provider: &str,
    own_exe: std::io::Result<std::path::PathBuf>,
) -> Result<ChatPrepared, OpError> {
    prepare_with(
        env,
        root,
        provider,
        own_exe,
        || Ok(crate::ai_catalog::current(&env.dirs, crate::fsutil::now_unix_ms())?.view),
        crate::ai_install::windows_signer,
    )
}

fn prepare_with(
    env: &Env,
    root: &WorkspaceRoot,
    provider: &str,
    own_exe: std::io::Result<std::path::PathBuf>,
    catalog: impl FnOnce() -> Result<crate::ai_catalog::CatalogView, OpError>,
    signer: impl FnOnce(&std::path::Path) -> Result<String, String>,
) -> Result<ChatPrepared, OpError> {
    use crate::ai_install;
    let provider = ai_install::known(provider)?;
    ai_install::ensure_enabled(&env.dirs, provider)?;
    let (version, claude) = ai_install::active_checked(
        &env.dirs,
        provider,
        "Claude Code is not installed in ArkadianGuard — install it on the Extensions page",
        catalog,
        signer,
    )?;
    let gui = own_exe.map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("cannot find this program's own file ({e})"),
        )
    })?;
    let cli = gui.with_file_name("arkguard.exe");
    if !cli.is_file() {
        return Err(OpError::new(
            ErrorKind::NotFound,
            format!(
                "{} was not found next to this program — reinstall ArkadianGuard",
                cli.display()
            ),
        ));
    }
    if let Err(e) = crate::agent_adapter::setup(env, root) {
        if e.kind != ErrorKind::NotFound {
            return Err(e);
        }
        let made = crate::agent_adapter::init(env, root, ".", crate::agent_claude::AGENT, None);
        let ending = match &made {
            Ok(v) => ("ok", Some(v.lines.join(" · "))),
            Err(e) => ("failed", Some(e.message.clone())),
        };
        ai_install::audit(env, "ai-chat-setup", provider, ending.0, ending.1)?;
        made?;
    }
    Ok(ChatPrepared {
        claude,
        cli,
        version,
        workspace_id: workspace_id(root),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_3_the_stream_becomes_chat_items() {
        let init = r#"{"type":"system","subtype":"init","model":"claude-x","session_id":"s"}"#;
        assert_eq!(
            parse_line(init),
            [ChatItem::System {
                text: "Claude Code is ready (model claude-x)".to_owned()
            }]
        );
        let assistant = r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hi"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"git status"}}]}}"#;
        assert_eq!(
            parse_line(assistant),
            [
                ChatItem::Assistant {
                    text: "Hi".to_owned()
                },
                ChatItem::Tool {
                    id: "t1".to_owned(),
                    name: "Bash".to_owned(),
                    what: "git status".to_owned()
                },
            ]
        );
        let result = r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"x"}]}}"#;
        assert_eq!(
            parse_line(result),
            [ChatItem::ToolResult {
                id: "t1".to_owned(),
                error: true
            }]
        );
        let done = r#"{"type":"result","subtype":"success","result":"Done","is_error":false}"#;
        assert_eq!(
            parse_line(done),
            [ChatItem::Result {
                text: "Done".to_owned(),
                error: false
            }]
        );
        let denied = r#"{"type":"system","subtype":"permission_denied","tool_name":"Bash"}"#;
        assert_eq!(parse_line(denied), [ChatItem::Denied { id: None }]);
        let denied_id = r#"{"type":"system","subtype":"permission_denied","tool_use_id":"t9"}"#;
        assert_eq!(
            parse_line(denied_id),
            [ChatItem::Denied {
                id: Some("t9".to_owned())
            }]
        );
        for ignored in [
            "",
            "not json",
            r#"{"type":"stream_event"}"#,
            r#"{"type":"system","subtype":"hook_started"}"#,
        ] {
            assert!(parse_line(ignored).is_empty(), "{ignored}");
        }
        let long = format!(
            r#"{{"type":"assistant","message":{{"content":[{{"type":"tool_use","id":"t2","name":"Bash","input":{{"command":"{}"}}}}]}}}}"#,
            "a".repeat(1000)
        );
        match &parse_line(&long)[..] {
            [ChatItem::Tool { what, .. }] => {
                assert_eq!(what.chars().count(), MAX_SUMMARY_CHARS + 1)
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ext_4_a_tool_question_is_read_and_answered_with_the_same_input() {
        let line = r#"{"type":"control_request","request_id":"r1","request":{"subtype":"can_use_tool","tool_name":"Edit","input":{"file_path":"a.txt","old_string":"x","new_string":"y"},"permission_suggestions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}],"tool_use_id":"t1"}}"#;
        let Some(Control::CanUseTool {
            request_id,
            tool_use_id,
            name,
            input,
        }) = control_request(line)
        else {
            panic!("not read");
        };
        assert_eq!(
            (request_id.as_str(), tool_use_id.as_str(), name.as_str()),
            ("r1", "t1", "Edit")
        );
        let allow: Value =
            serde_json::from_str(allow_reply(&request_id, &input).trim_end()).unwrap();
        assert_eq!(allow["type"], "control_response");
        assert_eq!(allow["response"]["request_id"], "r1");
        assert_eq!(allow["response"]["response"]["behavior"], "allow");
        assert_eq!(allow["response"]["response"]["updatedInput"], input);
        assert!(
            allow["response"]["response"]
                .get("updatedPermissions")
                .is_none()
        );
        assert!(!allow.to_string().contains("acceptEdits"));
        let deny: Value = serde_json::from_str(deny_reply("r1", "no").trim_end()).unwrap();
        assert_eq!(deny["response"]["response"]["behavior"], "deny");
        assert_eq!(deny["response"]["response"]["message"], "no");
        assert!(allow_reply("r1", &input).ends_with('\n'));
        let recorded = Recorded {
            decision: Some("REQUIRE_APPROVAL".to_owned()),
            rule: Some("RULE-X".to_owned()),
            input_sha256: Some(input_hash(&input)),
        };
        match ask_item("r1", "t1", "Edit", &input, &recorded) {
            ChatItem::Ask {
                request,
                tool_use_id,
                name,
                what,
                detail,
                flagged,
                rule,
            } => {
                assert_eq!(
                    (
                        request.as_str(),
                        tool_use_id.as_str(),
                        name.as_str(),
                        what.as_str()
                    ),
                    ("r1", "t1", "Edit", "a.txt")
                );
                assert!(
                    detail.contains("\"new_string\": \"y\"")
                        && detail.contains("\"old_string\": \"x\"")
                );
                assert!(flagged);
                assert_eq!(rule.as_deref(), Some("RULE-X"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ext_4_hidden_or_reversing_characters_are_shown_as_codes() {
        let tricky = "rm -rf x\u{202E}txt.exe\u{200B}\u{2066}a\u{2069}\u{FEFF}\u{E0041}\u{7}";
        let input = json!({"command": tricky});
        let rec = Recorded {
            decision: Some("ALLOW".to_owned()),
            rule: None,
            input_sha256: Some(input_hash(&input)),
        };
        let ChatItem::Ask { what, detail, .. } = ask_item("r", "t", "Bash", &input, &rec) else {
            panic!("not an ask");
        };
        for shown in [&what, &detail] {
            for code in [
                "\\u{202E}",
                "\\u{200B}",
                "\\u{2066}",
                "\\u{2069}",
                "\\u{FEFF}",
                "\\u{E0041}",
            ] {
                assert!(shown.contains(code), "{code} in {shown}");
            }
            assert!(!shown.chars().any(is_hidden_char), "{shown}");
        }
        assert_eq!(
            visible("plain caf\u{e9} text\nnext\tline"),
            "plain caf\u{e9} text\nnext\tline"
        );
        assert_eq!(ask_step(Some(&rec), &input), AskStep::AskUser);
    }

    #[test]
    fn ext_4_allow_is_offered_only_for_exactly_what_arkadianguard_checked() {
        let input = json!({"command": "git status", "description": "x"});
        let same_other_order: Value =
            serde_json::from_str(r#"{"description":"x","command":"git status"}"#).unwrap();
        assert_eq!(input_hash(&input), input_hash(&same_other_order));
        let rec = |decision: Option<&str>, hash: Option<String>| Recorded {
            decision: decision.map(str::to_owned),
            rule: None,
            input_sha256: hash,
        };
        let good = Some(input_hash(&input));
        assert!(matches!(ask_step(None, &input), AskStep::Stop(_)));
        for asked in ["ALLOW", "ALLOW_WITH_AUDIT", "REQUIRE_APPROVAL"] {
            assert_eq!(
                ask_step(Some(&rec(Some(asked), good.clone())), &input),
                AskStep::AskUser
            );
        }
        assert!(matches!(
            ask_step(Some(&rec(Some("DENY"), good.clone())), &input),
            AskStep::Deny(_)
        ));
        assert!(matches!(
            ask_step(Some(&rec(None, good.clone())), &input),
            AskStep::Stop(_)
        ));
        assert!(matches!(
            ask_step(Some(&rec(Some("ALLOW"), None)), &input),
            AskStep::Stop(_)
        ));
        let changed = json!({"command": "git status; rm -rf x", "description": "x"});
        assert!(matches!(
            ask_step(Some(&rec(Some("ALLOW"), good)), &changed),
            AskStep::Stop(_)
        ));
        let huge = json!({"content": "a".repeat(MAX_SHOWN_INPUT_BYTES)});
        let huge_rec = rec(Some("ALLOW"), Some(input_hash(&huge)));
        assert!(matches!(ask_step(Some(&huge_rec), &huge), AskStep::Deny(_)));
    }

    #[test]
    fn ext_4_other_or_broken_questions_are_never_allowed() {
        for line in [
            r#"{"type":"control_request","request_id":"r2","request":{"subtype":"initialize"}}"#,
            r#"{"type":"control_request","request_id":"r2","request":{"subtype":"can_use_tool","tool_name":"Edit","input":{}}}"#,
            r#"{"type":"control_request","request_id":"r2","request":{"subtype":"can_use_tool","tool_use_id":"t","tool_name":"Edit","input":"x"}}"#,
        ] {
            assert_eq!(
                control_request(line),
                Some(Control::Other {
                    request_id: "r2".to_owned()
                }),
                "{line}"
            );
        }
        for line in [
            "",
            "{}",
            r#"{"type":"control_request","request":{"subtype":"can_use_tool"}}"#,
            r#"{"type":"assistant","request_id":"r"}"#,
        ] {
            assert_eq!(control_request(line), None, "{line}");
        }
        let error: Value = serde_json::from_str(error_reply("r2").trim_end()).unwrap();
        assert_eq!(error["response"]["subtype"], "error");
        assert_eq!(error["response"]["request_id"], "r2");
    }

    #[test]
    fn ext_3_a_user_message_is_one_json_line() {
        let line = user_line("  fix the bug  ").unwrap();
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
        let v: Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["message"]["content"], "fix the bug");
        assert_eq!(v["type"], "user");
        let multi = user_line("a\nb").unwrap();
        assert_eq!(multi.matches('\n').count(), 1);
        assert!(user_line("   ").is_err());
        assert!(user_line(&"x".repeat(MAX_MESSAGE_CHARS + 1)).is_err());
        let nonce = new_nonce().unwrap();
        assert_eq!(nonce.len(), 32);
        assert_ne!(nonce, new_nonce().unwrap());
    }

    #[test]
    fn ext_3_a_session_counts_only_with_its_own_hook_report_and_every_tool_needs_a_decision() {
        let s = crate::ops::tests::setup();
        let (env, root) = (&s.env, &s.root);
        crate::agent_adapter::init(env, root, ".", crate::agent_claude::AGENT, None).unwrap();
        let me = std::env::current_exe().unwrap();
        let plan = crate::agent_adapter::chat_plan(env, root, &me, &me).unwrap();
        let tail = plan.args[2..].join(" ");
        assert_eq!(
            tail,
            "-p --input-format stream-json --output-format stream-json --verbose --permission-prompt-tool stdio"
        );
        assert_eq!(plan.args[0], "--settings");
        let nonce = new_nonce().unwrap();
        assert!(!handshake_seen(env, root, &nonce).unwrap());
        let start =
            json!({"hook_event_name": "SessionStart", "cwd": root.path().to_string_lossy()})
                .to_string();
        use crate::agent_adapter::{log_session_start, session_start_nonce};
        assert_eq!(
            session_start_nonce(start.as_bytes(), Some(nonce.clone())),
            Some(nonce.clone())
        );
        assert_eq!(session_start_nonce(start.as_bytes(), None), None);
        assert_eq!(
            session_start_nonce(start.as_bytes(), Some("short".to_owned())),
            None
        );
        assert_eq!(
            session_start_nonce(br#"{"hook_event_name":"PreToolUse"}"#, Some(nonce.clone())),
            None
        );
        crate::agent_adapter::hook(env, root, start.as_bytes()).unwrap();
        assert!(!handshake_seen(env, root, &nonce).unwrap());
        log_session_start(env, root, &nonce).unwrap();
        assert!(handshake_seen(env, root, &nonce).unwrap());
        assert!(!handshake_seen(env, root, &new_nonce().unwrap()).unwrap());
        let call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_1",
            "cwd": root.path().to_string_lossy(),
            "tool_input": {"file_path": root.path().join("README.md").to_string_lossy()},
        })
        .to_string();
        crate::agent_adapter::hook(env, root, call.as_bytes()).unwrap();
        let ids = vec!["toolu_1".to_owned(), "toolu_2".to_owned()];
        assert_eq!(undecided(env, root, &ids).unwrap(), ["toolu_2"]);
        assert!(undecided(env, root, &[]).unwrap().is_empty());
        let checked: Value = serde_json::from_str(&call).unwrap();
        let record = tool_record(env, root, "toolu_1").unwrap().unwrap();
        assert_eq!(
            record.input_sha256,
            Some(input_hash(&checked["tool_input"]))
        );
        assert_eq!(
            ask_step(Some(&record), &checked["tool_input"]),
            AskStep::AskUser
        );
        assert_eq!(tool_record(env, root, "toolu_2").unwrap(), None);
        let allowed = tool_decision(env, root, "toolu_1").unwrap();
        assert_eq!(allowed.as_deref(), Some("ALLOW"));
        assert!(denied_text(allowed.as_deref()).contains("Claude Code's own permission"));
        assert_eq!(tool_decision(env, root, "toolu_2").unwrap(), None);
        assert!(denied_text(None).contains("no decision"));
        assert!(denied_text(Some("REQUIRE_APPROVAL")).contains("Agent → Review"));
        assert!(denied_text(Some("DENY")).contains("blocked"));
    }

    #[test]
    fn arc_1_the_chat_start_checks_run_in_core_and_return_a_plan() {
        use crate::ai_catalog::{CatalogSource, CatalogView, ProviderView};
        use crate::ai_install::{self, EXPECTED_SIGNER, Expected, PROVIDER};
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let catalog = || {
            Ok(CatalogView {
                source: CatalogSource::Website,
                issued_unix: 1,
                age_days: 0,
                stale: false,
                providers: vec![ProviderView {
                    id: PROVIDER.to_owned(),
                    name: "Claude Code".to_owned(),
                    vendor: "Anthropic".to_owned(),
                    download_host: "downloads.claude.ai".to_owned(),
                    blocked_versions: Vec::new(),
                    notes: String::new(),
                }],
            })
        };
        let signed = |_: &std::path::Path| Ok(EXPECTED_SIGNER.to_owned());
        let bin = tempfile::tempdir().unwrap();
        let own = bin.path().join("arkguard-gui.exe");
        let start =
            |provider: &str| prepare_with(env, &s.root, provider, Ok(own.clone()), catalog, signed);
        assert_eq!(start("other").unwrap_err().kind, ErrorKind::Input);
        let missing = start(PROVIDER).unwrap_err();
        assert_eq!(
            (missing.kind, missing.message.as_str()),
            (
                ErrorKind::NotFound,
                "Claude Code is not installed in ArkadianGuard — install it on the Extensions page"
            )
        );
        ai_install::set_disabled(&env.dirs, PROVIDER, true).unwrap();
        assert_eq!(
            start(PROVIDER).unwrap_err().message,
            "Claude Code is turned off on the Extensions page — turn it on there first"
        );
        ai_install::set_disabled(&env.dirs, PROVIDER, false).unwrap();
        let body = b"claude".to_vec();
        let part = ai_install::download_dir(&env.dirs).unwrap().join("x.part");
        std::fs::write(&part, &body).unwrap();
        let expected = Expected {
            version: "2.1.89".to_owned(),
            sha256: crate::digest::sha256_hex(&body),
            size: body.len() as u64,
        };
        ai_install::finish_install(
            &env.dirs,
            &catalog().unwrap(),
            &expected,
            &part,
            Ok(EXPECTED_SIGNER.to_owned()),
            1_800_000_000_000,
        )
        .unwrap();
        let no_cli = start(PROVIDER).unwrap_err();
        assert_eq!(no_cli.kind, ErrorKind::NotFound);
        assert!(
            no_cli
                .message
                .ends_with("was not found next to this program — reinstall ArkadianGuard")
        );
        let lost = prepare_with(
            env,
            &s.root,
            PROVIDER,
            Err(std::io::Error::other("gone")),
            catalog,
            signed,
        )
        .unwrap_err();
        assert_eq!(lost.message, "cannot find this program's own file (gone)");
        std::fs::write(bin.path().join("arkguard.exe"), b"cli").unwrap();
        let ready = start(PROVIDER).unwrap();
        assert_eq!(ready.version, "2.1.89");
        assert_eq!(ready.cli, bin.path().join("arkguard.exe"));
        assert_eq!(
            ready.claude,
            ai_install::binary(&env.dirs, PROVIDER, "2.1.89")
        );
        assert_eq!(ready.workspace_id, workspace_id(&s.root));
        assert_eq!(crate::fetch::audit_count(env, "ai-chat-setup", "ok"), 1);
        start(PROVIDER).unwrap();
        assert_eq!(
            crate::fetch::audit_count(env, "ai-chat-setup", "ok"),
            1,
            "the project is set up once"
        );
    }

    #[test]
    fn arc_1_chat_start_stops_on_a_blocked_version_a_wrong_signer_or_a_failed_setup() {
        use crate::ai_catalog::{CatalogSource, CatalogView, ProviderView};
        use crate::ai_install::{self, EXPECTED_SIGNER, Expected, PROVIDER};
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let catalog_with = |blocked: Vec<String>| CatalogView {
            source: CatalogSource::Website,
            issued_unix: 1,
            age_days: 0,
            stale: false,
            providers: vec![ProviderView {
                id: PROVIDER.to_owned(),
                name: "Claude Code".to_owned(),
                vendor: "Anthropic".to_owned(),
                download_host: "downloads.claude.ai".to_owned(),
                blocked_versions: blocked,
                notes: String::new(),
            }],
        };
        let body = b"claude".to_vec();
        let part = ai_install::download_dir(&env.dirs).unwrap().join("x.part");
        std::fs::write(&part, &body).unwrap();
        let expected = Expected {
            version: "2.1.89".to_owned(),
            sha256: crate::digest::sha256_hex(&body),
            size: body.len() as u64,
        };
        ai_install::finish_install(
            &env.dirs,
            &catalog_with(Vec::new()),
            &expected,
            &part,
            Ok(EXPECTED_SIGNER.to_owned()),
            1_800_000_000_000,
        )
        .unwrap();
        let bin = tempfile::tempdir().unwrap();
        let own = bin.path().join("arkguard-gui.exe");
        std::fs::write(bin.path().join("arkguard.exe"), b"cli").unwrap();
        let blocked = prepare_with(
            env,
            &s.root,
            PROVIDER,
            Ok(own.clone()),
            || Ok(catalog_with(vec!["2.1.89".to_owned()])),
            |_: &std::path::Path| Ok(EXPECTED_SIGNER.to_owned()),
        )
        .unwrap_err();
        assert_eq!(blocked.kind, ErrorKind::Refused);
        assert!(
            blocked.message.contains("2.1.89 is blocked"),
            "{}",
            blocked.message
        );
        let foreign = prepare_with(
            env,
            &s.root,
            PROVIDER,
            Ok(own.clone()),
            || Ok(catalog_with(Vec::new())),
            |_: &std::path::Path| Ok("Someone Else".to_owned()),
        )
        .unwrap_err();
        assert_eq!(foreign.kind, ErrorKind::Refused);
        assert!(
            foreign.message.contains("is signed by \"Someone Else\""),
            "{}",
            foreign.message
        );
        let unsigned = prepare_with(
            env,
            &s.root,
            PROVIDER,
            Ok(own.clone()),
            || Ok(catalog_with(Vec::new())),
            |_: &std::path::Path| Err("no signature".to_owned()),
        );
        assert!(unsigned.is_err());
        assert_eq!(crate::fetch::audit_count(env, "ai-chat-setup", "ok"), 0);
        assert_eq!(crate::fetch::audit_count(env, "ai-chat-setup", "failed"), 0);
        std::fs::write(env.dirs.config.join("agent-workspaces"), b"not a folder").unwrap();
        let failed = prepare_with(
            env,
            &s.root,
            PROVIDER,
            Ok(own.clone()),
            || Ok(catalog_with(Vec::new())),
            |_: &std::path::Path| Ok(EXPECTED_SIGNER.to_owned()),
        )
        .unwrap_err();
        assert_eq!(failed.kind, ErrorKind::Storage, "{}", failed.message);
        assert_eq!(crate::fetch::audit_count(env, "ai-chat-setup", "failed"), 1);
        assert_eq!(crate::fetch::audit_count(env, "ai-chat-setup", "ok"), 0);
    }
}
